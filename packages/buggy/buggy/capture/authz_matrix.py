"""Authorization matrix: every URL asked as every identity, and compared.

Access control is tested by asking for the same object as its owner, as
another user and with no credentials. :func:`run_matrix` does that for a list
of URLs the caller supplies and a set of declared identities (see
:mod:`buggy.capture.identities`), and says for each URL whether somebody who
does not own it received the owner's data.

Every request is a ``GET`` (or ``HEAD``) sent through
:meth:`CaptureGateway.send` with ``identity=<name>``: the gateway attaches the
session, checks scope, applies the rate limit and records the exchange. This
module never holds a credential and never sends a state-changing request; the
only other traffic it can cause is an identity's declared login, which the
session manager sends through the same gateway.

Verdict per URL:

``broken_access``
    the owner read it (2xx, twice, the same both times) and a non-owner or an
    unauthenticated request also got 2xx with the owner's content: similarity
    to the owner's response of at least ``SAME``, or one of the owner's marker
    strings in the body. A candidate finding is emitted.
    When the proof is likeness alone and the URL carries an identifier, the
    non-owner first asks once more with another identifier (the control): the
    same content again means the identifier selects nothing (every caller gets
    its own record), and the verdict is ``inconclusive``.
``enforced``
    every non-owner was answered 401/403/404, or with something clearly
    different (similarity below ``DIFFERENT``), and no marker appeared. An
    identity the server answered like a request without credentials on every
    URL of the run (an expired session) proves nothing: ``inconclusive``, and
    the identity is listed under ``signed_out``.
``public``
    nobody is known to own the URL, no marker is defined for it, and the
    unauthenticated request got the same content as every identity. Not a
    finding; listed separately.
``inconclusive``
    anything else: the owner could not read it, the owner's two responses
    differ (a volatile page cannot be compared; a JSON answer of which at least
    half holds still is compared on the fields that did), a response was only partly
    similar, a request got no usable answer (transport error, 429, 5xx), the
    request budget ran out, or nobody is known to own the URL and it is not
    public. Never reported as a pass or a fail.

An owner may be *inferred* rather than declared: :func:`infer_owners` turns the
URLs each identity reached while signed in into ``{url: identity}``, giving an
object URL to the one identity that reached it. That is a hint, not proof: a
public page only one account happened to crawl looks the same. For a URL in
``require_marker_for``, ``broken_access`` therefore also needs one of the
owner's markers (``markers`` in ``identities.json``) in the owner's own response
and in the response of the one who should not have it; otherwise the verdict is
``inconclusive``. The owner's markers are then its declared ones plus the
identifier of its own record, read from its user walk (:func:`_own_identifiers`).

An object may be named in the query string instead of the path
(``/statements?account_id=``): :func:`query_objects` fills such a parameter with
each identity's own identifier, and a ``broken_access`` proved by likeness is
withdrawn when another owner gets the same content for its own object.

Roles: an identity whose declared ``role`` is privileged (an admin) is not asked
for an ordinary account's object, since it may read it. Its own routes
(:func:`privileged_functions`) are asked for as the ordinary identities instead:
``broken_access`` when one of them gets the same content on a route that is for
privileged accounts and is refused without credentials (``"kind": "function"``).

Standard library only; no model or agent library is imported here.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from buggy.capture.gateway import CaptureGateway, GatewayRefusal
from buggy.capture.identities import (
    Identity,
    IdentityError,
    LoginError,
    SessionManager,
    UnknownIdentity,
)
from buggy.capture.probes.base import _leaves, json_of, ok, set_path, similarity, text
from buggy.capture.store import Capture

PROBE = "authz_matrix"
SOURCE = f"probe:{PROBE}"
# The matrix column for requests sent with no identity.
ANONYMOUS = "anonymous"
METHODS = ("GET", "HEAD")
# At or above this similarity to the owner's response, a response is the owner's content.
SAME = 0.95
# Below this, a response is clearly something else.
DIFFERENT = 0.5
DENIED = frozenset({401, 403, 404})
VERDICTS = ("broken_access", "enforced", "public", "inconclusive")

VULN_CLASS = "access_control"
REMEDIATION = (
    "Authorise every object access against the authenticated caller server-side; do not rely "
    "on identifiers being unguessable, and require authentication before any lookup."
)

REMEDIATION_FUNCTION = (
    "Check the caller's role server-side on every privileged route; hiding the link from "
    "ordinary accounts is not access control."
)

# Refusals that are about who is asking, not about the URL.
_IDENTITY_REFUSALS = frozenset({"UNKNOWN_IDENTITY", "BAD_IDENTITIES", "LOGIN_FAILED"})
_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)
# Copied from buggy.pipeline.tools.params (_IDENTIFIER, _COLLECTION, _ID_NAME and
# _STATIC): an object reference is an identifier after a named collection
# (/orders/123), or an id-like query parameter with an identifier value.
# Beyond that copy, an opaque token is an identifier too: a ULID, a prefixed id
# (``inv_8fK2mQx71LpZ``), a hashid, a base64url key. Eight or more URL-safe
# characters with a digit and a letter among them; a word or a plain slug is not.
_IDENTIFIER = re.compile(
    r"^(?:[0-9]+|[0-9a-f]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|(?=[\w~-]*[0-9])(?=[\w~-]*[a-z])[\w~-]{8,}=*)$",
    re.IGNORECASE,
)
_COLLECTION = re.compile(r"^[a-z][\w-]*$", re.IGNORECASE)
_ID_NAME = re.compile(r"^(?:(?i:id|.*[_-]id|uuid)|.*Id)$")
_STATIC = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|avif|tiff?|woff2?|ttf|eot|otf)$",
    re.IGNORECASE,
)
# A query parameter also names an object when only its value says so
# (``?ref=rcp_8fK2mQx71LpZ``, ``?invoice=<uuid>``): an opaque identifier, never a
# plain number (``?page=2``), under a name that is not a credential, a signature,
# a paging cursor, a cache buster or a search term.
_NOT_AN_OBJECT = re.compile(
    r"auth|session|sessid|token|secret|bearer|jwt|credential|csrf|xsrf|key|pass|signature|hmac"
    r"|hash|nonce|state|code|otp|ticket|cursor|expire|policy|version|utm_"
    r"|(?:^|[_-])(?:sid|sig)(?:$|[_-])"
    r"|^(?:v|t|ts|_|cb|q|query|search|term|after|before|next|since|until|from|to|sort|lang)$",
    re.IGNORECASE,
)
# A role that stands above an ordinary account. ``role`` in identities.json is the
# operator's free text; any other role (user, member, viewer, none) is ordinary.
_PRIVILEGED_ROLE = re.compile(r"admin|staff|super|root|owner|manager|moderator|support", re.I)
# A path that says by its name that it is for privileged accounts.
_PRIVILEGED_PATH = re.compile(
    r"(?:^|[/._-])(?:admin\w*|staff|internal|back-?office|management|superuser|sudo|moderat\w+)"
    r"(?:$|[/._-])",
    re.IGNORECASE,
)
#: At most this many inferred owners are returned by :func:`infer_owners`.
MAX_INFERRED = 60
#: At most this many URLs are returned by :func:`privileged_functions`.
MAX_FUNCTIONS = 15
#: At most this many URLs per identity are returned by :func:`query_objects`.
MAX_QUERY_OBJECTS = 20
# How many shared (nobody's) URLs are listed back; the count is always given.
MAX_SHARED = 200


class _BudgetSpent(Exception):
    """``max_requests`` is reached; nothing more is sent."""


class _Skip(Exception):
    """This URL cannot be tested. ``reason`` says why; ``capture_id`` is the proof, if any."""

    def __init__(self, reason: str, capture_id: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.capture_id = capture_id


@dataclass(frozen=True, slots=True)
class _Target:
    key: str  # the matrix key: the URL, or "HEAD <url>"
    method: str
    url: str


@dataclass
class _Run:
    """The state of one matrix run: the request budget and which identities still work."""

    gateway: CaptureGateway
    sessions: SessionManager
    engagement: str
    max_requests: int
    requests: int = 0
    truncated: bool = False
    opened: set[str] = field(default_factory=set)
    unavailable: dict[str, str] = field(default_factory=dict)

    def _room(self) -> None:
        if self.requests >= self.max_requests:
            self.truncated = True
            raise _BudgetSpent

    def _open(self, who: str) -> bool:
        """Make sure ``who`` has a session. A failed login is tried once, not once per URL."""
        if who in self.opened:
            return True
        self._room()
        try:
            _session, fresh = self.sessions.session_for(self.engagement, who)
        except UnknownIdentity:
            self.unavailable[who] = "not declared for this engagement"
            return False
        except IdentityError as exc:
            self.unavailable[who] = f"the identities file is invalid ({exc})"
            return False
        except LoginError as exc:
            self.requests += 1  # the login was sent and did not yield a session
            self.unavailable[who] = str(exc)
            return False
        except GatewayRefusal as refusal:
            self.unavailable[who] = f"login refused ({refusal.code}: {refusal.detail})"
            return False
        if fresh:
            self.requests += 1  # the login request
        self.opened.add(who)
        return True

    def ask(self, target: _Target, who: str, note: str) -> Capture | None:
        """One request as ``who`` (``ANONYMOUS`` = no identity).

        Returns ``None`` when the identity cannot be used. Raises ``_BudgetSpent``
        or ``_Skip`` (the gateway refused the URL itself).
        """
        identity = "" if who == ANONYMOUS else who
        if identity and (who in self.unavailable or not self._open(who)):
            return None
        self._room()
        try:
            capture = self.gateway.send(
                self.engagement,
                target.method,
                target.url,
                identity=identity,
                note=f"authz matrix: {note}",
                probe=PROBE,
            )
        except GatewayRefusal as refusal:
            if identity and refusal.code in _IDENTITY_REFUSALS:
                self.opened.discard(who)
                self.unavailable[who] = f"{refusal.code}: {refusal.detail}"
                return None
            raise _Skip(f"{refusal.code}: {refusal.detail}") from refusal
        self.requests += 1
        return capture


# ── inputs ──────────────────────────────────────────────────────────


def _targets(urls: Iterable[Any]) -> tuple[list[_Target], list[dict[str, Any]]]:
    """The GET/HEAD targets to run, and the entries that are skipped unsent.

    An entry is a URL (``GET``), ``"<METHOD> <url>"`` or ``{"url": ..., "method": ...}``.
    """
    if isinstance(urls, (str, bytes, Mapping)):
        raise TypeError("urls must be a list of URLs")
    targets: list[_Target] = []
    skipped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in urls:
        method, url = "GET", ""
        if isinstance(entry, Mapping):
            method, url = str(entry.get("method") or "GET"), str(entry.get("url") or "")
        elif isinstance(entry, str):
            head, _, rest = entry.strip().partition(" ")
            # "POST https://..." names a method; anything else is a URL as written.
            method, url = (
                (head, rest.strip()) if rest and head.isalpha() else ("GET", entry.strip())
            )
        method = method.upper()
        if method not in METHODS:
            skipped.append(
                {
                    "url": url,
                    "method": method,
                    "reason": f"{method or 'this entry'} is not GET or HEAD: the matrix never "
                    "sends a request that can change state",
                }
            )
            continue
        key = url if method == "GET" else f"{method} {url}"
        if not url or key in seen:
            if not url:
                skipped.append({"url": url, "method": method, "reason": "no URL given"})
            continue
        seen.add(key)
        targets.append(_Target(key, method, url))
    return targets, skipped


def _identities(
    gateway: CaptureGateway, engagement: str, identities: Iterable[Any]
) -> tuple[dict[str, Identity], dict[str, str]]:
    """The declared identities to use, in the caller's order, and why the others are not."""
    if isinstance(identities, (str, bytes)):
        raise TypeError("identities must be a list of identity names")
    names: list[str] = []
    for entry in identities:
        if isinstance(entry, Mapping):
            name = entry.get("name")
        else:
            name = entry if isinstance(entry, str) else getattr(entry, "name", None)
        if not isinstance(name, str) or not name:
            raise TypeError("each identity must be a name or carry one")
        if name not in names:
            names.append(name)
    unavailable: dict[str, str] = {}
    try:
        declared = gateway.identities.load(engagement) if names else {}
    except IdentityError as exc:  # names the field, never a value from the file
        return {}, {name: f"the identities file is invalid ({exc})" for name in names}
    usable: dict[str, Identity] = {}
    for name in names:
        if name not in declared:
            unavailable[name] = "not declared for this engagement"
        elif name == ANONYMOUS:
            unavailable[name] = f"{ANONYMOUS!r} is the name of the column without credentials"
        else:
            usable[name] = declared[name]
    return usable, unavailable


def _markers(markers: Any) -> dict[str, tuple[str, ...]]:
    """``{identity name or URL: strings unique to that identity's / that URL's data}``."""
    if markers is None:
        return {}
    if not isinstance(markers, Mapping):
        raise TypeError("markers must map an identity name or a URL to a list of strings")
    out: dict[str, tuple[str, ...]] = {}
    for key, values in markers.items():
        if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
            raise TypeError("markers must map an identity name or a URL to a list of strings")
        out[str(key)] = tuple(dict.fromkeys(str(v) for v in values if str(v)))
    return out


def _owner(
    target: _Target, owners: Mapping[str, str] | None, identities: Mapping[str, Identity]
) -> tuple[str, str]:
    """``(owner, problem)`` for a URL: at most one of the two is set.

    An entry in ``owners`` wins. Otherwise the identities' ``owner_of`` patterns
    decide: an exact URL beats a prefix (a pattern ending in ``*``), and a longer
    prefix beats a shorter one.
    """
    declared = (owners or {}).get(target.url) or (owners or {}).get(target.key)
    if declared:
        if declared not in identities:
            return "", f"its owner {declared!r} is not one of the usable identities of this run"
        return str(declared), ""
    best: tuple[int, int] | None = None
    holders: list[str] = []
    for name, identity in identities.items():
        for pattern in identity.owner_of:
            if pattern == target.url:
                rank = (1, len(pattern))
            elif pattern.endswith("*") and target.url.startswith(pattern[:-1]):
                rank = (0, len(pattern))
            else:
                continue
            if best is None or rank > best:
                best, holders = rank, [name]
            elif rank == best and name not in holders:
                holders.append(name)
    if len(holders) > 1:
        return "", f"owner_of names more than one owner for it ({', '.join(holders)})"
    return (holders[0] if holders else ""), ""


# The key a record's own identifier sits under, and how many of the walk's
# latest answers are read for it.
_OWN_KEYS = ("id", "uuid", "guid", "_id")
_WALK_PROBE = "user_walk"  # journey.PROBE
_WALK_CAPTURES = 500


def _own_records(
    gateway: CaptureGateway, engagement: str, markers: Mapping[str, tuple[str, ...]]
) -> tuple[dict[str, list[str]], dict[str, list[dict[str, Any]]]]:
    """What each identity was answered on its user walk: ``(bodies, own records)``.

    A JSON object that holds one of the identity's markers as a value is its own
    record. Nothing is sent.
    """
    bodies: dict[str, list[str]] = {}
    records: dict[str, list[dict[str, Any]]] = {}

    def collect(node: Any, wanted: set[str], out: list[dict[str, Any]]) -> None:
        if isinstance(node, list):
            for child in node:
                collect(child, wanted, out)
        elif isinstance(node, dict):
            if any(isinstance(v, str) and v.strip().lower() in wanted for v in node.values()):
                out.append(node)
            for child in node.values():
                collect(child, wanted, out)

    for capture in gateway.store.list(engagement, probe=_WALK_PROBE, limit=_WALK_CAPTURES):
        who = capture.identity
        if not who or not ok(capture):
            continue
        bodies.setdefault(who, []).append(text(capture))
        wanted = {marker.lower() for marker in markers.get(who, ())}
        if wanted:
            collect(json_of(capture), wanted, records.setdefault(who, []))
    return bodies, records


def _own_identifiers(
    gateway: CaptureGateway,
    engagement: str,
    markers: Mapping[str, tuple[str, ...]],
    above: frozenset[str] = frozenset(),
) -> dict[str, tuple[str, ...]]:
    """The identifier of each identity's own record, to mark its data with.

    Most private objects do not carry their owner's e-mail address; they carry
    the owner's identifier (an invoice's ``customer_id``). It is read from the
    identity's own records (:func:`_own_records`): such a record's ``id`` is the
    account's. Only an opaque one (a UUID, never a number, which
    would match by chance) that no other identity was answered with on its own
    walk is kept. An identity in ``above`` (a privileged role) is shown every
    account's identifier, so what it was answered with takes nothing from an
    ordinary account. Nothing is sent.
    """
    bodies, records = _own_records(gateway, engagement, markers)
    found: dict[str, set[str]] = {}
    for who, mine in records.items():
        ids = found.setdefault(who, set())
        for record in mine:
            for key in _OWN_KEYS:
                value = record.get(key)
                if isinstance(value, str) and not value.isdigit() and _IDENTIFIER.match(value):
                    ids.add(value)
    return {
        who: tuple(
            sorted(
                value
                for value in ids
                if not any(
                    value in body
                    for other, theirs in bodies.items()
                    if other != who and (other not in above or who in above)
                    for body in theirs
                )
            )
        )
        for who, ids in found.items()
    }


# A query parameter by one of these names (compared without case and punctuation)
# takes the account's own ``id``.
_USER_NAMES = ("userid", "uid", "user")


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def query_objects(
    gateway: CaptureGateway, engagement: str, parameters: Iterable[Any]
) -> dict[str, list[str]]:
    """Objects asked for by a query parameter, as each identity's own URL: ``{identity: [url]}``.

    ``parameters`` lists ``{"url", "name"}``: a ``GET`` endpoint and an id-like
    query parameter of it (recon's ``parameter`` records). An API that takes
    the object in the query string (``/statements?account_id=``) is never linked
    with the value filled in, so the user walk does not reach it. The value is
    read from the identity's own records (:func:`_own_records`): the field of the
    same name (``account_id``, ``accountId``), or the record's ``id`` for a
    parameter that names the user. The result is what :func:`infer_owners` takes
    as ``owned``. Nothing is sent.
    """
    if isinstance(parameters, (str, bytes, Mapping)):
        raise TypeError("parameters must be a list of {url, name} objects")
    wanted = [
        (str(entry.get("url") or ""), str(entry.get("name") or ""))
        for entry in parameters
        if isinstance(entry, Mapping)
    ]
    try:
        markers = gateway.identities.markers(engagement)
    except IdentityError:
        return {}
    _bodies, records = _own_records(gateway, engagement, markers)
    out: dict[str, list[str]] = {}
    for who, mine in records.items():
        own: dict[str, str] = {}
        for record in mine:
            for key, value in record.items():
                if isinstance(value, bool) or not isinstance(value, (str, int)):
                    continue
                if _ID_NAME.match(str(key)) and _IDENTIFIER.match(str(value)):
                    own.setdefault(_plain(str(key)), str(value))
        if "id" in own:
            for alias in _USER_NAMES:
                own.setdefault(alias, own["id"])
        urls = [
            f"{url}?{urlencode({name: own[_plain(name)]})}"
            for url, name in wanted
            if url and name and _plain(name) in own and not urlsplit(url).query
        ]
        if urls:
            out[who] = list(dict.fromkeys(urls))[:MAX_QUERY_OBJECTS]
    return out


# ── judging one URL ─────────────────────────────────────────────────


def _answered(capture: Capture) -> bool:
    """Whether the response says anything about access (not an outage or a throttle)."""
    status = capture.status
    return not capture.error and status is not None and status != 429 and status < 500


def _hits(capture: Capture, strings: tuple[str, ...]) -> list[str]:
    if not strings:
        return []
    body = text(capture)
    return [s for s in strings if s in body]


def _describe(who: str, capture: Capture) -> str:
    if capture.error or capture.status is None:
        return f"{who} got no response"
    return f"{who} got HTTP {capture.status}"


def _volatile(mine: Capture, repeat: Capture) -> frozenset[str] | None:
    """The JSON leaf paths the owner's two answers disagree on: a request id, a
    server time, a signed link. ``None`` when the two are not JSON documents."""
    first, second = json_of(mine), json_of(repeat)
    if not isinstance(first, (dict, list)) or not isinstance(second, (dict, list)):
        return None
    a, b = Counter(_leaves(first)), Counter(_leaves(second))
    return frozenset(path for path, _value in (a - b) + (b - a))


def _steady(capture: Capture, noise: frozenset[str]) -> Counter[tuple[str, str]]:
    document = json_of(capture)
    if not isinstance(document, (dict, list)):
        return Counter()
    return Counter(leaf for leaf in _leaves(document) if leaf[0] not in noise)


def _like(mine: Capture, other: Capture, noise: frozenset[str]) -> float:
    """``similarity`` of ``other`` to the owner's answer, leaving out the ``noise`` paths."""
    if not noise:
        return similarity(mine, other)
    a, b = _steady(mine, noise), _steady(other, noise)
    total = max(sum(a.values()), sum(b.values()))
    return round(sum((a & b).values()) / total, 3) if total else 0.0


def _judge_owned(
    owner: str,
    captures: dict[str, Capture],
    repeat: Capture | None,
    strings: tuple[str, ...],
    complete: bool,
    owner_markers: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """``owner_markers`` is set when the owner was inferred: then only one of those
    strings, in the owner's response and in the other one, shows an exposure."""
    verdict: dict[str, Any] = {
        "verdict": "inconclusive",
        "owner": owner,
        "reason": "",
        "exposed_to": [],
        "owner_stability": None,
        "volatile": [],
    }
    mine = captures.get(owner)
    if mine is None:
        verdict["reason"] = f"the owner {owner!r} could not be asked"
        return verdict
    if not ok(mine):
        verdict["reason"] = f"the owner could not read it ({_describe(owner, mine)})"
        return verdict
    if repeat is None:
        verdict["reason"] = "the owner's second request was not sent (max_requests reached)"
        return verdict
    stability = similarity(mine, repeat) if ok(repeat) and repeat.status == mine.status else 0.0
    verdict["owner_stability"] = stability
    # A JSON answer that differs only in some fields (a request id, a timestamp) is
    # compared on the fields that held still, when those are at least half of it.
    noise: frozenset[str] = frozenset()
    if DIFFERENT <= stability < SAME:
        noise = _volatile(mine, repeat) or frozenset()
        verdict["volatile"] = sorted(noise)
    if stability < SAME and not noise:
        verdict["reason"] = (
            "the page is unstable: the owner asked twice and got different answers "
            f"(similarity {stability}), so no other response can be compared with it"
        )
        return verdict

    inferred = owner_markers is not None
    needed: tuple[str, ...] = ()
    if owner_markers is not None:
        needed = tuple(_hits(mine, owner_markers))
        if not needed:
            verdict["reason"] = (
                f"the owner {owner!r} is inferred (only that account reached the URL), and an "
                "inferred owner needs a marker: "
                + (
                    "the owner's own response contains none of the owner's markers"
                    if owner_markers
                    else f"{owner!r} declares no markers"
                )
                + " (the markers field of identities.json), so the page may simply be public"
            )
            return verdict

    comparable = mine.response_bytes > 0
    unclear: list[str] = []
    compared = 0
    for who, capture in captures.items():
        if who == owner:
            continue
        compared += 1
        if not _answered(capture):
            unclear.append(f"{_describe(who, capture)}, which says nothing about access")
            continue
        score = _like(mine, capture, noise)
        hits = _hits(capture, strings)
        proof = _hits(capture, needed) if inferred else hits
        if ok(capture) and (proof or (not inferred and comparable and score >= SAME)):
            verdict["exposed_to"].append(who)
        elif not hits and (capture.status in DENIED or score < DIFFERENT):
            continue
        elif hits:
            unclear.append(f"{_describe(who, capture)} with an owner marker in the body")
        elif not comparable:
            unclear.append(f"{_describe(who, capture)} and the owner's response has no body")
        elif inferred and score >= SAME:
            unclear.append(
                f"{_describe(who, capture)}, like the owner's ({score}) but without the "
                "owner's marker that the owner's response has"
            )
        else:
            unclear.append(f"{_describe(who, capture)}, partly like the owner's ({score})")
    if verdict["exposed_to"]:
        verdict["verdict"] = "broken_access"
        verdict["reason"] = (
            f"{', '.join(verdict['exposed_to'])} received the object that belongs to {owner}"
        )
    elif unclear:
        verdict["reason"] = "; ".join(unclear)
    elif not complete:
        verdict["reason"] = "max_requests was reached before every identity was asked"
    elif not compared:
        verdict["reason"] = "there is nobody else to compare the owner with"
    else:
        verdict["verdict"] = "enforced"
        verdict["reason"] = "nobody but the owner received the object"
    return verdict


def _judge_unowned(
    captures: dict[str, Capture], strings: tuple[str, ...], complete: bool
) -> dict[str, Any]:
    """No owner is known: the only question is whether everyone gets the same thing."""
    verdict: dict[str, Any] = {
        "verdict": "inconclusive",
        "owner": "",
        "reason": "",
        "exposed_to": [],
        "owner_stability": None,
        "same_for_all_identities": False,
    }
    if not complete:
        verdict["reason"] = "max_requests was reached before every identity was asked"
        return verdict
    members = [c for who, c in captures.items() if who != ANONYMOUS]
    anonymous = captures.get(ANONYMOUS)

    def alike(group: list[Capture]) -> bool:
        if not all(ok(c) and c.response_bytes > 0 for c in group):
            return False
        return all(similarity(a, b) >= SAME for i, a in enumerate(group) for b in group[i + 1 :])

    shared = len(members) > 1 and alike(members)
    verdict["same_for_all_identities"] = shared
    if members and anonymous is not None and alike([*members, anonymous]):
        if strings:
            verdict["reason"] = (
                "everyone, with or without credentials, gets the same content, but markers are "
                "defined for this URL and nobody is known to own it"
            )
        else:
            verdict["verdict"] = "public"
            verdict["reason"] = "the same content is served with and without credentials"
    elif shared:
        verdict["reason"] = (
            "every identity gets the same content and a request without credentials does not; "
            "nobody is known to own it, so this may be shared or exposed"
        )
    else:
        verdict["reason"] = "nobody is known to own this URL, so there is nothing to compare with"
    return verdict


def _substance(capture: Capture, noise: frozenset[str]) -> bool:
    """Whether the answer says something: not an empty list inside an envelope."""
    if isinstance(json_of(capture), (dict, list)):
        return sum(_steady(capture, noise).values()) >= 3
    return capture.response_bytes >= 64


def _judge_function(
    verdict: dict[str, Any],
    target: _Target,
    captures: dict[str, Capture],
    markers: Mapping[str, tuple[str, ...]],
) -> None:
    """Decide a route of a privileged identity that :func:`_judge_owned` saw answered alike
    to a less privileged one.

    Likeness is not enough: plenty of pages are the same for every account. The
    content must be refused to a request without credentials (else the page is
    public), say something, and be for privileged accounts: the path says so, or
    the answer hands the less privileged identity a marker of another account
    (``markers``: every identity's strings) on a route it was never shown.
    """
    verdict["kind"] = "function"
    owner = verdict["owner"]
    if verdict["verdict"] == "enforced":
        verdict["reason"] = f"no ordinary identity received what {owner} is answered with"
    if verdict["verdict"] != "broken_access":
        return
    exposed = [who for who in verdict["exposed_to"] if who != ANONYMOUS]
    nobody = captures.get(ANONYMOUS)
    problem = ""
    if ANONYMOUS in verdict["exposed_to"]:
        verdict["verdict"] = "public"
        problem = "it is served without credentials too, so it is not for privileged accounts"
    elif nobody is None or not _answered(nobody):
        problem = "a request without credentials got no answer to tell a public page by"
    elif not _substance(captures[owner], frozenset(verdict["volatile"])):
        problem = "the answer is as good as empty and shows nothing a privileged account gets"
    elif not _PRIVILEGED_PATH.search(urlsplit(target.url).path):
        exposed = [
            who
            for who in exposed
            if any(_hits(captures[who], found) for name, found in markers.items() if name != who)
        ]
        if not exposed:
            problem = (
                "the path does not say it is for privileged accounts and the answer holds no "
                "marker of another account, so it may be meant for everyone"
            )
    if problem:
        if verdict["verdict"] != "public":
            verdict["verdict"] = "inconclusive"
        verdict["reason"] = f"the answer is the same as for {owner}, but {problem}"
        verdict["exposed_to"] = []
        return
    verdict["exposed_to"] = exposed
    verdict["reason"] = (
        f"{', '.join(exposed)} received what the privileged identity {owner} is answered with"
    )


def _query_object(name: str, value: str) -> bool:
    """Whether the query parameter ``name=value`` refers to an object."""
    if not _IDENTIFIER.match(value):
        return False
    return bool(_ID_NAME.match(name)) or not (value.isdigit() or _NOT_AN_OBJECT.search(name))


_OTHER_DIGITS = str.maketrans("0123456789", "5678901234")


def _other_object(url: str) -> str:
    """``url`` with its last identifier replaced by another of the same shape.

    ``""`` when the URL names no object (see :func:`_object_template`).
    """
    parts = urlsplit(url)
    segments = parts.path.split("/")
    for index in range(len(segments) - 1, 1, -1):
        segment = segments[index]
        if _COLLECTION.match(segments[index - 1]) and _IDENTIFIER.match(segment):
            segments[index] = segment.translate(_OTHER_DIGITS)
            if segments[index] == segment:  # no digit to change: no other identifier
                return ""
            return urlunsplit(parts._replace(path="/".join(segments)))
    query = parse_qsl(parts.query, keep_blank_values=True)
    for index in range(len(query) - 1, -1, -1):
        name, value = query[index]
        if _query_object(name, value):
            if value.translate(_OTHER_DIGITS) == value:
                return ""
            query[index] = (name, value.translate(_OTHER_DIGITS))
            return urlunsplit(parts._replace(query=urlencode(query)))
    return ""


def _control(
    run: _Run,
    target: _Target,
    verdict: dict[str, Any],
    captures: dict[str, Capture],
    strings: tuple[str, ...],
) -> None:
    """Withdraw a ``broken_access`` that rests on likeness alone when the identifier
    does not select the answer.

    An endpoint that ignores the identifier and serves every caller its own
    record (two new accounts' settings are the same defaults) gives the
    non-owner a look-alike, not the owner's object. So the non-owner asks once
    more with another identifier: the same content again means the verdict
    cannot stand. A marker of the owner in the body needs no such control.
    """
    exposed: list[str] = verdict["exposed_to"]
    other = _other_object(target.url)
    if not other or any(_hits(captures[who], strings) for who in exposed):
        return
    who = exposed[0]
    try:
        capture = run.ask(
            _Target(target.key, target.method, other), who, "control: another identifier"
        )
    except (_BudgetSpent, _Skip):
        capture = None
    if capture is None:
        problem = "the control request with another identifier could not be sent"
    elif ok(capture) and _like(captures[who], capture, frozenset(verdict["volatile"])) >= SAME:
        verdict["control_capture_id"] = capture.id
        problem = (
            f"{who} gets the same content for another identifier ({capture.id}), so the "
            f"answer does not depend on whose object is asked for"
        )
    else:
        verdict["control_capture_id"] = capture.id
        return
    verdict["verdict"] = "inconclusive"
    verdict["reason"] = f"{verdict['reason']}, but {problem}"
    verdict["exposed_to"] = []


def _recognised(asked: Mapping[str, Mapping[str, Capture]]) -> set[str]:
    """The identities the server answered differently from a request without
    credentials at least once: another status, or other content with a 2xx."""
    known: set[str] = set()
    for captures in asked.values():
        nobody = captures.get(ANONYMOUS)
        if nobody is None or not _answered(nobody):
            continue
        for who, capture in captures.items():
            if who == ANONYMOUS or not _answered(capture):
                continue
            if capture.status != nobody.status or (
                ok(capture) and similarity(capture, nobody) < DIFFERENT
            ):
                known.add(who)
    return known


# ── owners inferred from what each identity reached ─────────────────


def _object_template(url: str) -> str:
    """The URL's path template if it names an object (``""`` otherwise).

    Identifier segments after a named collection become ``{id}``; query
    parameters that name an object (:func:`_query_object`) are kept by name as
    ``name={id}``.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    if _STATIC.search(parts.path):
        return ""
    segments = parts.path.split("/")
    found = False
    out: list[str] = []
    for index, segment in enumerate(segments):
        previous = segments[index - 1] if index else ""
        if index > 1 and _COLLECTION.match(previous) and _IDENTIFIER.match(segment):
            out.append("{id}")
            found = True
        else:
            out.append(segment)
    query = sorted(
        {
            name
            for name, value in parse_qsl(parts.query, keep_blank_values=True)
            if _query_object(name, value)
        }
    )
    if not found and not query:
        return ""
    template = f"{parts.scheme.lower()}://{parts.netloc.lower()}{'/'.join(out)}"
    return template + ("?" + "&".join(f"{name}={{id}}" for name in query) if query else "")


def _reached_urls(entries: Any) -> list[str]:
    """URLs out of a crawler list: strings, or pages ``{"url", "status"}`` (2xx only)."""
    if isinstance(entries, str):
        entries = [entries]
    if isinstance(entries, (bytes, Mapping)) or not isinstance(entries, Iterable):
        return []
    urls: list[str] = []
    for entry in entries:
        if isinstance(entry, Mapping):
            status = entry.get("status")
            if status is not None and not (isinstance(status, int) and 200 <= status < 300):
                continue
            entry = entry.get("url")
        if isinstance(entry, str) and entry.strip():
            urls.append(entry.strip().split("#", 1)[0])
    return urls


def infer_owners(
    reached: Mapping[str, Iterable[str]],
    markers_by_identity: Mapping[str, Iterable[str]] | None = None,
    owned: Mapping[str, Iterable[str]] | None = None,
) -> dict[str, Any]:
    """Which object URL belongs to which identity, judged from what each reached.

    ``reached`` maps an identity name to the URLs it reached while signed in.
    An object URL (an identifier after a named collection, or an id-like query
    parameter) reached by exactly one identity is given to it; one reached by
    two or more is ``shared``. Static assets and other URLs are ignored.

    This is a hint, not proof: pass the URLs of ``owners`` to :func:`run_matrix`
    as ``require_marker_for``. ``markers_by_identity`` only orders the choice:
    an identity with markers is picked first, since only its objects can be
    reported. At most ``MAX_INFERRED`` owners are returned, chosen so that every
    identity and every path template has one URL before any template gets a
    second; the order is deterministic.

    ``owned`` maps an identity to object URLs it reached with an identifier
    the target gave it as its own (the user walk's ``owned``: its own basket id
    from its sign-in answer). Such a URL, claimed by one identity only, is that
    identity's whatever else reached it, comes first, and is listed under
    ``owned`` too: it is evidence, not a hint, so it needs no marker.

    Returns ``{"owners": {url: identity}, "owned": {url: identity}, "shared":
    [url], "per_identity": {name: objects only it reached}, "considered":
    number of object URLs}``.
    """
    claims: dict[str, set[str]] = {}
    for name, urls in owned.items() if isinstance(owned, Mapping) else ():
        if isinstance(name, str) and name:
            for url in _reached_urls(urls):
                if _object_template(url):
                    claims.setdefault(url, set()).add(name)
    evidenced = {url: next(iter(who)) for url, who in sorted(claims.items()) if len(who) == 1}
    holders: dict[str, set[str]] = {}
    names: list[str] = []
    if isinstance(reached, Mapping):
        for name, urls in reached.items():
            if not isinstance(name, str) or not name:
                continue
            names.append(name)
            for url in _reached_urls(urls):
                if _object_template(url):
                    holders.setdefault(url, set()).add(name)
    with_markers = {
        str(name)
        for name, values in (markers_by_identity or {}).items()
        if not isinstance(values, (str, bytes))
        and isinstance(values, Iterable)
        and any(str(v) for v in values)
    }
    unique = {url: next(iter(who)) for url, who in holders.items() if len(who) == 1}
    shared = sorted(url for url, who in holders.items() if len(who) > 1)
    per_identity = dict.fromkeys(sorted(set(names)), 0)
    for name in unique.values():
        per_identity[name] += 1

    # (template, url, identity), sorted; identities with markers first where it matters.
    pool = sorted(
        (_object_template(url), url, name) for url, name in unique.items() if url not in evidenced
    )
    chosen: dict[str, str] = {}
    used_templates: dict[str, int] = {}

    def take(item: tuple[str, str, str]) -> None:
        template, url, name = item
        chosen[url] = name
        used_templates[template] = used_templates.get(template, 0) + 1

    # 0. Objects an identity is known to own come first.
    for url, name in list(evidenced.items())[:MAX_INFERRED]:
        take((_object_template(url), url, name))

    def rank(name: str) -> tuple[int, str]:
        return (0 if name in with_markers else 1, name)

    # 1. One URL per identity, in a template not used yet where possible.
    for name in sorted({n for _t, _u, n in pool}, key=rank):
        if len(chosen) >= MAX_INFERRED:
            break
        mine = [item for item in pool if item[2] == name]
        fresh = [item for item in mine if item[0] not in used_templates]
        take((fresh or mine)[0])
    # 2. Then rounds over the templates: one more URL per template per round,
    # preferring the identity with the fewest URLs chosen so far.
    by_template: dict[str, list[tuple[str, str, str]]] = {}
    for item in pool:
        if item[1] not in chosen:
            by_template.setdefault(item[0], []).append(item)
    while len(chosen) < MAX_INFERRED and any(by_template.values()):
        for template in sorted(by_template, key=lambda t: (used_templates.get(t, 0), t)):
            items = by_template[template]
            if not items or len(chosen) >= MAX_INFERRED:
                continue
            if used_templates.get(template, 0) > min(
                used_templates.get(t, 0) for t, rest in by_template.items() if rest
            ):
                continue
            here = dict.fromkeys((n for _t, _u, n in items), 0)
            overall = dict(here)
            for url, name in chosen.items():
                if name in here:
                    overall[name] += 1
                    if _object_template(url) == template:
                        here[name] += 1
            best = min(
                items, key=lambda item: (here[item[2]], overall[item[2]], rank(item[2]), item[1])
            )
            items.remove(best)
            take(best)
    return {
        "owners": dict(sorted(chosen.items())),
        "owned": {url: name for url, name in sorted(chosen.items()) if url in evidenced},
        "shared": shared[:MAX_SHARED],
        "shared_total": len(shared),
        "per_identity": per_identity,
        "considered": len(holders),
    }


def is_privileged(role: str) -> bool:
    """Whether a declared ``role`` stands above an ordinary account (an admin, staff)."""
    return bool(_PRIVILEGED_ROLE.search(str(role or "")))


def privileged_functions(
    reached: Mapping[str, Iterable[str]], roles: Mapping[str, str]
) -> dict[str, str]:
    """Routes of privileged identities to ask for as the others: ``{url: identity}``.

    ``roles`` maps an identity to its declared role. A URL a privileged identity
    (an admin, staff: see ``_PRIVILEGED_ROLE``) reached is returned when its path
    names a privileged area (``/admin/``, ``/internal/``), whoever else was shown
    it, or when no ordinary identity was shown it and it is not an object URL
    (those are compared by owner). Pass the result to :func:`run_matrix` as
    ``functions``. A hint, not proof. At most ``MAX_FUNCTIONS``, one per path
    template, the named ones first. Empty without both kinds of identity.
    """
    if not isinstance(reached, Mapping) or not isinstance(roles, Mapping):
        return {}
    names = [name for name in reached if isinstance(name, str) and name]
    high = sorted(n for n in names if _PRIVILEGED_ROLE.search(str(roles.get(n) or "")))
    ordinary = [name for name in names if name not in high]
    if not high or not ordinary:
        return {}
    shown = {url for name in ordinary for url in _reached_urls(reached[name])}
    named: dict[str, tuple[str, str]] = {}
    alone: dict[str, tuple[str, str]] = {}
    for name in high:
        for url in sorted(_reached_urls(reached[name])):
            try:
                parts = urlsplit(url)
            except ValueError:
                continue
            if parts.scheme not in ("http", "https") or _STATIC.search(parts.path):
                continue
            template = _object_template(url)
            if _PRIVILEGED_PATH.search(parts.path):
                named.setdefault(template or url, (url, name))
            elif url not in shown and not template:
                alone.setdefault(url, (url, name))
    chosen = [*named.values(), *alone.values()][:MAX_FUNCTIONS]
    return dict(chosen)


# ── probe runs on the same objects that are not a GET ───────────────

#: Runs :func:`plan_access_probes` plans when the caller names no budget.
ACCESS_PROBE_BUDGET = 6
_PLACEHOLDER = re.compile(r"^(?:\{[^{}/]+\}|:[A-Za-z_]\w*|<[^<>/]+>)$")
_WRITE_ORDER = ("PATCH", "PUT", "POST")
# A text field whose value means nothing to the application: safe to overwrite and put back.
_HARMLESS_FIELD = re.compile(
    r"(?:^|[_-])(?:notes?|comments?|description|memo|remarks?|label|title|nickname|bio|summary)$",
    re.IGNORECASE,
)
# A POST that reads: the path says so.
_READ_PATH = re.compile(
    r"(?:^|[/._-])(?:search|query|export|lookup|find|filter|reports?|list|fetch|view|download"
    r"|preview|details?)(?:$|[/._-])",
    re.IGNORECASE,
)


def _record_template(url: str) -> str:
    """A recon URL with placeholders (``/orders/{orderId}``) as :func:`_object_template` writes it."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    segments = ["{id}" if _PLACEHOLDER.match(seg) else seg for seg in parts.path.split("/")]
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{'/'.join(segments)}"


def _references(url: str) -> dict[str, str]:
    """What an object URL says the object is called: ``{"orderid": "ord_…", "order": "ord_…"}``.

    From an id-like query parameter by its name, and from an identifier after a
    named collection by the collection's singular (``/orders/ord_…``).
    """
    parts = urlsplit(url)
    found: dict[str, str] = {}
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if _query_object(name, value):
            found.setdefault(_plain(name), value)
    segments = parts.path.split("/")
    for index in range(2, len(segments)):
        if _COLLECTION.match(segments[index - 1]) and _IDENTIFIER.match(segments[index]):
            stem = _plain(segments[index - 1])
            stem = stem[:-1] if stem.endswith("s") else stem
            found.setdefault(f"{stem}id", segments[index])
            found.setdefault(stem, segments[index])
    return found


def plan_access_probes(
    owners: Mapping[str, str],
    parameters: Iterable[Any],
    *,
    privileged: Iterable[str] = (),
    budget: int = ACCESS_PROBE_BUDGET,
) -> dict[str, Any]:
    """Probe runs that test the owned objects with something other than a ``GET``.

    ``owners`` maps an object URL to its identity (:func:`infer_owners`);
    ``parameters`` are recon's parameter attributes (``url``, ``method``,
    ``name``, ``location``, ``kind``, ``hints``, ``example``); ``privileged``
    names the identities that may be allowed anything. Planned, the writes first:

    ``idor_write``
        for a ``PATCH``/``PUT``/``POST`` operation on a templated URL that two
        identities each own an object of, and that takes a harmless text field
        (a note, a label): one identity changes the other's object.
    ``idor_read_body``
        for a ``POST`` whose path says it reads (search, export) and whose JSON
        body takes an id-like field that two identities' objects give a value
        for: one identity asks for the other's object.

    Nothing is sent here. Both probes change state or use ``POST``, so the
    gateway holds each run until the operator approves it. Returns
    ``{"steps": [...], "left_out": n}`` as :mod:`buggy.pipeline.sweep` plans do.
    """
    above = {str(name) for name in privileged}
    fields: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for entry in parameters:
        if isinstance(entry, Mapping) and entry.get("location") == "body" and entry.get("name"):
            key = (str(entry.get("method") or "").upper(), str(entry.get("url") or ""))
            fields.setdefault(key, []).append(entry)
    owned = sorted((str(url), str(who)) for url, who in owners.items())

    def pair(holders: dict[str, Any]) -> tuple[str, str] | None:
        """``(owner, actor)``: the actor is never privileged; an ordinary owner comes first."""
        actors = [who for who in holders if who not in above]
        for owner in sorted(holders, key=lambda who: (who in above, who)):
            rest = [who for who in actors if who != owner]
            if rest:
                return owner, rest[0]
        return None

    steps: list[dict[str, Any]] = []
    written: set[str] = set()
    for method in _WRITE_ORDER:
        for (verb, url), entries in sorted(fields.items()):
            template = _record_template(url)
            if verb != method or "{id}" not in template or template in written:
                continue
            names = sorted(
                str(e["name"])
                for e in entries
                if _HARMLESS_FIELD.search(str(e["name"]))
                and str(e.get("kind") or "string") == "string"
                and "." not in str(e["name"])
                and "[" not in str(e["name"])
            )
            holders: dict[str, str] = {}
            for object_url, who in owned:
                if _object_template(object_url) == template:
                    holders.setdefault(who, object_url)
            chosen = pair(holders) if names else None
            if chosen is None:
                continue
            owner, actor = chosen
            written.add(template)
            steps.append(
                {
                    "probe": "idor_write",
                    "host": urlsplit(url).netloc.lower(),
                    "params": {
                        "url": holders[owner],
                        "own_url": holders[actor],
                        "owner": owner,
                        "identity": actor,
                        "method": method,
                        "field": names[0],
                    },
                    "why": f"{method} {urlsplit(url).path}: one account's object, changed as another",
                }
            )
    known: dict[str, dict[str, str]] = {}
    for object_url, who in owned:
        for name, value in _references(object_url).items():
            known.setdefault(name, {}).setdefault(who, value)
    for (verb, url), entries in sorted(fields.items()):
        if (
            verb != "POST"
            or "{id}" in _record_template(url)
            or not _READ_PATH.search(urlsplit(url).path)
        ):
            continue
        for entry in sorted(entries, key=lambda e: str(e["name"])):
            name = str(entry["name"])
            values = known.get(_plain(name.rsplit(".", 1)[-1]), {})
            chosen = (
                pair(values)
                if "id-like" in (entry.get("hints") or []) and "[" not in name
                else None
            )
            if chosen is None:
                continue
            owner, actor = chosen
            body: dict[str, Any] = {}
            for other in entries:  # the other fields of the operation, as recon saw them
                example = str(other.get("example") or "")
                if (
                    other is not entry
                    and example
                    and "<redacted>" not in example
                    and "[" not in str(other["name"])
                ):
                    body = set_path(body, str(other["name"]), example)
            numeric = str(entry.get("kind") or "") in ("integer", "number")
            wanted, own = (
                int(v) if numeric and v.isdigit() else v for v in (values[owner], values[actor])
            )
            steps.append(
                {
                    "probe": "idor_read_body",
                    "host": urlsplit(url).netloc.lower(),
                    "params": {
                        "url": url,
                        "method": "POST",
                        "body": set_path(body, name, wanted),
                        "field": name,
                        "own_value": own,
                        "owner": owner,
                        "identity": actor,
                    },
                    "why": f"POST {urlsplit(url).path}: one account's object, named in the body by another",
                }
            )
            break
    kept = steps[: max(0, int(budget))]
    return {"steps": kept, "left_out": len(steps) - len(kept)}


# ── candidates ──────────────────────────────────────────────────────


def normalized_endpoint(url: str) -> str:
    """The endpoint a finding id is computed over: lower-case scheme and host, no
    query, numeric and UUID path segments replaced with ``{id}``."""
    parts = urlsplit(url)
    path = "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in parts.path.split("/"))
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{path}"


def finding_id(engagement: str, vuln_class: str, endpoint: str, parameter: str = "") -> str:
    material = f"{engagement}|{vuln_class}|{normalized_endpoint(endpoint)}|{parameter}"
    return "F-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]


def _assertion(
    capture: Capture, identity: str, contains: list[str], same_as: str = ""
) -> dict[str, Any]:
    return {
        "capture_id": capture.id,
        "identity": identity,
        "expect": {
            "status": capture.status,
            "body_contains": contains,
            "body_not_contains": [],
            "differs_from": "",
            "same_as": same_as,
        },
    }


def _steady_values(mine: Capture, other: Capture, noise: frozenset[str]) -> list[str]:
    """Up to five values of the owner's steady fields that ``other`` repeats verbatim:
    what a replay can look for when a volatile field rules ``same_as`` out."""
    body = text(other)
    shared = _steady(mine, noise) & _steady(other, noise)
    values = {json.loads(value) for _path, value in shared if value.startswith('"')}
    found = [v for v in values if len(v) >= 6 and v in body]
    return sorted(found, key=lambda v: (-len(v), v))[:5]


def _candidate(
    engagement: str,
    target: _Target,
    verdict: dict[str, Any],
    captures: dict[str, Capture],
    strings: tuple[str, ...],
    function: bool = False,
) -> dict[str, Any]:
    """``function``: the URL is a privileged identity's route, not somebody's object."""
    owner = verdict["owner"]
    mine = captures[owner]
    exposed: list[str] = verdict["exposed_to"]
    noise = frozenset(verdict.get("volatile") or ())
    without_credentials = ANONYMOUS in exposed
    assertions = [_assertion(mine, owner, _hits(mine, strings))]
    seen: list[str] = []
    for who in exposed:
        capture = captures[who]
        score = _like(mine, capture, noise)
        # A replay compares whole bodies: same_as only holds without volatile fields.
        alike = mine.response_bytes > 0 and similarity(mine, capture) >= SAME
        hits = _hits(capture, strings)
        contains = hits if alike or not noise else [*hits, *_steady_values(mine, capture, noise)]
        assertions.append(
            _assertion(
                capture,
                "" if who == ANONYMOUS else who,
                list(dict.fromkeys(contains)),
                same_as=mine.id if alike else "",
            )
        )
        name = "a request without credentials" if who == ANONYMOUS else f"identity {who!r}"
        proof = f"similarity {score} to the owner's response"
        if noise:
            proof += f" outside {len(noise)} field(s) that change on every request"
        if hits:
            proof += f", {len(hits)} owner marker(s) in the body"
        seen.append(f"{name} (HTTP {capture.status}, {proof}, {capture.id})")
    path = urlsplit(normalized_endpoint(target.url)).path or "/"
    now = time.time()
    title = f"Broken access control on {target.method} {path}"
    cwe = "CWE-862" if without_credentials else "CWE-639"
    description = (
        f"{target.method} {target.url} belongs to identity {owner!r} ({mine.id}, "
        f"HTTP {mine.status}). The same object was returned to " + "; ".join(seen) + "."
    )
    if function:
        title = f"Privileged function open to an ordinary account: {target.method} {path}"
        cwe = "CWE-285"
        description = (
            f"{target.method} {target.url} is answered to the privileged identity {owner!r} "
            f"({mine.id}, HTTP {mine.status}) and refused without credentials. The same "
            "content was returned to " + "; ".join(seen) + ", whose role is not privileged."
        )
    return {
        "id": finding_id(engagement, VULN_CLASS, target.url),
        "engagement": engagement,
        "title": title,
        "class": VULN_CLASS,
        "cwe": cwe,
        "severity": "high",
        "endpoint": target.url,
        "method": target.method,
        "parameter": "",
        "source": SOURCE,
        "description": description,
        "remediation": REMEDIATION_FUNCTION if function else REMEDIATION,
        "assertions": assertions,
        "status": "candidate",
        "verification": {"at": 0.0, "replay_capture_ids": [], "reasons": []},
        "grade": None,
        "grade_reasons": [],
        "created_at": now,
        "updated_at": now,
    }


# ── the run ─────────────────────────────────────────────────────────


def _cell(capture: Capture, mine: Capture | None, strings: tuple[str, ...]) -> dict[str, Any]:
    score: float | None = None
    if mine is not None and mine.status is not None and capture.status is not None:
        score = 1.0 if capture is mine else similarity(mine, capture)
    cell: dict[str, Any] = {
        "status": capture.status,
        "bytes": capture.response_bytes,
        "sha256": capture.response_sha256,
        "capture_id": capture.id,
        "similarity_to_owner": score,
    }
    if strings:
        cell["markers_found"] = _hits(capture, strings)
    if capture.error:
        cell["error"] = capture.error
    return cell


def run_matrix(
    gateway: CaptureGateway,
    sessions: SessionManager | None,
    engagement: str,
    urls: Iterable[Any],
    *,
    identities: Iterable[Any],
    owners: Mapping[str, str] | None = None,
    include_anonymous: bool = True,
    markers: Mapping[str, Iterable[str]] | None = None,
    max_requests: int = 300,
    require_marker_for: Iterable[str] = (),
    functions: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Ask for every URL as every identity and report who received whose data.

    ``sessions`` is the gateway's session manager (``None`` = ``gateway.sessions``);
    it is used to open each identity's session once, so that a login that fails is
    not retried for every URL. ``identities`` are names of declared identities.
    ``owners`` maps a URL to the name of the identity it belongs to; a URL not
    listed there is matched against the identities' ``owner_of`` patterns.
    ``markers`` maps an identity name (strings unique to that identity's data) or
    a URL (strings unique to that URL's private content) to a list of strings.
    The identities' own declared ``markers`` are used too; an entry of ``markers``
    for the same identity replaces them.
    ``require_marker_for`` lists URLs (or ``"HEAD <url>"`` keys) whose owner was
    inferred (see :func:`infer_owners`): for those, ``broken_access`` needs one of
    the owner's markers in the owner's response and in the other response, and the
    verdict is ``inconclusive`` when the owner has none or its response lacks them.

    An identity whose declared ``role`` is privileged (an admin, staff) is expected
    to read an ordinary account's object: it is not asked for one, and what its
    walk was answered with does not make an ordinary account's identifier shared.
    ``functions`` maps a URL to the privileged identity that reached it (see
    :func:`privileged_functions`). Such a URL is asked first, as that identity,
    as every identity that is not privileged and without credentials:
    ``broken_access`` when an ordinary identity gets the privileged one's content
    on a route that is for privileged accounts (:func:`_judge_function`). Its
    verdict carries ``"kind": "function"``.

    Each URL costs one request per identity, one more for its owner (asked twice
    to see that the page is stable) and one without credentials; a
    ``broken_access`` proved by likeness costs one more (the control). A login made to
    open a session counts as a request; a renewal the gateway performs itself after
    a 401 is not seen here. At ``max_requests`` nothing more is sent and
    ``truncated`` is set.
    """
    if sessions is None:
        sessions = gateway.sessions
    targets, skipped = _targets(urls)
    usable, unavailable = _identities(gateway, engagement, identities)
    if isinstance(require_marker_for, (str, bytes)):
        raise TypeError("require_marker_for must be a list of URLs")
    strings_for = {name: ident.markers for name, ident in usable.items() if ident.markers}
    strings_for.update(_markers(markers))
    inferred = {str(url).strip() for url in require_marker_for if str(url).strip()}
    high = frozenset(n for n, ident in usable.items() if _PRIVILEGED_ROLE.search(ident.role))
    if inferred:
        known = {name: strings_for.get(name, ()) for name in usable}
        for name, ids in _own_identifiers(gateway, engagement, known, high).items():
            strings_for[name] = tuple(dict.fromkeys([*known[name], *ids]))
    if functions is not None and not isinstance(functions, Mapping):
        raise TypeError("functions must map a URL to the privileged identity that reached it")
    actors = {str(url).strip(): str(who) for url, who in (functions or {}).items() if url}
    targets = [
        *(_Target(url, "GET", url) for url in actors),
        *(target for target in targets if target.key not in actors),
    ]
    run = _Run(gateway, sessions, engagement, max(0, int(max_requests)), unavailable=unavailable)

    matrix: dict[str, dict[str, dict[str, Any]]] = {}
    asked: dict[str, dict[str, Capture]] = {}
    verdicts: dict[str, dict[str, Any]] = {}
    found: list[tuple[_Target, dict[str, Capture], tuple[str, ...]]] = []
    public: list[str] = []

    for target in targets:
        if run.truncated or run.requests >= run.max_requests:
            run.truncated = True
            skipped.append(
                {
                    "url": target.url,
                    "method": target.method,
                    "reason": "not requested: max_requests was reached",
                }
            )
            continue
        actor = actors.get(target.key, "")
        if not actor:
            owner, problem = _owner(target, owners, usable)
        elif actor not in high:
            owner, problem = "", f"{actor!r} is not a usable identity with a privileged role"
        elif len(high) == len(usable):
            owner, problem = "", "no identity without a privileged role to ask as"
        else:
            owner, problem = actor, ""
        if problem:
            skipped.append({"url": target.url, "method": target.method, "reason": problem})
            continue
        # A privileged identity's own marker on its route proves nothing: likeness decides.
        strings = tuple(
            dict.fromkeys(
                [
                    *strings_for.get(owner, ()),
                    *strings_for.get(target.url, ()),
                    *strings_for.get(target.key, ()),
                ]
                if not actor
                else ()
            )
        )
        order = [owner] if owner else []
        # Not asked: a privileged identity for an ordinary one's object (it may read
        # it), nor another privileged identity for a privileged route.
        order += [
            name
            for name in usable
            if name != owner and (name not in high or (owner in high and not actor) or not owner)
        ]
        if include_anonymous:
            order.append(ANONYMOUS)

        captures: dict[str, Capture] = {}
        repeat: Capture | None = None
        complete = True
        try:
            for who in order:
                role = "owner" if who == owner else "not the owner" if owner else "no known owner"
                label = "no credentials" if who == ANONYMOUS else f"as {who} ({role})"
                capture = run.ask(target, who, label)
                if capture is None:
                    continue
                if capture.status == 405 and not captures:
                    raise _Skip(
                        f"the server does not allow {target.method} here (HTTP 405), and the "
                        "matrix sends nothing else",
                        capture.id,
                    )
                captures[who] = capture
                if who == owner and ok(capture):
                    repeat = run.ask(target, who, f"as {who} (owner, again: is the page stable?)")
        except _BudgetSpent:
            complete = False
        except _Skip as skip:
            entry = {"url": target.url, "method": target.method, "reason": skip.reason}
            if skip.capture_id:
                entry["capture_id"] = skip.capture_id
            skipped.append(entry)
            continue
        if not captures:
            skipped.append(
                {
                    "url": target.url,
                    "method": target.method,
                    "reason": "not requested: max_requests was reached"
                    if not complete
                    else "not requested: no identity could be used",
                }
            )
            continue

        mine = captures.get(owner) if owner else None
        row = {who: _cell(capture, mine, strings) for who, capture in captures.items()}
        if owner and repeat is not None:
            row[owner]["repeat_capture_id"] = repeat.id
        matrix[target.key] = row
        asked[target.key] = captures
        if actor:
            verdict = _judge_owned(owner, captures, repeat, (), complete)
            _judge_function(verdict, target, captures, {n: strings_for.get(n, ()) for n in usable})
        elif owner:
            needs_marker = target.url in inferred or target.key in inferred
            verdict = _judge_owned(
                owner,
                captures,
                repeat,
                strings,
                complete,
                strings_for.get(owner, ()) if needs_marker else None,
            )
        else:
            verdict = _judge_unowned(captures, strings, complete)
        verdicts[target.key] = verdict
        if verdict["verdict"] == "broken_access":
            _control(run, target, verdict, captures, strings)
        if verdict["verdict"] == "broken_access":
            found.append((target, captures, strings))
        elif verdict["verdict"] == "public":
            public.append(target.key)

    # Likeness to content that another owner gets for its own object of the same
    # kind (every account's fee table, a page of defaults) shows no exposure:
    # nothing in it is the owner's.
    url_of = {target.key: target.url for target in targets}
    candidates: list[dict[str, Any]] = []
    for target, captures, strings in found:
        verdict = verdicts[target.key]
        owner = verdict["owner"]
        function = verdict.get("kind") == "function"
        peer = ""
        if not function and not any(_hits(captures[who], strings) for who in verdict["exposed_to"]):
            template = _object_template(target.url)
            for key, other in verdicts.items() if template else ():
                theirs = asked[key].get(other["owner"])
                if (
                    other["owner"] in ("", owner)
                    or other.get("kind") == "function"
                    or theirs is None
                    or not ok(theirs)
                    or _object_template(url_of[key]) != template
                ):
                    continue
                noise = frozenset(verdict["volatile"]) | frozenset(other.get("volatile") or ())
                if _like(captures[owner], theirs, noise) >= 1.0:
                    peer = (
                        f"{other['owner']} gets the same content for its own object ({theirs.id})"
                    )
                    break
        if peer:
            verdict["verdict"] = "inconclusive"
            verdict["reason"] = f"{verdict['reason']}, but {peer}, so nothing in it is {owner}'s"
            verdict["exposed_to"] = []
        else:
            candidates.append(_candidate(engagement, target, verdict, captures, strings, function))

    # A refusal shows enforcement only when the server knew who was asking: an
    # identity whose session has ended is refused like a request without credentials.
    signed_out: list[str] = []
    if include_anonymous:
        recognised = _recognised(asked)
        for key, verdict in verdicts.items():
            unknown = [
                who
                for who in asked[key]
                if who not in (verdict["owner"], ANONYMOUS) and who not in recognised
            ]
            signed_out += [who for who in unknown if who not in signed_out]
            if verdict["verdict"] == "enforced" and unknown:
                verdict["verdict"] = "inconclusive"
                verdict["reason"] = (
                    f"{', '.join(unknown)} was answered like a request without credentials on "
                    "every URL of this run: nothing shows its session was accepted (signed out "
                    "or expired?), so its refusals prove nothing"
                )

    return {
        "engagement": engagement,
        "identities": [name for name in usable if name not in run.unavailable],
        "matrix": matrix,
        "verdicts": verdicts,
        "candidates": candidates,
        "public": public,
        "skipped": skipped,
        "skipped_identities": dict(run.unavailable),
        "signed_out": signed_out,
        "requests": run.requests,
        "truncated": run.truncated,
    }


__all__ = [
    "ANONYMOUS",
    "DIFFERENT",
    "METHODS",
    "PROBE",
    "SAME",
    "VERDICTS",
    "MAX_INFERRED",
    "ACCESS_PROBE_BUDGET",
    "MAX_FUNCTIONS",
    "finding_id",
    "infer_owners",
    "is_privileged",
    "normalized_endpoint",
    "plan_access_probes",
    "privileged_functions",
    "query_objects",
    "run_matrix",
]
