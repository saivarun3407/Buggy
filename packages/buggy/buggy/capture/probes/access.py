"""Access control on requests that are not a plain GET.

``idor_write``: one test account changes a harmless text field of an object that
belongs to another, and the owner reads the object back. ``idor_read_body``: one
test account asks, in a JSON request body, for an object another account owns.

Both run as the account that should be refused (the run's ``identity``); the
owner only ever sends ``GET``. Every request goes through the gateway under the
run's approval, so where the engagement requires approval nothing is sent until
the operator allows the run. A write is undone by the same account when it took
effect; ``DELETE`` is never sent.
"""

from __future__ import annotations

import json
import secrets
from typing import Any

from buggy.capture.probes.base import (
    Context,
    ProbeInputError,
    ProbeResult,
    _leaves,
    json_of,
    ok,
    require,
    set_path,
    text,
)
from buggy.capture.store import Capture

WRITE_METHODS = ("PATCH", "PUT", "POST")
DENIED = frozenset({401, 403, 404})
# Two JSON answers have the same shape when this share of their leaf paths is common.
SAME_SHAPE = 0.8
REMEDIATION = (
    "Authorise every object access against the authenticated caller server-side, for every "
    "method and wherever the identifier travels (path, query, body); do not rely on "
    "identifiers being unguessable."
)


def _send(ctx: Context, who: str, method: str, url: str, note: str, body: Any = None) -> Capture:
    """One request of the run as ``who`` (``""`` = without credentials)."""
    return ctx.gateway.send(
        ctx.engagement,
        method,
        url,
        headers=None if body is None else {"Content-Type": "application/json"},
        body=None if body is None else json.dumps(body),
        note=note,
        probe=ctx.probe,
        grant=ctx.grant,
        identity=who,
    )


def _accounts(ctx: Context, params: dict[str, Any]) -> tuple[str, str, str]:
    """``(actor, owner, problem)``: who is refused if the server is right, and whose object it is."""
    from buggy.capture.authz_matrix import is_privileged  # noqa: PLC0415 - import cycle

    actor, owner = ctx.identity, str(params["owner"]).strip()
    if not actor:
        raise ProbeInputError("identity is required: the test account that should be refused")
    if owner == actor:
        raise ProbeInputError("owner must be another declared test account than identity")
    ctx.gateway.check_identity(ctx.engagement, owner)
    roles = {name: ctx.gateway.identities.get(ctx.engagement, name).role for name in (actor, owner)}
    if is_privileged(roles[actor]) and not is_privileged(roles[owner]):
        return actor, owner, f"{actor} has a privileged role and may be allowed to do this"
    return actor, owner, ""


def _holder(document: Any, field: str) -> dict[str, Any] | None:
    """The first JSON object in ``document`` that holds ``field`` as a string."""
    if isinstance(document, dict):
        if isinstance(document.get(field), str):
            return document
        document = list(document.values())
    if isinstance(document, list):
        for child in document:
            found = _holder(child, field)
            if found is not None:
                return found
    return None


def _value(capture: Capture, field: str) -> str | None:
    holder = _holder(json_of(capture), field) if ok(capture) else None
    return None if holder is None else holder[field]


def idor_write(ctx: Context, params: dict[str, Any]) -> ProbeResult:
    """Can one account change a text field of another account's object?"""
    require(params, "url", "own_url", "owner", "field")
    method = str(params.get("method") or "PATCH").upper()
    if method not in WRITE_METHODS:
        raise ProbeInputError(f"method must be one of {', '.join(WRITE_METHODS)}")
    url, own_url, field = str(params["url"]), str(params["own_url"]), str(params["field"])
    actor, owner, problem = _accounts(ctx, params)
    evidence: list[str] = []
    details: dict[str, Any] = {"method": method, "parameter": field, "owner": owner}

    def result(vulnerable: bool | None, summary: str, cwe: str = "CWE-639") -> ProbeResult:
        return ProbeResult(
            "idor_write", "access_control", cwe, vulnerable, summary, evidence, details, REMEDIATION
        )

    if problem:
        return result(None, f"{problem}; not sent")

    def read(who: str, where: str, note: str) -> Capture:
        capture = _send(ctx, who, "GET", where, note)
        evidence.append(capture.id)
        return capture

    def write(who: str, where: str, document: Any, value: str, note: str) -> Capture:
        # PUT replaces the object: everything else in it is sent back unchanged.
        body = {**document, field: value} if method == "PUT" else {field: value}
        capture = _send(ctx, who, method, where, note, body)
        evidence.append(capture.id)
        return capture

    theirs = read(owner, url, f"the owner {owner} reads its object")
    mine = read(actor, own_url, f"{actor} reads its own object")
    original, own_original = _value(theirs, field), _value(mine, field)
    if original is None or own_original is None:
        return result(None, f"no text field {field!r} in both objects as their owners read them")
    their_doc, own_doc = _holder(json_of(theirs), field), _holder(json_of(mine), field)

    # Control: the request works on the account's own object.
    own_mark = f"buggy-{secrets.token_hex(4)}"
    control = write(actor, own_url, own_doc, own_mark, f"control: {actor} changes its own object")
    if _value(read(actor, own_url, "control: read back"), field) != own_mark:
        details["control_status"] = control.status
        return result(
            None,
            f"{method} does not change {field!r} on the account's own object (HTTP "
            f"{control.status}), so a refusal on another's would prove nothing",
        )

    marks = {who: f"buggy-{secrets.token_hex(4)}" for who in ("", actor)}
    seen: dict[str, str | None] = {}
    for who in ("", actor):
        label = f"as {who}" if who else "without credentials"
        sent = write(who, url, their_doc, marks[who], f"{label}: change {owner}'s object")
        details["status_as_actor" if who else "status_without_credentials"] = sent.status
        seen[who] = _value(read(owner, url, f"{owner} reads its object back"), field)
    changed = [who for who in ("", actor) if seen[who] == marks[who]]
    # The same account puts both objects back; the owner checks its own.
    if seen[actor] != original:
        write(actor, url, their_doc, original, "restore the owner's value")
        details["restored"] = _value(read(owner, url, "the owner reads it once more"), field) == (
            original
        )
    write(actor, own_url, own_doc, own_original, "restore the account's own value")

    undone = "" if details.get("restored", True) else "; THE OWNER'S VALUE COULD NOT BE RESTORED"
    if not changed and "restored" in details:
        return result(
            None,
            f"{owner}'s {field!r} did not read back as before, nor as the value sent; cannot "
            f"tell{undone}",
        )
    if not changed:
        status = details["status_as_actor"]
        return result(
            False,
            f"{actor}'s {method} was refused (HTTP {status})"
            if status in DENIED
            else f"{actor}'s {method} was answered HTTP {status} and {owner}'s object did not change",
        )
    if "" in changed:
        return result(
            True,
            f"a {method} without credentials changed {field!r} of {owner}'s object, as {owner} "
            f"read it back{undone}",
            "CWE-306",
        )
    return result(
        True,
        f"{actor} changed {field!r} of {owner}'s object with {method}, as {owner} read it "
        f"back; the same request without credentials changed nothing{undone}",
    )


def _strings(capture: Capture) -> dict[str, str]:
    """``{leaf path: value as text}`` of a JSON answer; ``{}`` when it is not one."""
    document = json_of(capture)
    if not isinstance(document, (dict, list)):
        return {}
    return {path: str(json.loads(value)) for path, value in _leaves(document)}


def idor_read_body(ctx: Context, params: dict[str, Any]) -> ProbeResult:
    """Does a read sent with POST return another account's object named in its JSON body?"""
    require(params, "url", "body", "field", "own_value", "owner")
    if not isinstance(params["body"], dict):
        raise ProbeInputError("body must be a JSON object")
    url, field, body = str(params["url"]), str(params["field"]), params["body"]
    cursor: Any = body
    for part in field.split("."):
        cursor = cursor.get(part) if isinstance(cursor, dict) else None
    wanted, own = ("" if cursor is None else str(cursor)), str(params["own_value"])
    if not wanted or wanted == own:
        raise ProbeInputError("body must hold the owner's identifier at field, and not own_value")
    actor, owner, problem = _accounts(ctx, params)
    evidence: list[str] = []
    details: dict[str, Any] = {"method": "POST", "parameter": field, "owner": owner}

    def result(vulnerable: bool | None, summary: str) -> ProbeResult:
        return ProbeResult(
            "idor_read_body", "access_control", "CWE-639", vulnerable, summary, evidence, details,
            REMEDIATION,
        )  # fmt: skip

    if problem:
        return result(None, f"{problem}; not sent")

    def ask(who: str, value: Any, note: str) -> Capture:
        capture = _send(ctx, who, "POST", url, note, set_path(body, field, value))
        evidence.append(capture.id)
        return capture

    # Control: what the account gets for its own object, twice (some of it changes every time).
    mine = ask(actor, params["own_value"], f"control: {actor} asks for its own object")
    if not ok(mine) or own not in text(mine):
        return result(
            None, f"{actor} is not answered with its own object (HTTP {mine.status}); cannot tell"
        )
    again = ask(actor, params["own_value"], "control: again, to see what changes by itself")
    theirs = ask(actor, cursor, f"as {actor}: ask for {owner}'s object")
    nobody = ask("", cursor, f"without credentials: ask for {owner}'s object")
    details.update(status_as_actor=theirs.status, status_without_credentials=nobody.status)
    if not ok(theirs):
        return result(
            False, f"{actor}'s request for {owner}'s object was refused (HTTP {theirs.status})"
        )

    first, second, got = _strings(mine), _strings(again), _strings(theirs)
    if first and got:
        steady = {path: value for path, value in first.items() if second.get(path) == value}
        own_at = [path for path, value in steady.items() if value == own]
        shape = len(steady.keys() & got.keys()) / max(1, len(steady.keys() | got.keys()))
        other = [p for p in steady if p not in own_at and p in got and got[p] != steady[p]]
        details.update(shape=round(shape, 3), fields_that_differ=len(other))
        # The answer is an object like the account's own, with the owner's identifier
        # wherever its own has its own, and other content.
        exposed = (
            bool(own_at)
            and shape >= SAME_SHAPE
            and all(got.get(path) == wanted for path in own_at)
            and bool(other)
        )
        public = ok(nobody) and all(_strings(nobody).get(path) == wanted for path in own_at)
    else:
        ratio = len(text(theirs)) / max(1, len(text(mine)))
        exposed = wanted in text(theirs) and wanted not in text(mine) and 0.5 <= ratio <= 2
        public = ok(nobody) and wanted in text(nobody)
    if own in text(theirs):
        exposed = False  # the caller's own object came back, whatever was asked for
    if not exposed:
        return result(
            False,
            f"{actor} was answered HTTP {theirs.status}, but not with an object like its own "
            f"that carries {owner}'s identifier",
        )
    if public:
        return result(
            None, "the same object is returned without credentials: public, or open to anybody"
        )
    return result(
        True,
        f"{actor} asked for {owner}'s object in the request body ({field}) and received it: an "
        f"object shaped like its own, with {owner}'s identifier and other content; without "
        f"credentials the request was answered HTTP {nobody.status}",
    )
