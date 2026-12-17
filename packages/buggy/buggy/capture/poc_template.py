"""Standalone self-checking proof-of-concept runner for one finding.

This module is both real code, unit-tested in-process, and the template whose
source :func:`buggy.capture.export.to_poc_script` copies into each finding's
``poc.py`` with ``POC`` filled in. A generated ``poc.py`` is zero-dependency: it
imports only the standard library, so a triager can run it with nothing but
Python 3. It re-sends the steps that proved the finding, re-extracts the dynamic
values each step needs from the last response (no hard-coded ids), checks the
recipe's control and vulnerable_if conditions, prints ``[VULNERABLE]`` or
``[FIXED]`` and exits ``0`` or ``1`` (``2`` when a control or a precondition
could not be met, so the check is inconclusive). It never prints ``[FIXED]`` for
an answer that is not the application's verdict: a missing ``BUGGY_AUTH_*``
variable, a rate limit or gateway error (408/429/502/503/504, retried first on a
read-only step) and a 401 to a supplied session are ``[INCONCLUSIVE]``, because a
triager who reads "fixed" closes the report. A finding with no vulnerable_if
condition at all (a browser-only or out-of-band proof) is ``[INCONCLUSIVE]`` too:
there is nothing an HTTP replay can check, so it never prints ``[VULNERABLE]``.

Credentials are never baked in. For each identity the steps use, set
``BUGGY_AUTH_<IDENTITY>`` to the header line(s) that authenticate it, one
``Name: value`` per line, e.g. ``BUGGY_AUTH_ALICE='Cookie: session=...'``.
``<IDENTITY>`` is the identity upper-cased with every run of characters outside
``A-Z0-9`` turned into ``_``, so ``user-a@x.io`` is ``BUGGY_AUTH_USER_A_X_IO``.

Redirects are not followed (an open-redirect check reads the 3xx itself), an
anonymous ``keep_cookies`` run carries the cookies the target set it, and a step
may upload files (``multipart/form-data``) or fire several copies at once (a
race). Standard library only: a triager runs it with nothing but Python 3.
"""

from __future__ import annotations

import base64
import difflib
import email.message
import json
import os
import re
import secrets
import string
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar, DefaultCookiePolicy
from types import SimpleNamespace
from typing import Any

# export.to_poc_script replaces the next line with the finding's data.
POC: dict[str, Any] = {}

_PIPES = {
    "urlencode": lambda v: urllib.parse.quote(v, safe=""),
    "b64": lambda v: base64.b64encode(v.encode()).decode("ascii"),
    "b64url": lambda v: base64.urlsafe_b64encode(v.encode()).rstrip(b"=").decode("ascii"),
    "json": lambda v: json.dumps(v)[1:-1],
    "lower": str.lower,
    "upper": str.upper,
}
_PLACEHOLDER = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
_MAX_VALUE = 4096
_SCAN = 256 * 1024
_SAME_AS_MIN = 0.95
_DIFFERS_BELOW = 0.80
_TIMEOUT = 30
# Answers of the infrastructure, not of the application: retried on a read-only
# step, and never read as "fixed".
_TRANSIENT = frozenset({408, 429, 502, 503, 504})
_RETRIES = 2
_RETRY_PAUSE = 2.0
_MAX_RETRY_PAUSE = 10.0
_READ_ONLY = frozenset({"GET", "HEAD", "OPTIONS"})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow 3xx, so the PoC sees the redirect the gateway recorded."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


# A 3xx comes back as that response (an open-redirect check reads its Location),
# the way CaptureGateway's own opener records it rather than chasing the redirect.
_OPENER = urllib.request.build_opener(_NoRedirect)


def builtins() -> dict[str, str]:
    alphabet = string.ascii_lowercase + string.digits
    return {
        "rand": "".join(secrets.choice(alphabet) for _ in range(8)),
        "ts": str(int(time.time())),
    }


def render(template: str, variables: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        parts = [part.strip() for part in match.group(1).split("|")]
        value = variables.get(parts[0], "")
        for pipe in parts[1:]:
            transform = _PIPES.get(pipe)
            if transform is not None:
                value = transform(value)
        return value

    return _PLACEHOLDER.sub(replace, template)


def render_body(body: Any, variables: dict[str, str]) -> Any:
    if isinstance(body, str):
        return render(body, variables)
    if isinstance(body, dict):
        return {render(str(k), variables): render_body(v, variables) for k, v in body.items()}
    if isinstance(body, list):
        return [render_body(item, variables) for item in body]
    return body


def json_path(document: Any, path: str) -> tuple[bool, Any]:
    cursor = document
    for part in path.split(".") if path else []:
        if isinstance(cursor, dict) and part in cursor:
            cursor = cursor[part]
        elif isinstance(cursor, list) and part.lstrip("-").isdigit():
            index = int(part)
            if not -len(cursor) <= index < len(cursor):
                return False, None
            cursor = cursor[index]
        else:
            return False, None
    return True, cursor


def _loads(body: str) -> Any:
    try:
        return json.loads(body)
    except ValueError:
        return None


def _as_value(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def _leaves(document: Any, path: str = "") -> list[tuple[str, str]]:
    if isinstance(document, dict):
        if not document:
            return [(path, "{}")]
        return [leaf for k, v in document.items() for leaf in _leaves(v, f"{path}/{k}")]
    if isinstance(document, list):
        if not document:
            return [(path, "[]")]
        return [leaf for n, v in enumerate(document) for leaf in _leaves(v, f"{path}/{n}")]
    return [(path, json.dumps(document, sort_keys=True))]


def _json_similarity(left: str, right: str) -> float | None:
    a, b = _loads(left), _loads(right)
    if not isinstance(a, (dict, list)) or not isinstance(b, (dict, list)):
        return None
    first, second = Counter(_leaves(a)), Counter(_leaves(b))
    total = max(sum(first.values()), sum(second.values()))
    return sum((first & second).values()) / total if total else 1.0


def similarity(left: str, right: str) -> float:
    left, right = left[:20000], right[:20000]
    if left == right:
        return 1.0
    structured = _json_similarity(left, right)
    if structured is not None:
        return round(structured, 3)
    matcher = difflib.SequenceMatcher(None, left, right, autojunk=False)
    upper = matcher.quick_ratio()
    if upper < 0.5:
        return round(upper, 3)
    if len(left) > 4000 or len(right) > 4000:
        left_lines, right_lines = left.splitlines(), right.splitlines()
        if min(len(left_lines), len(right_lines)) >= 30:
            matcher = difflib.SequenceMatcher(None, left_lines, right_lines, autojunk=False)
        else:
            matcher = difflib.SequenceMatcher(None, left[:4000], right[:4000], autojunk=False)
    return round(matcher.ratio(), 3)


def extract(rule: dict[str, str], response: dict[str, Any]) -> str | None:
    source = rule["from"]
    if source == "status":
        return None if response["status"] is None else str(response["status"])
    if source == "header":
        wanted = rule["name"].lower()
        for name, value in response["headers"].items():
            if name.lower() == wanted:
                return value.split("\n")[0][:_MAX_VALUE]
        return None
    if source == "json":
        found, value = json_path(_loads(response["body"]), rule["path"])
        return _as_value(value)[:_MAX_VALUE] if found and value is not None else None
    match = re.search(rule["pattern"], response["body"][:_SCAN])
    if match is None:
        return None
    return (match.group(1) if match.groups() else match.group(0) or "")[:_MAX_VALUE]


def condition_holds(
    condition: dict[str, Any], responses: dict[str, dict[str, Any]], variables: dict[str, str]
) -> bool:
    response = responses.get(condition["step"])
    if response is None or response["status"] is None:
        return False
    body = response["body"][:_SCAN]
    if "status" in condition:
        return response["status"] in condition["status"]
    if "body_contains" in condition:
        return render(condition["body_contains"], variables) in body
    if "body_not_contains" in condition:
        return render(condition["body_not_contains"], variables) not in body
    if "same_as" in condition:
        other = responses.get(condition["same_as"])
        return (
            other is not None
            and other["status"] is not None
            and (similarity(body, other["body"][:_SCAN]) >= _SAME_AS_MIN)
        )
    if "differs_from" in condition:
        other = responses.get(condition["differs_from"])
        return (
            other is not None
            and other["status"] is not None
            and (
                similarity(body, other["body"][:_SCAN]) < _DIFFERS_BELOW
                or response["status"] != other["status"]
            )
        )
    found, value = json_path(_loads(body), condition["json"])
    if not found:
        return False
    if "equals" in condition:
        return value == condition["equals"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return value > condition["gt"] if "gt" in condition else value < condition["lt"]


def expect_failure(
    expect: dict[str, Any], response: dict[str, Any], variables: dict[str, str]
) -> str:
    if "status" in expect and response["status"] not in expect["status"]:
        wanted = " or ".join(str(code) for code in expect["status"])
        return f"status {response['status']}, expected {wanted}"
    body = response["body"][:_SCAN]
    for index, needle in enumerate(expect.get("body_contains") or []):
        if render(needle, variables) not in body:
            return f"the body does not contain body_contains[{index}]"
    for index, needle in enumerate(expect.get("body_not_contains") or []):
        if render(needle, variables) in body:
            return f"the body contains body_not_contains[{index}]"
    return ""


def env_name(identity: str) -> str:
    """The ``BUGGY_AUTH_<IDENTITY>`` variable for an identity, as a shell can name it.

    An identity may hold characters a POSIX env var name cannot (``user-a``,
    ``alice@example.com``); each run of them becomes ``_`` so the name the script
    reads is the one export and the report tell the triager to set.
    """
    return "BUGGY_AUTH_" + re.sub(r"[^A-Z0-9]+", "_", identity.upper())


def auth_headers(identity: str) -> list[tuple[str, str]]:
    """The ``Name: value`` header lines in :func:`env_name`; empty when unset."""
    if not identity:
        return []
    out: list[tuple[str, str]] = []
    for line in os.environ.get(env_name(identity), "").splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip():
            out.append((name.strip(), value.strip()))
    return out


def missing_credentials(steps: list[dict[str, Any]]) -> list[str]:
    """The ``BUGGY_AUTH_*`` variables the steps need and the environment does not set."""
    out: list[str] = []
    for step in steps:
        identity = step.get("identity") or ""
        if identity and not auth_headers(identity) and env_name(identity) not in out:
            out.append(env_name(identity))
    return out


def wanted_statuses(step_id: str) -> set[int]:
    """Every status the step's ``expect`` or a condition on it asks for."""
    wanted: set[int] = set()
    for step in POC.get("steps") or []:
        if step.get("id") == step_id:
            wanted.update((step.get("expect") or {}).get("status") or [])
    for condition in [*(POC.get("vulnerable_if") or []), *(POC.get("control") or [])]:
        if condition.get("step") == step_id:
            wanted.update(condition.get("status") or [])
    return wanted


def _retry_pause(response: dict[str, Any]) -> float:
    for name, value in response["headers"].items():
        if name.lower() == "retry-after" and value.strip().isdigit():
            return min(float(value.strip()), _MAX_RETRY_PAUSE)
    return _RETRY_PAUSE


def _multipart(
    fields: dict[str, Any], files: dict[str, Any], variables: dict[str, str]
) -> tuple[bytes, str]:
    """An RFC 7578 body of the form ``fields`` then ``files``, and its boundary.

    The recipe check refused any name that would break a part header, and the
    128-bit boundary cannot occur in the content by chance.
    """
    boundary = "buggy-" + secrets.token_hex(16)
    parts = [
        (f'name="{render(str(name), variables)}"', render(str(value), variables))
        for name, value in fields.items()
    ]
    for field, spec in files.items():
        spec = spec or {}
        head = (
            f'name="{render(str(field), variables)}"; '
            f'filename="{render(str(spec.get("filename") or ""), variables)}"\r\n'
            f"Content-Type: {spec.get('content_type') or 'application/octet-stream'}"
        )
        parts.append((head, render(str(spec.get("content") or ""), variables)))
    body = b"".join(
        f"--{boundary}\r\nContent-Disposition: form-data; {head}\r\n\r\n".encode()
        + content.encode()
        + b"\r\n"
        for head, content in parts
    )
    return body + f"--{boundary}--\r\n".encode(), boundary


def _prepare(
    step: dict[str, Any], variables: dict[str, str], jar: CookieJar | None
) -> tuple[str, dict[str, str], bytes | None]:
    """The step's url, headers and body, with jar cookies and any multipart filled in."""
    url = render(step["url"], variables)
    headers = {
        name: render(value, variables) for name, value in (step.get("headers") or {}).items()
    }
    if (
        jar is not None
        and not step.get("identity")
        and not any(n.lower() == "cookie" for n in headers)
    ):
        carrier = urllib.request.Request(url)
        jar.add_cookie_header(carrier)
        if carrier.has_header("Cookie"):
            headers["Cookie"] = str(carrier.get_header("Cookie"))
    raw_body = step.get("body")
    data: bytes | None = None
    if step.get("files"):
        data, boundary = _multipart(raw_body or {}, step["files"], variables)
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif isinstance(raw_body, str):
        data = render(raw_body, variables).encode("utf-8")
    elif raw_body is not None:
        data = json.dumps(render_body(raw_body, variables)).encode("utf-8")
        if not any(n.lower() == "content-type" for n in headers):
            headers["Content-Type"] = "application/json"
    for name, value in auth_headers(step.get("identity") or ""):
        headers[name] = value
    return url, headers, data


def _dispatch(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    release: threading.Barrier | None,
) -> tuple[dict[str, Any] | None, str]:
    request = urllib.request.Request(url, data=body, method=method.upper())
    for name, value in headers.items():
        request.add_header(name, value)
    if release is not None:
        release.wait()
    try:
        with _OPENER.open(request, timeout=_TIMEOUT) as response:  # noqa: S310
            return _response(response.status, response.headers, response.read()), ""
    except urllib.error.HTTPError as error:
        return _response(error.code, error.headers, error.read()), ""
    except (urllib.error.URLError, OSError) as error:
        return None, str(error)


def send(
    step: dict[str, Any], variables: dict[str, str], jar: CookieJar | None = None
) -> tuple[str, list[tuple[dict[str, Any] | None, str]]]:
    """The step's url and its responses: one, or one per copy of a parallel step.

    A parallel step holds every copy at a barrier and releases them together, so
    they reach the target in the same window the recipe's race needed.
    """
    url, headers, body = _prepare(step, variables, jar)
    method = str(step["method"])
    copies = step.get("parallel") or 1
    if copies <= 1:
        return url, [_dispatch(method, url, headers, body, None)]
    barrier = threading.Barrier(copies)
    with ThreadPoolExecutor(max_workers=copies) as pool:
        futures = [
            pool.submit(_dispatch, method, url, headers, body, barrier) for _ in range(copies)
        ]
    return url, [future.result() for future in futures]


def _response(status: int | None, headers: Any, body: bytes) -> dict[str, Any]:
    # Repeated headers are merged the way CaptureGateway records them: Set-Cookie
    # one per line (a cookie's Expires holds a comma), any other repeat joined with
    # ", ". A plain dict comprehension would keep only the last of several cookies.
    merged: dict[str, str] = {}
    for name, value in headers.items():
        existing = next((key for key in merged if key.lower() == name.lower()), None)
        if existing is None:
            merged[name] = value
        else:
            merged[existing] += ("\n" if name.lower() == "set-cookie" else ", ") + value
    return {"status": status, "headers": merged, "body": body.decode("utf-8", "replace")}


def _store_cookies(jar: CookieJar, url: str, response: dict[str, Any]) -> None:
    """Add the response's Set-Cookie headers to the run's jar (expired ones leave it)."""
    message = email.message.Message()
    for name, value in response["headers"].items():
        if name.lower() == "set-cookie":
            for line in value.split("\n"):  # _response keeps one Set-Cookie per line
                message["Set-Cookie"] = line
    carrier = SimpleNamespace(info=lambda: message)
    # extract_cookies documents "an object with info() returning a Message"; the stub says HTTPResponse.
    jar.extract_cookies(carrier, urllib.request.Request(url))  # pyright: ignore[reportArgumentType]


def main() -> int:
    finding = POC.get("finding") or {}
    print(f"PoC for {finding.get('id', '?')}: {finding.get('title', '')}")
    variables = builtins()
    missing = missing_credentials(POC.get("steps") or [])
    if missing:
        print(
            f"[INCONCLUSIVE] set {', '.join(missing)}: each holds the header line(s) that sign "
            "that test account in, one 'Name: value' per line (a session cookie or a bearer "
            "token). Without them the steps would be sent signed out and show nothing."
        )
        return 2
    # RFC 6265 host-only cookies, as the recipe run keeps them: a cookie set
    # without a Domain goes back only to the host that set it.
    policy = DefaultCookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain)
    jar = CookieJar(policy) if POC.get("keep_cookies") else None
    responses: dict[str, dict[str, Any]] = {}
    for step in POC.get("steps") or []:
        url, results = send(step, variables, jar)
        # A parallel (race) step is judged as a whole: its losers may be rate limited.
        unwanted = _TRANSIENT - wanted_statuses(step["id"]) if len(results) == 1 else frozenset()
        for _attempt in range(_RETRIES):
            blip = next((r for r, _e in results if r is not None and r["status"] in unwanted), None)
            if blip is None or str(step["method"]).upper() not in _READ_ONLY:
                break
            time.sleep(_retry_pause(blip))
            url, results = send(step, variables, jar)
        captures: list[dict[str, Any]] = []
        for response, error in results:
            if response is None:
                print(f"[INCONCLUSIVE] step {step['id']} could not be sent: {error}")
                return 2
            if response["status"] in unwanted:
                print(
                    f"[INCONCLUSIVE] step {step['id']} was answered {response['status']} (a rate "
                    "limit or a gateway error, not the application): run it again later."
                )
                return 2
            why = expect_failure(step.get("expect") or {}, response, variables)
            if why:
                print(f"[INCONCLUSIVE] step {step['id']} did not behave as expected: {why}")
                return 2
            captures.append(response)
        responses[step["id"]] = captures[0]
        if jar is not None and not step.get("identity"):
            for response in captures:
                _store_cookies(jar, url, response)
        for name, rule in (step.get("extract") or {}).items():
            value = extract(rule, captures[0])
            if value is None:
                print(
                    f"[INCONCLUSIVE] step {step['id']}: could not extract {name} ({rule['from']})"
                )
                return 2
            variables[name] = value
    for condition in POC.get("control") or []:
        if not condition_holds(condition, responses, variables):
            print(f"[INCONCLUSIVE] a control did not hold on step {condition['step']}")
            return 2
    vulnerable_if = POC.get("vulnerable_if") or []
    if not vulnerable_if:
        print("[INCONCLUSIVE] no checkable HTTP condition (browser/OOB proof required)")
        return 2
    identities = {step["id"]: step.get("identity") or "" for step in POC.get("steps") or []}
    for condition in vulnerable_if:
        if not condition_holds(condition, responses, variables):
            step_id = condition["step"]
            who = identities.get(step_id, "")
            if who and responses[step_id]["status"] == 401 and 401 not in wanted_statuses(step_id):
                print(
                    f"[INCONCLUSIVE] step {step_id} was answered 401 as {who}: the session in "
                    f"{env_name(who)} was not accepted (expired?). Sign in again and re-run."
                )
                return 2
            print(
                f"[FIXED] step {condition['step']} no longer matches: the finding does not reproduce."
            )
            return 1
    print(f"[VULNERABLE] {finding.get('title', 'the finding reproduces')}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
