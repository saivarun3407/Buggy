"""Requests a person or an agent made in a browser, through Buggy's proxy, as recon records.

The browsing proxy (:mod:`buggy.capture.proxy`) sends every request through
the capture gateway and appends the request's *shape* to
``<browsed root>/<engagement>/browsed.jsonl``: method, URL, status, the
response's content type, and the names of the form or JSON fields the request
carried. A value whose name looks like a credential is never written, and
cookies and headers are not written at all.

This module turns those lines into the records the rest of recon already
reads, so the probe sweep tests what a real user did (a checkout, a settings
form) and not only what the crawler could reach:

* a ``GET`` becomes a ``url`` record (its query names become parameters);
* a script becomes a ``js_file`` record (``jsparse`` reads it);
* any other method becomes an ``api_operation`` (``METHOD url``) whose
  ``parameters`` are its query and form fields and whose
  ``request_body_properties`` are its JSON fields.

Pure code: no network. The pipeline reads the file once per run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from buggy.pipeline.schema import Record, RecordType, host_of, normalize_url

NAME = "browser_proxy"
FILE = "browsed.jsonl"
ENV_ROOT = "BUGGY_BROWSED_ROOT"
#: Lines read per engagement; the newest win.
MAX_ENTRIES = 20_000
MAX_FIELDS = 50
#: A field or query name like this never has its value written.
SENSITIVE = re.compile(
    r"pass|pwd|auth|session|sessid|token|secret|bearer|jwt|credential|csrf|xsrf|api[_-]?key"
    r"|otp|cookie|signature|sig$",
    re.IGNORECASE,
)
_STATIC = re.compile(
    r"\.(png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp4|mp3|avi|mov|webm|css|pdf|zip|map)$",
    re.IGNORECASE,
)
_STATIC_TYPES = ("image/", "font/", "video/", "audio/", "text/css")
_SCRIPT_TYPES = ("javascript", "ecmascript")


def root() -> Path | None:
    """Where browsed requests are kept, or ``None`` when this install has no such folder."""
    raw = os.environ.get(ENV_ROOT, "").strip()
    return Path(raw) if raw else None


def path_for(base: Path, engagement: str) -> Path:
    if not engagement or "/" in engagement or engagement.startswith("."):
        raise ValueError("engagement name is required")
    return base / engagement / FILE


# ── writing (the proxy's side) ───────────────────────────────────────


def redact_url(url: str) -> str:
    """``url`` with the value of every credential-like query parameter removed."""
    parts = urlsplit(url)
    if not parts.query:
        return url
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    clean = [(k, "" if SENSITIVE.search(k) else v) for k, v in pairs]
    return urlunsplit(parts._replace(query=urlencode(clean)))


def _json_names(value: Any, prefix: str = "", depth: int = 0) -> Iterator[str]:
    if depth > 6:
        return
    if isinstance(value, dict):
        for key, child in list(value.items())[:MAX_FIELDS]:
            dotted = f"{prefix}.{key}" if prefix else str(key)
            nested = list(_json_names(child, dotted, depth + 1))
            yield from nested or [dotted]
    elif isinstance(value, list) and value:
        yield from _json_names(value[0], f"{prefix}[]", depth + 1)


_SHAPES = (
    ("uuid", re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)),
    ("email", re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")),
    ("uri", re.compile(r"^https?://", re.I)),
    ("date-time", re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")),
    ("date", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
)


def _value_kind(value: Any) -> str:
    """What a JSON value is (``params`` kinds), without the value: its type, or a string's shape."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return next((kind for kind, shape in _SHAPES if shape.match(value)), "string")
    return ""


def json_kinds(content_type: str, body: bytes) -> dict[str, str]:
    """``{JSON field name: kind}`` of a JSON request body: types and shapes, never a value."""
    if not content_type.split(";")[0].strip().lower().endswith("json"):
        return {}
    try:
        data = json.loads(body[: 256 * 1024].decode("utf-8", "replace"))
    except ValueError:
        return {}
    kinds: dict[str, str] = {}
    for name in list(dict.fromkeys(_json_names(data)))[:MAX_FIELDS]:
        value: Any = data
        for part in name.split("."):
            listed = part.endswith("[]")
            value = value.get(part.removesuffix("[]")) if isinstance(value, dict) else None
            if listed:
                value = value[0] if isinstance(value, list) and value else None
        kind = "" if SENSITIVE.search(name) else _value_kind(value)
        if kind:
            kinds[name] = kind
    return kinds


def body_fields(content_type: str, body: bytes) -> tuple[str, list[dict[str, str]], list[str]]:
    """``(kind, form fields, JSON field names)`` of a request body.

    ``kind`` is ``form``, ``json``, ``multipart`` or ``""``. Values of
    credential-like fields are blanked; JSON values are never kept.
    """
    kind = content_type.split(";")[0].strip().lower()
    text = body[: 256 * 1024].decode("utf-8", "replace")
    if kind == "application/x-www-form-urlencoded":
        pairs = parse_qsl(text, keep_blank_values=True)[:MAX_FIELDS]
        fields = [{"name": k, "value": "" if SENSITIVE.search(k) else v[:200]} for k, v in pairs]
        return "form", fields, []
    if kind.endswith("json"):
        try:
            data = json.loads(text)
        except ValueError:
            return "json", [], []
        return "json", [], list(dict.fromkeys(_json_names(data)))[:MAX_FIELDS]
    if kind == "multipart/form-data":
        names = re.findall(r'name="([^"]{1,100})"', text)
        return (
            "multipart",
            [{"name": n, "value": ""} for n in dict.fromkeys(names)][:MAX_FIELDS],
            [],
        )
    return "", [], []


def entry(
    *,
    method: str,
    url: str,
    status: int | None,
    response_type: str,
    request_type: str,
    body: bytes,
    capture_id: str,
    ts: float,
) -> dict[str, Any] | None:
    """The line the proxy writes for one exchange, or ``None`` for one not worth keeping."""
    rtype = response_type.split(";")[0].strip().lower()
    path = urlsplit(url).path
    if method == "GET" and (_STATIC.search(path) or rtype.startswith(_STATIC_TYPES)):
        return None
    kind, fields, json_fields = body_fields(request_type, body)
    line: dict[str, Any] = {
        "ts": round(ts, 3),
        "method": method,
        "url": redact_url(url),
        "status": status,
        "response_type": rtype,
        "capture_id": capture_id,
    }
    if kind:
        line["body"] = kind
    if fields:
        line["fields"] = fields
    if json_fields:
        line["json_fields"] = json_fields
        kinds = json_kinds(request_type, body)
        if kinds:
            line["json_kinds"] = kinds
    return line


# ── reading (the pipeline's side) ────────────────────────────────────


def load(engagement: str, base: Path | None = None) -> list[dict[str, Any]]:
    """The engagement's browsed lines, oldest first; ``[]`` when there are none."""
    base = base if base is not None else root()
    if base is None:
        return []
    try:
        text = path_for(base, engagement).read_text(encoding="utf-8")
    except (OSError, ValueError):
        return []
    out: list[dict[str, Any]] = []
    for raw in text.splitlines()[-MAX_ENTRIES:]:
        try:
            item = json.loads(raw)
        except ValueError:
            continue
        if isinstance(item, dict) and isinstance(item.get("url"), str):
            out.append(item)
    return out


def digests(entries: Iterable[dict[str, Any]]) -> dict[str, str]:
    """``{host: hash of what was browsed there}``: a stage re-runs for a host when it changes."""
    shapes: dict[str, set[str]] = {}
    for item in entries:
        record = _record(item)
        if record is not None:
            shapes.setdefault(record.asset, set()).add(f"{record.type}|{record.value}")
    return {
        host: hashlib.sha256("\n".join(sorted(values)).encode()).hexdigest()[:16]
        for host, values in shapes.items()
    }


def _record(item: dict[str, Any]) -> Record | None:
    method = str(item.get("method") or "GET").upper()
    raw_url = str(item.get("url") or "")
    parts = urlsplit(raw_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    status = item.get("status")
    if not isinstance(status, int) or status >= 500 or status in (404, 410):
        return None
    url = normalize_url(raw_url)
    asset = host_of(url)
    if not asset:
        return None
    rtype = str(item.get("response_type") or "")
    if method in ("GET", "HEAD"):
        if any(t in rtype for t in _SCRIPT_TYPES):
            return Record(RecordType.JS_FILE, asset, url, NAME, {"kind": "browsed"})
        return Record(
            RecordType.URL,
            asset,
            url,
            NAME,
            {"method": "GET", "status": status, "content_type": rtype, "browsed": True},
        )
    if method == "OPTIONS":
        return None
    bare = urlunsplit(parts._replace(query="", fragment=""))
    parameters: list[dict[str, str]] = [
        {"name": k, "in": "query", "example": v}
        for k, v in parse_qsl(parts.query, keep_blank_values=True)[:MAX_FIELDS]
    ]
    location = "formData" if item.get("body") in ("form", "multipart") else "query"
    for field in item.get("fields") or []:
        if isinstance(field, dict) and field.get("name"):
            parameters.append(
                {
                    "name": str(field["name"]),
                    "in": location,
                    "example": str(field.get("value") or ""),
                }
            )
    attrs: dict[str, Any] = {
        "method": method,
        "url": normalize_url(bare),
        "status": status,
        "source": "browser",
        "browsed": True,
    }
    if parameters:
        attrs["parameters"] = parameters[:MAX_FIELDS]
    names = [str(n) for n in item.get("json_fields") or [] if isinstance(n, str)]
    if names:
        attrs["request_body_properties"] = names[:MAX_FIELDS]
        kinds = item.get("json_kinds")
        if isinstance(kinds, dict):
            attrs["request_body_kinds"] = {
                str(k): str(v)[:20] for k, v in kinds.items() if str(k) in names[:MAX_FIELDS]
            }
    return Record(RecordType.API_OPERATION, asset, f"{method} {normalize_url(bare)}", NAME, attrs)


def records(entries: Iterable[dict[str, Any]]) -> list[Record]:
    """One record per distinct browsed request shape; the latest sighting wins."""
    latest: dict[tuple[str, str], Record] = {}
    for item in entries:
        record = _record(item)
        if record is not None:
            latest[(record.type.value, record.value)] = record
    return list(latest.values())


__all__ = [
    "ENV_ROOT",
    "FILE",
    "NAME",
    "SENSITIVE",
    "body_fields",
    "digests",
    "entry",
    "json_kinds",
    "load",
    "path_for",
    "records",
    "redact_url",
    "root",
]
