"""Browser recipes: client-side checks the agent describes as data, run in the scoped browser.

When no probe fits a client-side lead (an SPA route that shows data it should not,
a message listener that trusts any origin, prototype pollution from the URL, a
WebSocket that accepts any origin) the agent describes the check: page loads
("runs"), each signed in as a test account or not and opened from the target or
from a foreign origin, a few steps, and conditions on what the pages did. Buggy's
code runs the loads through :mod:`buggy.capture.browser`, so every request is
scope-checked there and every page, XHR and fetch is recorded, and decides.

A recipe::

    {"name": "admin-api-open", "class": "access_control", "title": "...",
     "endpoint": "https://app.test/api/admin", "remediation": "...",
     "runs": [
        {"id": "anon", "url": "https://app.test/#/admin"},
        {"id": "user", "url": "https://app.test/#/admin", "identity": "alice"}],
     "verdict": {
        "vulnerable_if": [{"run": "anon", "selector": "#admin"},
                          {"run": "anon", "request": {"url_contains": "/api/admin",
                                                      "status": 200}}],
        "control": [{"run": "user", "selector": "#admin"}]}}

A run opened from ``"origin": "foreign"`` loads a blank page on a reserved
cross-site origin that never leaves the browser and opens the target from it in
a new window: ``post_message`` steps post to that window, ``websocket`` steps
connect from the foreign page. A test account's cookies are set without a
SameSite attribute, so a cross-site request or socket carries them only where
Chromium sends such a cookie. As with an HTTP recipe, the run is ``vulnerable:
true`` only when every condition holds, controls included; ``false`` when the
controls hold and a ``vulnerable_if`` does not; ``null`` when a control fails or
a page did not load. Values read in the page are never returned, only which
conditions held.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from buggy.capture.browser import PageLoad, PageView, load
from buggy.capture.gateway import CaptureGateway, GatewayRefusal
from buggy.capture.recipes import (
    CONTROL_FAILED,
    CONTROL_REQUIRED,
    MIN_REMEDIATION,
    NOT_VULNERABLE,
    PRECONDITION_FAILED,
    SLUG,
    VULNERABLE,
    RecipeError,
    canonical_json,
)
from buggy.findings.model import CLASSES

MAX_RUNS = 4
MAX_STEPS = 6
MAX_CONDITIONS = 12
MAX_TEXT = 500
MAX_WAIT_MS = 2000
ORIGINS = ("target", "foreign")
STEP_KINDS = ("click", "fill", "post_message", "websocket", "wait_ms")
CONDITION_KINDS = (
    "js",
    "selector",
    "text_contains",
    "dialog_contains",
    "hook",
    "request",
    "websocket",
)
RECIPE_KEYS = frozenset(
    (
        "name",
        "class",
        "title",
        "endpoint",
        "parameter",
        "remediation",
        "invariant",
        "runs",
        "verdict",
    )
)
RUN_KEYS = frozenset({"id", "url", "identity", "origin", "steps"})
#: What a ProbeRuns entry of a browser recipe is labelled, and its captures' probe.
PREFIX = "browser_recipe:"


@dataclass(frozen=True, slots=True)
class BrowserRecipe:
    name: str
    data: dict[str, Any]

    @property
    def probe(self) -> str:
        return PREFIX + self.name

    @property
    def endpoint(self) -> str:
        return str(self.data["endpoint"])

    @property
    def runs(self) -> list[dict[str, Any]]:
        return list(self.data["runs"])


def _text(value: Any, path: str, limit: int = MAX_TEXT, *, minimum: int = 1) -> str:
    if not isinstance(value, str) or len(value.strip()) < minimum or len(value) > limit:
        raise RecipeError(path, f"must be a string of {minimum}-{limit} characters")
    return value


def _url(value: Any, path: str, schemes: tuple[str, ...] = ("http", "https")) -> str:
    text = _text(value, path, 2048)
    if not text.startswith(tuple(f"{scheme}://" for scheme in schemes)):
        raise RecipeError(path, f"must be an absolute {'/'.join(schemes)} URL")
    return text


def _keys(value: Any, path: str, allowed: frozenset[str] | tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RecipeError(path, "must be an object")
    for key in value:
        if key not in allowed:
            raise RecipeError(
                f"{path}.{key}", f"unknown key (allowed: {', '.join(sorted(allowed))})"
            )
    return value


def _kind(value: dict[str, Any], kinds: tuple[str, ...], path: str) -> str:
    found = [k for k in kinds if k in value]
    if len(found) != 1:
        raise RecipeError(path, f"needs exactly one of {', '.join(kinds)}")
    return found[0]


def _step(value: Any, path: str, foreign: bool) -> dict[str, Any]:
    step = _keys(value, path, (*STEP_KINDS, "text", "send"))
    kind = _kind(step, STEP_KINDS, path)
    if kind in ("click", "fill"):
        _text(step[kind], f"{path}.{kind}")
        if (kind == "fill") != ("text" in step):
            raise RecipeError(path, "text goes with fill, and fill needs text")
        if kind == "fill":
            _text(step["text"], f"{path}.text", minimum=0)
    elif kind == "post_message":
        if not foreign:
            raise RecipeError(path, 'post_message is sent from a run with "origin": "foreign"')
        if len(canonical_json(step[kind])) > MAX_TEXT:
            raise RecipeError(f"{path}.post_message", f"is longer than {MAX_TEXT} characters")
    elif kind == "websocket":
        _url(step[kind], f"{path}.websocket", ("ws", "wss"))
        if "send" in step:
            _text(step["send"], f"{path}.send", minimum=0)
    else:
        wait = step[kind]
        if isinstance(wait, bool) or not isinstance(wait, int) or not 0 < wait <= MAX_WAIT_MS:
            raise RecipeError(f"{path}.wait_ms", f"must be 1-{MAX_WAIT_MS}")
    if kind != "websocket" and "send" in step:
        raise RecipeError(f"{path}.send", "goes with a websocket step")
    return step


def _run(value: Any, path: str, seen: set[str]) -> dict[str, Any]:
    run = _keys(value, path, RUN_KEYS)
    run_id = run.get("id")
    if not isinstance(run_id, str) or not SLUG.match(run_id) or run_id in seen:
        raise RecipeError(f"{path}.id", "must be a slug that no other run uses")
    seen.add(run_id)
    origin = run.get("origin", "target")
    if origin not in ORIGINS:
        raise RecipeError(f"{path}.origin", f"must be one of {', '.join(ORIGINS)}")
    steps = run.get("steps", [])
    if not isinstance(steps, list) or len(steps) > MAX_STEPS:
        raise RecipeError(f"{path}.steps", f"must be a list of at most {MAX_STEPS} steps")
    out: dict[str, Any] = {"id": run_id, "url": _url(run.get("url"), f"{path}.url")}
    if run.get("identity"):
        out["identity"] = _text(run["identity"], f"{path}.identity", 64)
    if origin == "foreign":
        out["origin"] = origin
    if steps:
        out["steps"] = [
            _step(s, f"{path}.steps[{i}]", origin == "foreign") for i, s in enumerate(steps)
        ]
    return out


def _condition(value: Any, path: str, runs: set[str]) -> dict[str, Any]:
    condition = _keys(value, path, ("run", *CONDITION_KINDS, "equals", "exists"))
    if condition.get("run") not in runs:
        raise RecipeError(f"{path}.run", "must name a run of this recipe")
    kind = _kind(condition, CONDITION_KINDS, path)
    if "equals" in condition and kind != "js":
        raise RecipeError(f"{path}.equals", "goes with js")
    if "exists" in condition and (kind != "selector" or not isinstance(condition["exists"], bool)):
        raise RecipeError(f"{path}.exists", "goes with selector and is true or false")
    if kind == "request":
        request = _keys(condition[kind], f"{path}.request", ("url_contains", "status"))
        _text(request.get("url_contains"), f"{path}.request.url_contains")
        status = request.get("status")
        if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
            raise RecipeError(f"{path}.request.status", "must be a status code")
    elif kind == "websocket":
        socket = _keys(condition[kind], f"{path}.websocket", ("url_contains", "received_contains"))
        _text(socket.get("url_contains"), f"{path}.websocket.url_contains")
        if "received_contains" in socket:
            _text(socket["received_contains"], f"{path}.websocket.received_contains")
    else:
        _text(condition[kind], f"{path}.{kind}")
    return dict(condition)


def validate(raw: Any) -> BrowserRecipe:
    """A :class:`BrowserRecipe`, or :class:`RecipeError` naming the first problem's path."""
    recipe = _keys(raw, "recipe", RECIPE_KEYS)
    name = recipe.get("name")
    if not isinstance(name, str) or not SLUG.match(name):
        raise RecipeError("name", "must be a slug: a-z, 0-9, _ and -, at most 41 characters")
    if recipe.get("class") not in CLASSES:
        raise RecipeError("class", f"must be one of {', '.join(CLASSES)}")
    runs_raw = recipe.get("runs")
    if not isinstance(runs_raw, list) or not 1 <= len(runs_raw) <= MAX_RUNS:
        raise RecipeError("runs", f"must be a list of 1-{MAX_RUNS} runs")
    seen: set[str] = set()
    data: dict[str, Any] = {
        "name": name,
        "class": recipe["class"],
        "title": _text(recipe.get("title"), "title", 300),
        "endpoint": _url(recipe.get("endpoint"), "endpoint", ("http", "https", "ws", "wss")),
        "remediation": _text(
            recipe.get("remediation"), "remediation", 4000, minimum=MIN_REMEDIATION
        ),
        "runs": [_run(r, f"runs[{i}]", seen) for i, r in enumerate(runs_raw)],
    }
    for optional in ("parameter", "invariant"):
        if recipe.get(optional):
            data[optional] = _text(recipe[optional], optional, 300)
    verdict = _keys(recipe.get("verdict"), "verdict", ("vulnerable_if", "control"))
    conditions: dict[str, list[dict[str, Any]]] = {}
    for key in ("vulnerable_if", "control"):
        items = verdict.get(key)
        if not isinstance(items, list) or not items:
            raise RecipeError(
                f"verdict.{key}", CONTROL_REQUIRED if key == "control" else "needs a condition"
            )
        conditions[key] = [_condition(c, f"verdict.{key}[{i}]", seen) for i, c in enumerate(items)]
    if sum(len(group) for group in conditions.values()) > MAX_CONDITIONS:
        raise RecipeError("verdict", f"at most {MAX_CONDITIONS} conditions in all")
    data["verdict"] = conditions
    return BrowserRecipe(name, data)


def parse(raw: str | dict[str, Any]) -> BrowserRecipe:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RecipeError("recipe", f"is not valid JSON: {exc}") from exc
    return validate(raw)


def check(raw: str | dict[str, Any]) -> dict[str, Any]:
    """Validation only, as the agent reads it. Loads nothing."""
    try:
        recipe = parse(raw)
    except RecipeError as exc:
        return {"ok": False, "errors": [exc.to_dict()]}
    return {"ok": True, "runs": len(recipe.runs)}


def _expression(condition: dict[str, Any]) -> str:
    """The page expression a js, selector or text condition reads."""
    if "js" in condition:
        return str(condition["js"])
    if "selector" in condition:
        return f"document.querySelector({json.dumps(condition['selector'])}) !== null"
    return f"document.body.innerText.includes({json.dumps(condition['text_contains'])})"


def _holds(
    condition: dict[str, Any], view: PageView, gateway: CaptureGateway, engagement: str
) -> bool:
    if {"js", "selector", "text_contains"} & set(condition):
        read = view.values.get(_expression(condition), {})
        if "error" in read:
            return False
        if "selector" in condition:
            return read.get("value") is condition.get("exists", True)
        return read.get("value") == condition.get("equals", True)
    if "dialog_contains" in condition:
        return any(condition["dialog_contains"] in message for message in view.dialogs)
    if "hook" in condition:
        return condition["hook"] in view.hits
    if "websocket" in condition:
        wanted = condition["websocket"]
        return any(
            wanted["url_contains"] in socket.url
            and socket.opened
            and wanted.get("received_contains", "") in socket.received
            for socket in view.sockets
        )
    wanted = condition["request"]
    for capture_id in view.capture_ids:
        capture = gateway.store.get(engagement, capture_id)
        if capture is not None and wanted["url_contains"] in capture.url:
            if wanted.get("status") in (None, capture.status):
                return True
    return False


def execute(gateway: CaptureGateway, engagement: str, recipe: BrowserRecipe) -> dict[str, Any]:
    """Load every run in the scoped browser and decide. Refusals come back as data."""
    expressions: dict[str, list[str]] = {run["id"]: [] for run in recipe.runs}
    conditions = [
        (role, condition)
        for role in ("control", "vulnerable_if")
        for condition in recipe.data["verdict"][role]
    ]
    for _role, condition in conditions:
        if {"js", "selector", "text_contains"} & set(condition):
            expressions[condition["run"]].append(_expression(condition))
    loads = [
        PageLoad(
            run["id"],
            run["url"],
            run.get("identity", ""),
            tuple(dict.fromkeys(expressions[run["id"]])),
            tuple(run.get("steps", ())),
            run.get("origin", "target"),
        )
        for run in recipe.runs
    ]
    try:
        for run in recipe.runs:
            gateway.check_target(engagement, run["url"], "GET")
        views = {view.label: view for view in load(gateway, engagement, loads, probe=recipe.probe)}
    except GatewayRefusal as refusal:
        return {"recipe": recipe.name, **refusal.to_dict()}
    evidence = [capture for view in views.values() for capture in view.capture_ids[:1]]

    def finish(outcome: str, summary: str, held: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "status": "completed",
            "recipe": recipe.name,
            "class": recipe.data["class"],
            "vulnerable": {VULNERABLE: True, NOT_VULNERABLE: False}.get(outcome),
            "outcome": outcome,
            "summary": summary,
            "evidence_capture_ids": evidence,
            "runs": [
                {
                    "id": v.label,
                    "status": v.status,
                    "error": v.error,
                    "captures": list(v.capture_ids),
                }
                for v in views.values()
            ],
            "conditions": held,
        }

    broken = [view for view in views.values() if view.error]
    if broken:
        first = broken[0]
        return finish(
            PRECONDITION_FAILED,
            f"Run {first.label} did not complete ({first.error[:200]}); this is not a finding.",
            [],
        )
    held = [
        {
            "role": role,
            "run": condition["run"],
            "kind": _kind(condition, CONDITION_KINDS, ""),
            "held": _holds(condition, views[condition["run"]], gateway, engagement),
        }
        for role, condition in conditions
    ]
    failed = [c for c in held if c["role"] == "control" and not c["held"]]
    missed = [c for c in held if c["role"] == "vulnerable_if" and not c["held"]]
    if failed:
        return finish(
            CONTROL_FAILED,
            f"A control did not hold ({failed[0]['kind']} on run {failed[0]['run']}), so the "
            "result cannot be trusted either way.",
            held,
        )
    if missed:
        return finish(
            NOT_VULNERABLE,
            f"The controls held but {missed[0]['kind']} on run {missed[0]['run']} did not.",
            held,
        )
    return finish(VULNERABLE, f"Every condition held: {recipe.data['title']}.", held)


__all__ = ["PREFIX", "BrowserRecipe", "check", "execute", "parse", "validate"]
