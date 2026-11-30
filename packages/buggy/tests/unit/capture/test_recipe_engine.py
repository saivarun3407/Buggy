"""Recipe steps sent at once (``parallel``), an anonymous cookie jar, and multipart uploads.

A real HTTP server on 127.0.0.1 plays the target, so the requests cross a real
socket: a race is a race, a cookie is a real ``Set-Cookie`` header and an
upload is parsed by the standard library's MIME parser.
"""

from __future__ import annotations

import contextlib
import copy
import email.parser
import email.policy
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from buggy.capture import recipes
from buggy.capture.gateway import CaptureGateway, Roots
from buggy.capture.store import Capture
from buggy.cli.approvals import paths_for, pending, record_decision

COUPON = 10
#: How long the coupon check holds the request between reading and writing.
RACE_WINDOW_S = 0.2


class App(BaseHTTPRequestHandler):
    """A coupon that can be redeemed once (racy), a cookie session, and an upload form."""

    state: dict[str, Any]

    def _reply(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def _cookies(self) -> dict[str, str]:
        pairs = (p.strip().partition("=") for p in (self.headers.get("Cookie") or "").split(";"))
        return {name: value for name, _, value in pairs if name}

    def do_GET(self) -> None:
        state = self.state
        if self.path == "/wallet":
            self._reply(200, {"credit": state["credit"]})
        elif self.path == "/session":
            sid = f"s{len(state['carts'])}"
            state["carts"][sid] = []
            self._reply(200, {"ok": True}, {"Set-Cookie": f"sid={sid}; Path=/; HttpOnly"})
        elif self.path == "/logout":
            self._reply(200, {"ok": True}, {"Set-Cookie": "sid=; Max-Age=0; Path=/"})
        elif self.path == "/cart":
            cart = state["carts"].get(self._cookies().get("sid", ""))
            self._reply(401, {"error": "no session"}) if cart is None else self._reply(200, cart)
        elif self.path == "/whoami":
            self._reply(200, {"cookie": self.headers.get("Cookie") or ""})
        else:
            self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        state = self.state
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path in ("/redeem", "/redeem-once"):
            with state["lock"]:
                state["in_flight"] += 1
                state["most_at_once"] = max(state["most_at_once"], state["in_flight"])
            # /redeem-once checks and spends the coupon under one lock, as a fixed server does.
            with state["coupon"] if self.path == "/redeem-once" else contextlib.nullcontext():
                used = state["redeemed"]
                time.sleep(RACE_WINDOW_S)  # the check-then-act window
                if not used:
                    state["redeemed"] = True
                    with state["lock"]:
                        state["credit"] += COUPON
            with state["lock"]:
                state["in_flight"] -= 1
            self._reply(409 if used else 200, {"applied": not used})
        elif self.path == "/cart":
            cart = state["carts"].get(self._cookies().get("sid", ""))
            if cart is None:
                self._reply(401, {"error": "no session"})
            else:
                cart.append(json.loads(body)["item"])
                self._reply(200, cart)
        elif self.path == "/upload":
            head = f"Content-Type: {self.headers.get('Content-Type')}\r\n\r\n".encode()
            message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(head + body)
            parts = [
                {
                    "name": part.get_param("name", header="content-disposition"),
                    "filename": part.get_filename(),
                    "type": part.get_content_type(),
                    "content": part.get_payload(decode=True).decode(),
                }
                for part in message.iter_parts()
            ]
            state["uploads"].append({"content_type": self.headers.get("Content-Type"), "raw": body})
            self._reply(200, {"parts": parts})
        else:
            self._reply(404, {"error": "not found"})

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.fixture
def target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    for name in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    state: dict[str, Any] = {
        "lock": threading.Lock(),
        "coupon": threading.Lock(),
        "credit": 0,
        "redeemed": False,
        "in_flight": 0,
        "most_at_once": 0,
        "carts": {},
        "uploads": [],
    }
    handler = type("Bound", (App,), {"state": state})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    roots = Roots(
        control=tmp_path / "control",
        audit=tmp_path / "audit",
        data=tmp_path / "data",
        secrets=tmp_path / "secrets",
    )
    (roots.control / "acme").mkdir(parents=True)
    (roots.secrets / "acme").mkdir(parents=True)
    alice = {"name": "alice", "static": {"cookies": {"theme": "alice"}}}
    (roots.secrets / "acme" / "identities.json").write_text(json.dumps({"identities": [alice]}))
    roe = {
        "machine_enforcement": {"mode": "enforce", "in_scope": ["127.0.0.1", "localhost"]},
        "approvals": {"state_changing": "not_required"},
        "network": {"allow_private_targets": True},
    }
    (roots.control / "acme" / "roe.json").write_text(json.dumps(roe))
    gateway = CaptureGateway(roots, sleep=lambda _s: None)
    port = server.server_address[1]
    yield type(
        "Target",
        (),
        {
            "gateway": gateway,
            "state": state,
            "base": f"http://127.0.0.1:{port}",
            "other": f"http://localhost:{port}",
            "roots": roots,
            "roe": roe,
        },
    )
    gateway.store.close()
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


class _Reply:
    status = 200

    def __init__(self, headers: list[tuple[str, str]]) -> None:
        self.headers = SimpleNamespace(items=lambda: headers)

    def read(self, _size: int = -1) -> bytes:
        return b"{}"

    def __enter__(self) -> _Reply:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


class HostOnlyCookieSite:
    """An in-process target: every answer is 200, and ``/login`` sets a cookie with no Domain."""

    def open(self, request: Any, timeout: float | None = None) -> _Reply:  # noqa: ARG002
        login = request.full_url.endswith("/login")
        return _Reply([("Set-Cookie", "sid=host-only; Path=/")] if login else [])


def _stored(gateway: CaptureGateway, capture_id: str) -> Capture:
    capture = gateway.store.get("acme", capture_id)
    assert capture is not None
    return capture


def _run(target: Any, recipe: dict[str, Any]) -> dict[str, Any]:
    return recipes.execute(target.gateway, "acme", recipes.validate(recipe))


def race_recipe(base: str, parallel: int | None = 5, path: str = "/redeem") -> dict[str, Any]:
    redeem: dict[str, Any] = {"id": "redeem", "method": "POST", "url": f"{base}{path}"}
    if parallel is not None:
        redeem["parallel"] = parallel
    return {
        "name": "coupon-race",
        "class": "business_logic",
        "title": "A one-time coupon can be redeemed more than once at the same moment",
        "endpoint": f"{base}/redeem",
        "remediation": "Redeem the coupon in one atomic update that also checks it was unused.",
        "steps": [redeem, {"id": "wallet", "method": "GET", "url": f"{base}/wallet"}],
        "verdict": {
            "vulnerable_if": [{"step": "wallet", "json": "credit", "gt": COUPON}],
            "control": [{"step": "wallet", "status": 200}],
        },
    }


def cart_recipe(base: str, *, keep_cookies: bool) -> dict[str, Any]:
    return {
        "name": "anonymous-cart",
        "class": "business_logic",
        "title": "An anonymous session keeps its cart",
        "endpoint": f"{base}/cart",
        "remediation": "Nothing to fix; this recipe checks the anonymous session flow works.",
        "keep_cookies": keep_cookies,
        "steps": [
            {"id": "session", "method": "GET", "url": f"{base}/session"},
            {
                "id": "add",
                "method": "POST",
                "url": f"{base}/cart",
                "body": {"item": "book-{{rand}}"},
            },
            {"id": "cart", "method": "GET", "url": f"{base}/cart"},
        ],
        "verdict": {
            "vulnerable_if": [{"step": "cart", "body_contains": "book-{{rand}}"}],
            "control": [{"step": "cart", "status": 200}],
        },
    }


def upload_recipe(base: str, **step: Any) -> dict[str, Any]:
    upload = {
        "id": "upload",
        "method": "POST",
        "url": f"{base}/upload",
        "body": {"MAX_FILE_SIZE": "100000", "Upload": "Upload"},
        "files": {
            "uploaded": {
                "filename": "probe-{{rand}}.php",
                "content_type": "application/x-php",
                "content": "<?php echo 'marker-{{rand}}'; ?>\r\n--not-a-boundary\r\n",
            }
        },
        **step,
    }
    return {
        "name": "upload-check",
        "class": "file_handling",
        "title": "Any file type is accepted by the upload form",
        "endpoint": f"{base}/upload",
        "remediation": "Accept only the file types the feature needs and store uploads outside the web root.",
        "steps": [upload],
        "verdict": {
            "vulnerable_if": [{"step": "upload", "body_contains": "probe-{{rand}}.php"}],
            "control": [{"step": "upload", "status": 200}],
        },
    }


def _error(recipe: dict[str, Any]) -> tuple[str, str]:
    with pytest.raises(recipes.RecipeError) as raised:
        recipes.validate(recipe)
    return raised.value.path, raised.value.message


class TestParallel:
    def test_requests_released_together_win_the_race(self, target) -> None:
        result = _run(target, race_recipe(target.base))
        assert result["vulnerable"] is True, result
        assert target.state["most_at_once"] >= 2
        assert target.state["credit"] > COUPON
        (redeem, _wallet) = result["steps"]
        assert len(redeem["capture_ids"]) == 5 and redeem["statuses"].count(200) >= 2

    def test_the_same_requests_one_after_another_do_not(self, target) -> None:
        recipe = race_recipe(target.base, parallel=None)
        recipe["steps"][1:1] = [
            {"id": f"again{i}", "method": "POST", "url": f"{target.base}/redeem"} for i in range(4)
        ]
        result = _run(target, recipe)
        assert result["vulnerable"] is False, result
        assert target.state["most_at_once"] == 1 and target.state["credit"] == COUPON

    def test_every_request_counts_toward_the_runs_cap(self, target) -> None:
        assert recipes.validate(race_recipe(target.base)).max_requests() == 5 + 1 + 2

    def test_an_approved_run_sends_all_of_them_under_the_approval(self, target) -> None:
        held_roe = {**target.roe, "approvals": {"state_changing": "required"}}
        (target.roots.control / "acme" / "roe.json").write_text(json.dumps(held_roe))
        first = _run(target, race_recipe(target.base))
        assert first["code"] == "APPROVAL_REQUIRED", first
        requests_path, decisions_path = paths_for(target.roots.control, target.roots.audit, "acme")
        (request,) = pending(requests_path, decisions_path)
        assert request["tool_args_redacted"]["max_requests"] == 8
        assert request["tool_args_redacted"]["steps"][0]["parallel"] == 5
        record_decision(decisions_path, request["request_id"], "allow", operator="operator")
        done = _run(target, race_recipe(target.base))
        assert done["vulnerable"] is True, done
        approved = {_stored(target.gateway, c).approval_id for c in done["evidence_capture_ids"]}
        assert approved == {request["request_id"]}

    def test_when_one_request_is_refused_none_of_them_is_sent(self, target) -> None:
        held_roe = {**target.roe, "approvals": {"state_changing": "required"}}
        (target.roots.control / "acme" / "roe.json").write_text(json.dumps(held_roe))
        recipe = recipes.validate(race_recipe(target.base))
        first = recipes.execute(target.gateway, "acme", recipe)
        _requests, decisions = paths_for(target.roots.control, target.roots.audit, "acme")
        record_decision(decisions, first["request_id"], "allow", operator="operator")
        grant = target.gateway.recipe_grant(
            "acme",
            recipe.name,
            recipe.canonical,
            [s.url for s in recipe.steps],
            recipe.approval_view(),
            recipe.max_requests(),
            actors=recipe.actors(),
        )
        assert grant is not None
        grant.remaining = 3
        result = recipes.run(target.gateway, "acme", recipe, grant=grant)
        assert result["status"] == "refused" and result["step"] == "redeem", result
        assert target.state["most_at_once"] == 0 and target.state["credit"] == 0

    @pytest.mark.parametrize("value", [1, 11, True, "5"])
    def test_parallel_is_a_count_from_2_to_10(self, target, value: Any) -> None:
        recipe = race_recipe(target.base)
        recipe["steps"][0]["parallel"] = value
        assert _error(recipe)[0] == "steps[0].parallel"

    def test_a_parallel_step_cannot_extract_a_value(self, target) -> None:
        recipe = race_recipe(target.base)
        recipe["steps"][0]["extract"] = {"x": {"from": "status"}}
        path, message = _error(recipe)
        assert path == "steps[0].extract" and "parallel" in message

    @pytest.mark.parametrize(
        ("condition", "path"),
        [
            ({"step": "redeem", "status": 200}, "verdict.vulnerable_if[0].step"),
            ({"step": "wallet", "differs_from": "redeem"}, "verdict.vulnerable_if[0].differs_from"),
        ],
    )
    def test_a_condition_cannot_judge_a_parallel_step(
        self, target, condition: dict[str, Any], path: str
    ) -> None:
        recipe = race_recipe(target.base)
        recipe["verdict"]["vulnerable_if"] = [condition]
        assert _error(recipe) == (path, recipes.RACE_VERDICT)

    def test_a_server_that_spends_the_coupon_atomically_is_not_vulnerable(self, target) -> None:
        result = _run(target, race_recipe(target.base, path="/redeem-once"))
        assert result["vulnerable"] is False, result
        assert target.state["most_at_once"] >= 2 and target.state["credit"] == COUPON

    def test_every_response_of_a_parallel_step_must_meet_its_expect(self, target) -> None:
        recipe = race_recipe(target.base, path="/redeem-once")
        recipe["steps"][0]["expect"] = {"status": 200}
        result = _run(target, recipe)
        assert result["outcome"] == recipes.PRECONDITION_FAILED, result


class TestKeepCookies:
    def test_the_anonymous_session_is_carried_from_step_to_step(self, target) -> None:
        result = _run(target, cart_recipe(target.base, keep_cookies=True))
        assert result["vulnerable"] is True, result

    def test_without_it_no_cookie_is_carried(self, target) -> None:
        result = _run(target, cart_recipe(target.base, keep_cookies=False))
        assert result["outcome"] == recipes.CONTROL_FAILED, result

    def test_a_cookie_goes_back_only_to_the_host_that_set_it(self, target) -> None:
        recipe = cart_recipe(target.base, keep_cookies=True)
        recipe["steps"].append(
            {"id": "elsewhere", "method": "GET", "url": f"{target.other}/whoami"}
        )
        recipe["steps"].append({"id": "same", "method": "GET", "url": f"{target.base}/whoami"})
        result = _run(target, recipe)
        bodies = {
            step["id"]: json.loads(_stored(target.gateway, step["capture_id"]).response_body)
            for step in result["steps"]
            if step["id"] in ("elsewhere", "same")
        }
        assert bodies["same"]["cookie"] == "sid=s0" and bodies["elsewhere"]["cookie"] == ""

    def test_a_cookie_the_server_expires_is_dropped(self, target) -> None:
        recipe = cart_recipe(target.base, keep_cookies=True)
        recipe["steps"].insert(2, {"id": "logout", "method": "GET", "url": f"{target.base}/logout"})
        assert _run(target, recipe)["outcome"] == recipes.CONTROL_FAILED

    def test_the_steps_own_cookie_header_wins(self, target) -> None:
        recipe = cart_recipe(target.base, keep_cookies=True)
        recipe["steps"].append(
            {
                "id": "who",
                "method": "GET",
                "url": f"{target.base}/whoami",
                "headers": {"Cookie": "sid=mine; theme=dark"},
            }
        )
        result = _run(target, recipe)
        last = _stored(target.gateway, result["steps"][-1]["capture_id"])
        assert json.loads(last.response_body)["cookie"] == "sid=mine; theme=dark"

    def test_a_step_sent_as_an_identity_carries_only_its_own_cookies(self, target) -> None:
        recipe = cart_recipe(target.base, keep_cookies=True)
        recipe["steps"].append(
            {"id": "as-alice", "method": "GET", "url": f"{target.base}/whoami", "identity": "alice"}
        )
        result = _run(target, recipe)
        last = _stored(target.gateway, result["steps"][-1]["capture_id"])
        assert json.loads(last.response_body)["cookie"] == "theme=alice"

    def test_a_cookie_set_for_an_identity_stays_out_of_the_anonymous_jar(self, target) -> None:
        recipe = cart_recipe(target.base, keep_cookies=True)
        recipe["steps"].insert(
            2, {"id": "hers", "method": "GET", "url": f"{target.base}/session", "identity": "alice"}
        )
        assert _run(target, recipe)["vulnerable"] is True

    def test_a_cookie_set_without_a_domain_is_not_sent_to_a_subdomain(self, target) -> None:
        roe = {
            **target.roe,
            "machine_enforcement": {"mode": "enforce", "in_scope": ["*.shop.test", "shop.test"]},
        }
        (target.roots.control / "acme" / "roe.json").write_text(json.dumps(roe))
        gateway = CaptureGateway(target.roots, opener=HostOnlyCookieSite(), sleep=lambda _s: None)
        recipe = cart_recipe("https://shop.test", keep_cookies=True)
        recipe["steps"] = [
            {"id": "login", "method": "GET", "url": "https://shop.test/login"},
            {"id": "sub", "method": "GET", "url": "https://api.shop.test/cart"},
            {"id": "cart", "method": "GET", "url": "https://shop.test/cart"},
        ]
        recipe["verdict"]["vulnerable_if"] = [{"step": "cart", "status": 200}]
        result = recipes.execute(gateway, "acme", recipes.validate(recipe))
        sent = {
            s["id"]: _stored(gateway, s["capture_id"]).request_headers.get("Cookie")
            for s in result["steps"]
        }
        gateway.store.close()
        assert sent == {"login": None, "sub": None, "cart": "sid=host-only"}

    def test_keep_cookies_is_true_or_false(self, target) -> None:
        assert _error({**cart_recipe(target.base, keep_cookies=True), "keep_cookies": "yes"})[
            0
        ] == ("keep_cookies")


class TestFiles:
    def test_files_and_fields_arrive_as_rfc_7578_parts(self, target) -> None:
        result = _run(target, upload_recipe(target.base))
        assert result["vulnerable"] is True, result
        (upload,) = target.state["uploads"]
        assert upload["content_type"].startswith("multipart/form-data; boundary=")
        parts = json.loads(_stored(target.gateway, result["steps"][0]["capture_id"]).response_body)[
            "parts"
        ]
        assert [(p["name"], p["filename"]) for p in parts[:2]] == [
            ("MAX_FILE_SIZE", None),
            ("Upload", None),
        ]
        file = parts[2]
        assert file["name"] == "uploaded" and file["type"] == "application/x-php"
        assert file["filename"].startswith("probe-") and "{{" not in file["filename"]
        assert file["content"].startswith("<?php echo 'marker-") and "{{" not in file["content"]
        assert file["content"].endswith("\r\n--not-a-boundary\r\n")
        assert upload["raw"].endswith(b"--\r\n")

    def test_a_file_name_a_response_would_break_is_not_sent(self, target) -> None:
        recipe = upload_recipe(target.base)
        recipe["steps"].insert(
            0,
            {
                "id": "wallet",
                "method": "GET",
                "url": f"{target.base}/wallet",
                "extract": {"quoted": {"from": "regex", "pattern": '"credit"'}},
            },
        )
        recipe["steps"][1]["files"]["uploaded"]["filename"] = "{{quoted}}.php"
        result = _run(target, recipe)
        assert result["outcome"] == recipes.PRECONDITION_FAILED, result
        assert target.state["uploads"] == []

    def test_the_operator_sees_each_files_name_type_and_size(self, target) -> None:
        view = recipes.validate(upload_recipe(target.base)).approval_view()
        (file,) = view["steps"][0]["files"]
        assert file["field"] == "uploaded" and file["filename"] == "probe-{{rand}}.php"
        assert file["content_type"] == "application/x-php" and file["bytes"] > 0
        assert "marker-" in file["preview"]

    @pytest.mark.parametrize(
        ("change", "path"),
        [
            ({"method": "GET", "body": None}, "steps[0].files"),
            ({"headers": {"Content-Type": "text/plain"}}, "steps[0].headers"),
            ({"body": "raw text"}, "steps[0].body"),
            ({"body": {"n": 1}}, "steps[0].body.n"),
            ({"files": {}}, "steps[0].files"),
            ({"files": {"f": {"filename": 'a".php', "content": "x"}}}, "steps[0].files.f.filename"),
            (
                {"files": {"f": {"filename": "a\r\n.php", "content": "x"}}},
                "steps[0].files.f.filename",
            ),
            ({"files": {"f\r\n": {"filename": "a.php", "content": "x"}}}, "steps[0].files.f\r\n"),
            (
                {"files": {"f": {"filename": "a", "content": "x", "mode": 1}}},
                "steps[0].files.f.mode",
            ),
            (
                {"files": {"f": {"filename": "a", "content": "x", "content_type": "x"}}},
                "steps[0].files.f.content_type",
            ),
        ],
    )
    def test_a_file_part_that_could_break_the_body_is_refused(
        self, target, change: dict, path: str
    ) -> None:
        recipe = copy.deepcopy(upload_recipe(target.base))
        recipe["steps"][0].update(change)
        recipe["steps"][0] = {k: v for k, v in recipe["steps"][0].items() if v is not None}
        assert _error(recipe)[0] == path
