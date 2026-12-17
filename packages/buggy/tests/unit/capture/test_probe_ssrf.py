"""The ``ssrf`` probe against a fake origin whose handlers fetch URLs the way real features do.

``fetcher`` is the fake server's HTTP client: the site's own pages answer, any
other host fails to resolve with the operating system's own message. The
handlers model a link preview, an image proxy and a webhook check, and their
safe counterparts (store the URL, an own-site allow-list). None of them matches
on the probe's values or knows its random host.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from buggy.capture.canary import Canary
from buggy.capture.probes import REGISTRY, run_probe
from buggy.capture.probes.ssrf import RESOLVER_ERROR, SSRF_MAX_REQUESTS, fragments

from .fake_web import BASE, SCOPE, make

HOME = (
    "<!doctype html><html><head><title>Acme Boards - plan work together</title></head><body>"
    "<h1>Welcome to Acme Boards</h1><p>Collect, annotate and share the links your team cares "
    "about. Sign in to see your boards and your saved searches.</p></body></html>"
)
MISSING = '{"error":"not found"}'
CANARY = "http://canary.test"
INTERNAL = re.compile(r"127\.|localhost|169\.254|\b10\.|192\.168\.|\[::1\]")


@pytest.fixture
def env(tmp_path: Path):
    made = make(tmp_path)
    made.web.route("GET", "/", lambda *_: (200, [], HOME))
    made.fetched = []
    yield made
    made.gateway.store.close()


def fetcher(env):
    """The fake server's own HTTP client."""

    def fetch(url: str) -> tuple[int, str]:
        env.fetched.append(url)
        parts = urlsplit(url)
        if f"{parts.scheme}://{parts.netloc}" != BASE:
            raise OSError("[Errno -2] Name or service not known")
        handler = env.web.routes.get(("GET", parts.path))
        if handler is None:
            return 404, MISSING
        status, headers, body = handler("GET", url, {}, b"")
        location = dict(headers).get("Location")
        return fetch(BASE + location) if location else (status, body)

    return fetch


def query(url: str, name: str) -> str:
    return parse_qs(urlsplit(url).query).get(name, [""])[0]


def preview(env, *, detail: bool = False):
    """``GET /api/preview?link=``: a link preview with the fetched page's title and an excerpt."""
    fetch = fetcher(env)

    def handler(_method, url, _headers, _body):
        try:
            status, body = fetch(query(url, "link"))
        except OSError as exc:
            error = f"could not load preview: {exc}" if detail else "could not load preview"
            return 502, [("Content-Type", "application/json")], json.dumps({"error": error})
        title = re.search(r"<title>(.*?)</title>", body)
        reply = {
            "status": status,
            "title": title.group(1) if title else "",
            "excerpt": re.sub(r"<[^>]+>", " ", body)[:300],
        }
        return 200, [("Content-Type", "application/json")], json.dumps(reply)

    env.web.route("GET", "/api/preview", handler)


def run(env, path: str, name: str, value: str = "https://news.example.org/a", **extra) -> dict:
    params = {"url": f"{BASE}{path}?{name}={value}", "parameter": name, "wait_seconds": 0}
    return run_probe(
        env.gateway, "acme", "ssrf", {**params, **extra}, canary=getattr(env, "canary", None)
    )


def check_evidence(env, result: dict) -> None:
    ids, details = result["evidence_capture_ids"], result["details"]
    assert len(ids) == len(env.web.seen) == details["requests_sent"] <= SSRF_MAX_REQUESTS
    assert details["max_requests"] == SSRF_MAX_REQUESTS == 9
    assert list(details["captures"].values()) == ids and details["control"]
    assert next(iter(details["captures"])) == "baseline"
    # No request, and no value in one, names an internal address.
    for _method, url, _headers, body in env.web.seen:
        assert not INTERNAL.search(url) and not INTERNAL.search(body.decode())
    assert not any(INTERNAL.search(url) for url in env.fetched)


class TestProvenByContent:
    def test_a_link_preview_returns_the_front_page_it_was_pointed_at(self, env) -> None:
        preview(env)
        result = run(env, "/api/preview", "link")
        assert result["status"] == "completed" and result["vulnerable"] is True, result
        assert (result["class"], result["cwe"]) == ("ssrf", "CWE-918")
        details = result["details"]
        assert details["technique"] == "response_content"
        assert list(details["captures"]) == [
            "baseline", "reference_page", "reference_missing", "own_page", "own_missing",
            "unresolvable",
        ]  # fmt: skip
        assert details["own_url"] == f"{BASE}/"
        assert re.fullmatch(r"http://bg[0-9a-f]{12}\.example/", details["unresolvable"])
        assert details["content"]["returned_for_the_missing_page"] == 0
        # The fake server really fetched what the parameter named.
        assert env.fetched[1:] == [details[k] for k in ("own_url", "missing_url", "unresolvable")]
        assert "Internal addresses were not requested" in result["summary"]
        check_evidence(env, result)

    def test_an_image_proxy_that_returns_the_fetched_bytes(self, env) -> None:
        fetch = fetcher(env)

        def proxy(_method, url, _headers, _body):
            try:
                _status, body = fetch(query(url, "src"))
            except OSError:
                return 404, [("Content-Type", "image/png")], ""
            return 200, [("Content-Type", "application/octet-stream")], body

        env.web.route("GET", "/img", proxy)
        result = run(env, "/img", "src")
        assert result["vulnerable"] is True, result
        assert result["details"]["technique"] == "response_content"
        check_evidence(env, result)

    def test_the_front_page_redirect_is_followed_once_for_the_reference(self, env) -> None:
        env.web.route("GET", "/", lambda *_: (302, [("Location", "/home")], ""))
        env.web.route("GET", "/home", lambda *_: (200, [], HOME))
        preview(env)
        result = run(env, "/api/preview", "link")
        assert result["vulnerable"] is True, result
        assert result["details"]["own_url"] == f"{BASE}/home"
        assert "reference_page_redirect" in result["details"]["captures"]
        check_evidence(env, result)

    def test_a_json_body_field_is_tested_and_needs_approval(self, tmp_path: Path) -> None:
        env = make(tmp_path, SCOPE)
        env.fetched = []
        env.web.route("GET", "/", lambda *_: (200, [], HOME))
        fetch = fetcher(env)

        def importer(_method, _url, _headers, body):
            try:
                _status, page = fetch(json.loads(body)["source_url"])
            except OSError:
                return 422, [], "import failed"
            return 201, [], json.dumps({"imported": page})

        env.web.route("POST", "/api/imports", importer)
        params = {
            "url": f"{BASE}/api/imports",
            "method": "POST",
            "location": "json",
            "parameter": "source_url",
            "body": {"name": "feed", "source_url": "https://example.com/"},
        }
        held = run_probe(env.gateway, "acme", "ssrf", params)
        assert held["code"] == "APPROVAL_REQUIRED" and env.web.seen == [], held
        env.gateway.store.close()


class TestProvenByResolverError:
    def test_a_webhook_check_that_reports_its_http_clients_error(self, env) -> None:
        fetch = fetcher(env)

        def register(_method, _url, _headers, body):
            target = json.loads(body).get("callback_url", "")
            try:
                fetch(target)
            except OSError as exc:
                return 422, [], json.dumps({"error": f"webhook endpoint check failed: {exc}"})
            return 201, [], json.dumps({"id": 31, "callback_url": target, "state": "verified"})

        env.web.route("POST", "/api/webhooks", register)
        result = run_probe(
            env.gateway,
            "acme",
            "ssrf",
            {
                "url": f"{BASE}/api/webhooks",
                "method": "POST",
                "location": "json",
                "parameter": "callback_url",
                "body": {"name": "ci", "callback_url": "https://example.com/"},
            },
        )
        assert result["vulnerable"] is True, result
        details = result["details"]
        assert details["technique"] == "resolver_error"
        assert details["resolver_error"] == "Name or service not known"
        assert details["statuses"] == {"own_page": 201, "own_missing": 201, "unresolvable": 422}
        assert "(blind)" in result["summary"]
        check_evidence(env, result)

    @pytest.mark.parametrize(
        "message",
        [
            "getaddrinfo ENOTFOUND bg0a.example",
            "cURL error 6: Could not resolve host: bg0a.example",
            "java.net.UnknownHostException: bg0a.example",
            "HTTPConnectionPool(host='bg0a.example', port=80): Max retries exceeded (Caused by "
            "NameResolutionError: Failed to resolve 'bg0a.example')",
            'Get "http://bg0a.example/": dial tcp: lookup bg0a.example: no such host',
            "net::ERR_NAME_NOT_RESOLVED at http://bg0a.example/",
            "php_network_getaddresses: getaddrinfo failed: Temporary failure in name resolution",
        ],
    )
    def test_the_resolver_errors_of_common_http_clients(self, message: str) -> None:
        assert RESOLVER_ERROR.search(message)

    @pytest.mark.parametrize(
        "message",
        [
            "callback_url must be an http(s) URL",
            "destination host is not allowed",
            "Unknown host: not on the allow-list",
            "could not load preview",
        ],
    )
    def test_a_validation_message_is_not_a_resolver_error(self, message: str) -> None:
        assert not RESOLVER_ERROR.search(message)


class TestNotFlagged:
    def test_an_endpoint_that_only_stores_and_echoes_the_url(self, env) -> None:
        env.web.route(
            "GET",
            "/api/bookmark",
            lambda _m, url, _h, _b: (200, [], json.dumps({"saved": query(url, "link")})),
        )
        result = run(env, "/api/bookmark", "link")
        # Nothing was fetched; without a listener a blind fetch cannot be ruled out.
        assert result["vulnerable"] is None and env.fetched == [], result
        assert "BUGGY_CANARY_BASE_URL" in result["summary"]
        check_evidence(env, result)

    def test_with_a_listener_and_no_callback_the_verdict_is_negative(self, env) -> None:
        env.canary = Canary(base_url=CANARY)
        env.web.route("GET", "/api/bookmark", lambda *_: (200, [], '{"saved":true}'))
        result = run(env, "/api/bookmark", "link")
        assert result["vulnerable"] is False, result
        assert "callback" in result["details"]["captures"]
        check_evidence(env, result)

    def test_an_own_site_allow_list_that_renders_the_site_layout(self, env) -> None:
        # A "you are leaving" page: own-site URLs get the site's layout (the same text
        # as the front page), anything else a terse refusal. Nothing is ever fetched.
        def leaving(_method, url, _headers, _body):
            to = query(url, "url")
            if urlsplit(to).netloc == urlsplit(BASE).netloc:
                return 200, [], HOME.replace("<h1>", f"<p>Continue to {to}</p><h1>")
            return 400, [], '{"error":"destination host is not allowed"}'

        env.web.route("GET", "/leaving", leaving)
        result = run(env, "/leaving", "url")
        assert result["vulnerable"] is None and env.fetched == [], result
        assert result["details"]["content"]["returned_for_the_missing_page"] > 0
        check_evidence(env, result)

    def test_a_page_that_shows_the_front_page_text_whatever_the_value(self, env) -> None:
        env.web.route("GET", "/welcome", lambda *_: (200, [], HOME))
        result = run(env, "/welcome", "next")
        assert result["vulnerable"] is None, result
        assert result["details"]["content"]["fragments_only_on_the_front_page"] == 0

    def test_a_resolver_error_for_every_value_proves_nothing(self, env) -> None:
        # The error text is part of the page (a status widget), not an answer to the value.
        env.web.route(
            "GET", "/status", lambda *_: (200, [], "upstream: getaddrinfo ENOTFOUND db.internal")
        )
        result = run(env, "/status", "url")
        assert result["vulnerable"] is None, result

    def test_a_single_page_app_that_serves_one_page_for_every_path(self, env) -> None:
        # The front page and the missing page are the same, so no text is the front
        # page's alone: content cannot prove a fetch here, and the probe says so.
        env.web.route("GET", "/", lambda *_: (200, [], HOME))
        fetch = fetcher(env)
        original = env.web.open

        def catch_all(request, timeout=None):
            path = urlsplit(request.full_url).path
            if ("GET", path) not in env.web.routes:
                env.web.route("GET", path, lambda *_: (200, [], HOME))
            return original(request, timeout)

        env.web.open = catch_all
        env.gateway._opener = env.web  # noqa: SLF001 - the same fake origin

        def proxy(_method, url, _headers, _body):
            try:
                return 200, [], fetch(query(url, "src"))[1]
            except OSError:
                return 502, [], "bad gateway"

        env.web.route("GET", "/proxy", proxy)
        result = run(env, "/proxy", "src")
        assert result["vulnerable"] is None, result


class TestCallback:
    def test_a_blind_fetch_is_proven_by_the_listener(self, env) -> None:
        env.canary = Canary(base_url=CANARY)

        def enqueue(_method, url, _headers, _body):
            value = query(url, "feed_url")
            if value.startswith(CANARY + "/c/"):
                token = urlsplit(value).path.split("/")[2]
                env.canary.record(
                    token, remote="203.0.113.9", method="GET", path="/", user_agent="feedbot"
                )
            return 202, [], '{"queued":true}'

        env.web.route("GET", "/api/feeds/check", enqueue)
        result = run(env, "/api/feeds/check", "feed_url")
        assert result["vulnerable"] is True, result
        assert result["details"]["technique"] == "callback"
        assert result["details"]["callbacks"][0]["remote"] == "203.0.113.9"


class TestShape:
    def test_registered_read_only_with_the_shared_parameters(self) -> None:
        spec = REGISTRY["ssrf"]
        assert (spec.vuln_class, spec.cwe, spec.state_changing) == ("ssrf", "CWE-918", False)
        assert {"url", "parameter", "method", "location", "value", "body"} <= set(spec.params)

    def test_fragments_are_long_enough_to_mean_something(self) -> None:
        assert fragments("<b>ok</b>") == []
        pieces = fragments(HOME)
        assert pieces[0] == "AcmeBoards-planworktogether"
        assert all(len(piece) >= 12 for piece in pieces)

    def test_a_dead_baseline_ends_the_run(self, env) -> None:
        def broken(request, timeout=None):
            raise OSError("connection reset")

        env.gateway._opener = type("Dead", (), {"open": staticmethod(broken)})()  # noqa: SLF001
        result = run(env, "/api/preview", "link")
        assert result["vulnerable"] is None and "baseline request failed" in result["summary"]
