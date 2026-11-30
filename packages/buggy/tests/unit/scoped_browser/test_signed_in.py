"""The agent's browser page signed in as a test account, against a real Chromium.

The session arrives as the capture server sends it (``session_json``). The
local server echoes the cookie and Authorization header it received into the
page, so the tests see both what was sent and what the agent can read back.

Opt-in: ``BUGGY_BROWSER_TEST=1`` with Playwright and a Chromium build installed.
"""

from __future__ import annotations

import asyncio
import html
import json
import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("BUGGY_BROWSER_TEST") != "1", reason="set BUGGY_BROWSER_TEST=1"
)
pytest.importorskip("playwright")

from buggy.capture.store import REDACTED  # noqa: E402
from buggy.scoped_browser.session import BrowserError, ScopedBrowser, find_chromium  # noqa: E402

if find_chromium() is None:
    pytest.skip("no Chromium build available for Playwright", allow_module_level=True)

ALICE = {"headers": {"Authorization": "Bearer tok-alice-0123456789"}, "cookies": {"sid": "a" * 16}}
BOB = {"headers": {}, "cookies": {"sid": "b" * 16}}


@pytest.fixture
def site(tmp_path: Path) -> Iterator[SimpleNamespace]:
    seen: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            cookie, auth = self.headers.get("Cookie") or "", self.headers.get("Authorization") or ""
            if self.path == "/":
                seen.append((cookie, auth))
            body = f"<p>cookie {html.escape(cookie)} auth {html.escape(auth)}</p>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    control = tmp_path / "control"
    (control / "acme").mkdir(parents=True)
    scope = {
        "machine_enforcement": {"mode": "enforce", "in_scope": ["127.0.0.1"]},
        "network": {"allow_private_targets": True},
    }
    (control / "acme" / "roe.json").write_text(json.dumps(scope))
    browser = ScopedBrowser(control, tmp_path / "audit")
    yield SimpleNamespace(
        url=f"http://127.0.0.1:{server.server_address[1]}/", seen=seen, browser=browser
    )
    server.shutdown()
    server.server_close()


def _run(coro):
    return asyncio.run(coro)


def test_a_signed_in_page_sends_the_session_but_never_shows_it(site) -> None:
    async def scenario() -> tuple[dict, dict]:
        try:
            await site.browser.open(
                "acme", site.url, identity="alice", session_json=json.dumps(ALICE)
            )
            return await site.browser.text("acme"), await site.browser.evaluate(
                "acme", "document.cookie"
            )
        finally:
            await site.browser.close()

    text, cookie = _run(scenario())
    assert site.seen[-1] == (f"sid={'a' * 16}", "Bearer tok-alice-0123456789")
    assert "a" * 16 not in text["text"] and "tok-alice-0123456789" not in text["text"]
    assert text["text"].count(REDACTED) == 2
    assert cookie["result"] == '""'


def test_another_identity_starts_a_fresh_session_and_none_keeps_the_current_one(site) -> None:
    async def scenario() -> None:
        try:
            await site.browser.open(
                "acme", site.url, identity="alice", session_json=json.dumps(ALICE)
            )
            await site.browser.open("acme", site.url, identity="bob", session_json=json.dumps(BOB))
            await site.browser.open("acme", site.url)
        finally:
            await site.browser.close()

    _run(scenario())
    assert [cookie for cookie, _auth in site.seen] == [
        f"sid={'a' * 16}",
        f"sid={'b' * 16}",
        f"sid={'b' * 16}",
    ]
    assert site.seen[1][1] == ""  # alice's header did not follow her out


def test_an_identity_without_its_session_is_refused(site) -> None:
    with pytest.raises(BrowserError, match="capture server"):
        _run(site.browser.open("acme", site.url, identity="alice"))
    assert site.seen == []
