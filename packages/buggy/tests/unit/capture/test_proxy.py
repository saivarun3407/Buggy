"""The browsing proxy: a browser's requests go through the capture gateway, HTTPS included."""

from __future__ import annotations

import http.client
import json
import ssl
import threading
from pathlib import Path

import pytest

from buggy.capture import proxy
from buggy.capture.gateway import CaptureGateway, Roots
from buggy.cli import approvals as approvals_cli
from buggy.pipeline.tools import browsed

from .test_gateway import Site


def _roe(**extra) -> dict:
    return {"machine_enforcement": {"mode": "enforce", "in_scope": ["app.acme.test"]}, **extra}


class Running:
    def __init__(self, tmp_path: Path, *, approvals: bool, approval_wait: float = 5.0) -> None:
        self.roots = Roots(
            control=tmp_path / "control", audit=tmp_path / "audit", data=tmp_path / "data"
        )
        (self.roots.control / "acme").mkdir(parents=True)
        roe = _roe() if approvals else _roe(approvals={"state_changing": "not_required"})
        (self.roots.control / "acme" / "roe.json").write_text(json.dumps(roe))
        self.site = Site()
        self.gateway = CaptureGateway(self.roots, opener=self.site, sleep=lambda _s: None)
        self.browsed_root = tmp_path / "browsed"
        self.server = proxy.build(
            "acme",
            port=0,
            roots=self.roots,
            gateway=self.gateway,
            approval_wait=approval_wait,
            browsed_root=self.browsed_root,
        )
        self.server.sleep = self._poll
        self.polls = 0
        self.on_poll = None
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _poll(self, _seconds: float) -> None:
        self.polls += 1
        if self.on_poll is not None:
            self.on_poll()

    def https(self, host: str = "app.acme.test") -> http.client.HTTPSConnection:
        context = ssl.create_default_context(cafile=str(self.roots.data / "proxy-ca" / "ca.pem"))
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.port, context=context, timeout=10
        )
        connection.set_tunnel(host, 443)
        return connection

    def browsed_lines(self) -> list[dict]:
        return browsed.load("acme", self.browsed_root)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.gateway.store.close()


@pytest.fixture
def run(tmp_path: Path):
    running = Running(tmp_path, approvals=False)
    yield running
    running.close()


@pytest.fixture
def held(tmp_path: Path):
    running = Running(tmp_path, approvals=True)
    yield running
    running.close()


def test_https_goes_through_the_gateway_and_is_recorded(run) -> None:
    run.site.routes[("GET", "https://app.acme.test/me?tab=1")] = (200, {"id": 7})
    connection = run.https()
    connection.request("GET", "/me?tab=1", headers={"Cookie": "session=abc"})
    response = connection.getresponse()
    assert response.status == 200 and json.loads(response.read()) == {"id": 7}
    # The certificate is for the host the browser asked for, signed by the proxy's CA.
    cert = connection.sock.getpeercert()  # type: ignore[union-attr]
    assert ("DNS", "app.acme.test") in cert["subjectAltName"]
    [capture] = run.gateway.store.list("acme")
    assert capture.url == "https://app.acme.test/me?tab=1" and capture.note == proxy.NOTE
    # The browser's cookie went to the target; the encoding was asked for plain.
    _method, _url, headers, _body = run.site.seen[0]
    assert headers["cookie"] == "session=abc" and headers["accept-encoding"] == "identity"
    # Keep-alive: a second request on the same tunnel.
    run.site.routes[("GET", "https://app.acme.test/b")] = (200, {"b": 1})
    connection.request("GET", "/b")
    assert connection.getresponse().status == 200
    connection.close()


def test_plain_http_requests_work_too(run) -> None:
    run.site.routes[("GET", "http://app.acme.test/")] = (200, {"home": True})
    connection = http.client.HTTPConnection("127.0.0.1", run.port, timeout=10)
    connection.request("GET", "http://app.acme.test/")
    assert connection.getresponse().status == 200
    connection.close()


def test_an_off_scope_host_is_refused_at_connect(run) -> None:
    connection = run.https("evil.example")
    with pytest.raises(OSError, match="403"):
        connection.request("GET", "/")
    assert run.site.seen == [] and run.gateway.store.list("acme") == []


def test_a_state_changing_request_waits_for_approval_then_goes(held) -> None:
    url = "https://app.acme.test/account/email"
    held.site.routes[("POST", url)] = (200, {"ok": True})

    def approve() -> None:
        requests = held.roots.audit / "acme" / "approvals" / "requests.jsonl"
        for line in requests.read_text().splitlines():
            approvals_cli.record_decision(
                held.roots.control / "acme" / "approvals" / "decisions.jsonl",
                json.loads(line)["request_id"],
                "allow",
            )

    held.on_poll = approve
    connection = held.https()
    connection.request(
        "POST",
        "/account/email",
        body="email=a%40b.test&csrf_token=xyz",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    response = connection.getresponse()
    assert response.status == 200 and held.polls >= 1
    assert [s[0] for s in held.site.seen] == ["POST"]
    connection.close()
    # The shape is kept for recon; the token's value is not.
    [line] = held.browsed_lines()
    assert line["method"] == "POST" and line["body"] == "form"
    assert line["fields"] == [
        {"name": "email", "value": "a@b.test"},
        {"name": "csrf_token", "value": ""},
    ]


def test_a_held_request_that_is_not_approved_in_time_is_not_sent(tmp_path: Path) -> None:
    running = Running(tmp_path, approvals=True, approval_wait=0)
    try:
        connection = running.https()
        connection.request("DELETE", "/orders/9")
        response = connection.getresponse()
        page = response.read().decode()
        assert response.status == 403
        assert response.getheader("X-Buggy-Refused") == "APPROVAL_REQUIRED"
        assert "buggy-cli approvals allow acme apr-" in page
        assert running.site.seen == [] and running.browsed_lines() == []
    finally:
        running.close()


def test_static_files_are_not_written_for_recon(run) -> None:
    run.site.routes[("GET", "https://app.acme.test/logo.png")] = (200, {"x": 1})
    run.site.routes[("GET", "https://app.acme.test/search?q=shoes")] = (200, {"r": []})
    connection = run.https()
    for path in ("/logo.png", "/search?q=shoes"):
        connection.request("GET", path)
        connection.getresponse().read()
    connection.close()
    assert [line["url"] for line in run.browsed_lines()] == ["https://app.acme.test/search?q=shoes"]


def test_the_certificate_key_survives_a_restart(tmp_path: Path) -> None:
    first = proxy.CertificateAuthority(tmp_path / "ca")
    second = proxy.CertificateAuthority(tmp_path / "ca")
    assert first.spki == second.spki
    assert first.ca_cert.serial_number == second.ca_cert.serial_number


def test_no_enforced_scope_no_proxy(tmp_path: Path) -> None:
    roots = Roots(control=tmp_path / "c", audit=tmp_path / "a", data=tmp_path / "d")
    with pytest.raises(proxy.GatewayRefusal):
        proxy.build("nope", port=0, roots=roots)
