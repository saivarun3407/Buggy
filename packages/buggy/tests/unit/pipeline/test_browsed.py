"""What was browsed through the proxy becomes recon records the probes read."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from buggy.pipeline.store import ReconStore
from buggy.pipeline.tools import browsed

from .test_pipeline_flow import FakeOpener, FakeTools, _pipeline


def _line(method: str, url: str, **extra) -> dict:
    return {"ts": 1.0, "method": method, "url": url, "status": 200, "capture_id": "c1", **extra}


def test_shapes_become_records() -> None:
    entries = [
        _line("GET", "https://a.test/search?q=shoes", response_type="text/html"),
        _line("GET", "https://a.test/app.js", response_type="application/javascript"),
        _line(
            "POST",
            "https://a.test/account/email?step=2",
            body="form",
            fields=[{"name": "email", "value": "a@b.test"}, {"name": "csrf", "value": ""}],
        ),
        _line("PUT", "https://a.test/api/cart/7", body="json", json_fields=["qty", "item.id"]),
        _line("GET", "https://a.test/gone", status=404),
        _line("OPTIONS", "https://a.test/api/cart/7"),
    ]
    by_value = {r.value: r for r in browsed.records(entries)}
    assert set(by_value) == {
        "https://a.test/search?q=shoes",
        "https://a.test/app.js",
        "POST https://a.test/account/email",
        "PUT https://a.test/api/cart/7",
    }
    assert by_value["https://a.test/app.js"].type.value == "js_file"
    post = by_value["POST https://a.test/account/email"].attrs
    assert {p["name"]: p["in"] for p in post["parameters"]} == {
        "step": "query",
        "email": "formData",
        "csrf": "formData",
    }
    assert by_value["PUT https://a.test/api/cart/7"].attrs["request_body_properties"] == [
        "qty",
        "item.id",
    ]


def test_the_proxy_never_writes_a_credential() -> None:
    line = browsed.entry(
        method="POST",
        url="https://a.test/login?next=/home&token=abc",
        status=200,
        response_type="text/html",
        request_type="application/x-www-form-urlencoded",
        body=b"user=bob&password=hunter2",
        capture_id="c",
        ts=1.0,
    )
    assert line is not None
    assert "abc" not in line["url"] and "next=%2Fhome" in line["url"]
    assert line["fields"] == [{"name": "user", "value": "bob"}, {"name": "password", "value": ""}]
    assert browsed.body_fields("application/json", b'{"a": {"b": 1}, "c": [{"d": 2}]}') == (
        "json",
        [],
        ["a.b", "c[].d"],
    )


# ── in the pipeline ──────────────────────────────────────────────────


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(browsed.ENV_ROOT, str(tmp_path / "browsed"))
    store = ReconStore(tmp_path / "data" / "recon.sqlite3")
    yield {
        "store": store,
        "root": tmp_path / "data",
        "tools": FakeTools(),
        "opener": FakeOpener(),
        "browsed": tmp_path / "browsed" / "acme" / "browsed.jsonl",
    }
    store.close()


def _write(env, *lines: dict) -> None:
    path: Path = env["browsed"]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(json.dumps(line) + "\n")


def _parameters(env) -> dict[str, dict]:
    rows = env["store"].query_records("acme", record_type="parameter")
    return {r.value: r.attrs for r in rows}


def test_browsed_requests_become_parameters_the_probes_read(env) -> None:
    _write(
        env,
        _line(
            "POST",
            "https://www.acme.test/account/email",
            body="form",
            fields=[{"name": "new_email", "value": "x@y.test"}],
        ),
        _line("GET", "https://evil.example/x?leak=1"),  # off scope: dropped
    )
    first = _pipeline(env).run()
    ops = env["store"].query_records("acme", record_type="api_operation")
    assert [r.source_tool for r in ops if "account/email" in r.value] == [browsed.NAME]
    assert "POST https://www.acme.test/account/email form:new_email" in _parameters(env)
    assert not any("evil.example" in v for v in _parameters(env))

    # Browsing more re-runs recon for that host only; nothing else is re-done.
    _write(env, _line("GET", "https://www.acme.test/orders?status=open"))
    again = _pipeline(env).run()
    assert "GET https://www.acme.test/orders query:status" in _parameters(env)
    services = env["store"].query_records("acme", record_type="http_service")
    www = [r for r in services if r.asset == "www.acme.test"]
    assert (
        0 < again["stages"]["urls"]["processed"] == len(www) < first["stages"]["urls"]["processed"]
    )


def test_nothing_browsed_changes_nothing(env) -> None:
    _pipeline(env).run()
    again = _pipeline(env).run()
    assert again["stages"]["urls"]["processed"] == 0


def test_a_browsed_json_body_keeps_what_each_field_is_never_its_value() -> None:
    body = json.dumps(
        {
            "url": "https://hooks.partner.test/in",
            "active": True,
            "count": 3,
            "ratio": 1.5,
            "tags": ["a"],
            "owner": {"id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301", "email": "al@corp.test"},
            "password": "hunter2",
            "note": "call me",
            "when": "2024-01-01",
            "nothing": None,
        }
    ).encode()
    kinds = browsed.json_kinds("application/json; charset=utf-8", body)
    assert kinds == {
        "url": "uri",
        "active": "boolean",
        "count": "integer",
        "ratio": "number",
        "tags": "array",
        "owner.id": "uuid",
        "owner.email": "email",
        "note": "string",
        "when": "date",
    }
    assert browsed.json_kinds("text/plain", body) == {}
    assert browsed.json_kinds("application/json", b"{not json") == {}
    line = browsed.entry(
        method="POST",
        url="https://a.test/api/webhooks",
        status=201,
        response_type="application/json",
        request_type="application/json",
        body=body,
        capture_id="c",
        ts=1.0,
    )
    assert line is not None and line["json_kinds"] == kinds
    written = json.dumps(line)
    for value in ("hooks.partner.test", "hunter2", "al@corp.test", "call me", "3f2504e0"):
        assert value not in written
    (record,) = browsed.records([line])
    assert record.attrs["request_body_kinds"] == kinds
