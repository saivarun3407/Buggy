"""Reading a captured response: the agent can reach and search all of a large body.

A cross-tenant leak is rarely in the first kilobytes: a list endpoint returns the
caller's own rows first and the other tenant's after them. ``http_send`` shows the
start of the body; ``http_capture`` has to page to, and search for, the rest.
"""

from __future__ import annotations

import json

from buggy.capture.mcp_server import MAX_BODY_CHARS, SEND_BODY_CHARS, CaptureTools

from .test_gateway import ALICE_TOKEN, ORDER_URL, env, ident_env  # noqa: F401 - fixtures

LIST_URL = "https://app.acme.test/api/invoices"
LEAK = "bob@other-tenant.test"


def _large_list() -> list[dict]:
    """About 110 kB of the caller's own invoices, then one row of another tenant."""
    rows = [{"id": i, "owner": "alice@acme.test", "memo": "m" * 80} for i in range(900)]
    return [*rows, {"id": 9000, "owner": LEAK, "memo": "private"}]


def _tools(env) -> tuple[CaptureTools, str]:  # noqa: F811
    gateway, site, _roots = env
    site.routes[("GET", LIST_URL)] = (200, _large_list())
    tools = CaptureTools(gateway, None, "acme")
    return tools, tools.http_send("acme", "GET", LIST_URL)["capture_id"]


def test_http_send_says_how_long_the_body_is_and_where_to_read_on(env) -> None:  # noqa: F811
    gateway, site, _roots = env
    site.routes[("GET", LIST_URL)] = (200, _large_list())
    sent = CaptureTools(gateway, None, "acme").http_send("acme", "GET", LIST_URL)
    assert len(sent["response_body"]) == SEND_BODY_CHARS and LEAK not in sent["response_body"]
    assert sent["response_truncated"] is True and sent["next_offset"] == SEND_BODY_CHARS
    assert sent["response_body_chars"] == sent["response_bytes"] > 100_000


def test_a_field_past_the_largest_window_is_found_and_read(env) -> None:  # noqa: F811
    tools, capture_id = _tools(env)
    # The largest single window does not reach it: this is all an agent could read before.
    first = tools.http_capture("acme", capture_id, 10**9)
    assert len(first["response_body"]) == MAX_BODY_CHARS and LEAK not in first["response_body"]
    assert first["next_offset"] == MAX_BODY_CHARS

    found = tools.http_capture("acme", capture_id, find=LEAK.upper())  # case is ignored
    assert found["match_count"] == 1 and "response_body" not in found
    (match,) = found["matches"]
    assert match["offset"] > MAX_BODY_CHARS and LEAK in match["context"]
    assert '"id": 9000' in match["context"]  # enough context to see whose row it is

    window = tools.http_capture("acme", capture_id, 400, offset=match["offset"] - 50)
    assert window["response_body_offset"] == match["offset"] - 50
    assert LEAK in window["response_body"] and len(window["response_body"]) <= 400
    assert "next_offset" not in window and window["response_truncated"] is False  # the end


def test_paging_with_next_offset_returns_the_whole_body_once(env) -> None:  # noqa: F811
    tools, capture_id = _tools(env)
    parts, offset = [], 0
    while offset is not None:
        page = tools.http_capture("acme", capture_id, MAX_BODY_CHARS, offset=offset)
        parts.append(page["response_body"])
        offset = page.get("next_offset")
    assert json.loads("".join(parts)) == _large_list()


def test_a_string_that_is_not_there_has_no_match_and_a_small_body_is_whole(env) -> None:  # noqa: F811
    tools, capture_id = _tools(env)
    missing = tools.http_capture("acme", capture_id, find="carol@nowhere.test")
    assert missing["matches"] == [] and missing["match_count"] == 0

    gateway, site, _roots = env
    site.routes[("GET", ORDER_URL)] = (200, {"id": 7})
    small = tools.http_send("acme", "GET", ORDER_URL)
    assert json.loads(small["response_body"]) == {"id": 7}
    assert small["response_truncated"] is False and "next_offset" not in small
    assert tools.http_capture("acme", small["capture_id"], offset=10**6)["response_body"] == ""


def test_searching_never_shows_a_session_value_or_a_login_body(ident_env) -> None:  # noqa: F811
    gateway, site, _roots = ident_env
    echo = "https://app.acme.test/debug/echo"
    padding = "p" * 50_000
    site.routes[("GET", echo)] = lambda headers, _b: (
        200,
        {"padding": padding, "authorization": headers.get("authorization")},
    )
    tools = CaptureTools(gateway, None, "acme")
    capture_id = tools.http_send("acme", "GET", echo, identity="alice")["capture_id"]
    for shown in (
        tools.http_capture("acme", capture_id, find=ALICE_TOKEN),
        tools.http_capture("acme", capture_id, find="authorization"),
        tools.http_capture("acme", capture_id, 400, offset=50_000),
    ):
        assert ALICE_TOKEN not in json.dumps(shown)
    assert tools.http_capture("acme", capture_id, find=ALICE_TOKEN)["match_count"] == 0

    (login,) = gateway.store.list("acme", probe="login")
    hidden = tools.http_capture("acme", login.id, find="token")
    assert hidden["matches"] == [] and ALICE_TOKEN not in json.dumps(hidden)
