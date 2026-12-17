"""Planning ``ssrf`` and ``cors``: which inputs take a URL, where a run is held, what is asked."""

from __future__ import annotations

import pytest

from buggy.capture.probes import REGISTRY
from buggy.capture.probes.registry import needs_run_approval
from buggy.pipeline import sweep
from buggy.pipeline.tools.params import hints_for

API = "https://app.test/api/webhooks"


def parameter(url: str, name: str, *, location="query", method="GET", example=""):
    return {
        "type": "parameter",
        "attrs": {
            "name": name,
            "location": location,
            "method": method,
            "url": url,
            "example": example,
            "hints": hints_for(name, [example]),
        },
    }


@pytest.mark.parametrize(
    "name",
    [
        "callback_url", "webhookUrl", "webhook_url", "avatar_url", "redirect_uri", "return_url",
        "imageUrl", "import_url", "link", "goto", "profile.website_url", "items[].href",
    ],
)  # fmt: skip
def test_a_name_with_a_url_word_is_url_like(name: str) -> None:
    assert "url-like" in hints_for(name)


@pytest.mark.parametrize(
    "name", ["name", "next_cursor", "nextPageToken", "returnReason", "curl", "linked", "title"]
)
def test_a_name_without_one_is_not(name: str) -> None:
    assert "url-like" not in hints_for(name)


def test_a_url_query_parameter_gets_an_unheld_ssrf_run() -> None:
    records = {"parameter": [parameter("https://app.test/api/preview", "link")]}
    plan = {s["probe"]: s for s in sweep.plan(records)["steps"]}
    assert set(plan) == {"ssrf", "open_redirect", "rfi", "xss_reflected"}
    run = plan["ssrf"]
    assert run["params"] == {
        "url": "https://app.test/api/preview?link=https%3A%2F%2Fexample.com%2F",
        "parameter": "link",
        "method": "GET",
        "location": "query",
    }
    assert not needs_run_approval(REGISTRY["ssrf"], run["params"])


def test_a_url_body_field_gets_an_ssrf_run_that_is_held_for_approval() -> None:
    records = {
        "parameter": [
            parameter(API, "callback_url", location="body", method="POST"),
            parameter(API, "name", location="body", method="POST"),
        ]
    }
    plan = sweep.plan_state_changing(records, identity="alice", budget=sweep.MAX_BUDGET)["steps"]
    assert plan[0]["probe"] == "ssrf"  # the most valuable run of the operation goes first
    (run,) = [s for s in plan if s["probe"] == "ssrf"]
    assert run["params"] == {
        "url": API,
        "method": "POST",
        # A URL field is given a URL: "test" is refused and takes every other run with it.
        "body": {"callback_url": "https://example.com/", "name": "test"},
        "identity": "alice",
        "parameter": "callback_url",
        "location": "json",
    }
    assert needs_run_approval(REGISTRY["ssrf"], run["params"])
    assert not [s for s in plan if s["probe"] == "ssrf" and s["params"]["parameter"] == "name"]


def test_a_plain_text_field_gets_no_ssrf_run() -> None:
    records = {"parameter": [parameter(API, "name", location="body", method="POST")]}
    plan = sweep.plan_state_changing(records, budget=sweep.MAX_BUDGET)["steps"]
    assert plan and "ssrf" not in {s["probe"] for s in plan}


def operation(method: str, url: str) -> dict:
    return {
        "type": "api_operation",
        "value": f"{method} {url}",
        "attrs": {"method": method, "url": url},
    }


def test_cors_is_asked_of_the_api_not_only_of_the_front_page() -> None:
    # The front page of a single-page app is static; the API is what sends CORS headers.
    records = {
        "http_service": [{"value": "https://app.test/", "attrs": {"url": "https://app.test/"}}],
        "api_operation": [
            operation("GET", "https://api.app.test/v2/me"),
            operation("GET", "https://api.app.test/v2/orders/{id}"),
            operation("POST", "https://api.app.test/v2/orders"),
            operation("DELETE", "https://api.app.test/v2/me"),
        ],
    }
    asked = [s for s in sweep.plan(records)["steps"] if s["probe"] == "cors"]
    assert [(s["params"], s["why"]) for s in asked] == [
        ({"url": "https://api.app.test/v2/me"}, "API endpoint"),
        ({"url": "https://app.test/"}, "live service"),
    ]


def test_api_cors_runs_are_capped() -> None:
    records = {
        "api_operation": [operation("GET", f"https://api.app.test/v2/r{n}") for n in range(40)]
    }
    asked = [s for s in sweep.plan(records, budget=sweep.MAX_BUDGET)["steps"]]
    assert len(asked) == sweep.MAX_SERVICES and {s["probe"] for s in asked} == {"cors"}
