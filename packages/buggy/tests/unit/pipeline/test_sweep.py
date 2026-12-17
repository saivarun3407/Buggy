"""The probe sweep plan: fixed rules, read-only, bounded."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

import pytest

from buggy.capture.probes import REGISTRY
from buggy.pipeline import sweep
from buggy.pipeline.tools.params import hints_for


def parameter(url: str, name: str, *, hints=(), example="", location="query", method="GET"):
    return {
        "type": "parameter",
        "value": f"{method} {url} {location}:{name}",
        "attrs": {
            "name": name,
            "location": location,
            "method": method,
            "url": url,
            "example": example,
            "hints": list(hints),
        },
    }


def steps(records: dict, **kwargs) -> list[dict]:
    return sweep.plan(records, **kwargs)["steps"]


def probes_on(plan: list[dict], name: str) -> list[str]:
    return sorted(s["probe"] for s in plan if s["params"].get("parameter") == name)


class TestWhichProbe:
    @pytest.mark.parametrize(
        ("hints", "expected"),
        [
            ([], ("sqli", "xss_reflected", "ssti")),
            # A typed parameter is echoed into pages too: each also gets xss_reflected.
            (["id-like"], ("sqli", "xss_reflected")),
            (["numeric"], ("sqli", "xss_reflected")),
            (["file-like"], ("path_traversal", "rfi", "xss_reflected")),
            (["url-like"], ("ssrf", "open_redirect", "rfi", "xss_reflected")),
            (
                ["file-like", "url-like", "numeric"],
                ("path_traversal", "ssrf", "open_redirect", "rfi", "sqli", "xss_reflected"),
            ),
            (["auth-like"], ()),
            (["auth-like", "id-like"], ()),
        ],
    )
    def test_by_hint(self, hints: list[str], expected: tuple[str, ...]) -> None:
        assert sweep.probes_for(hints) == expected

    def test_every_planned_probe_is_registered_and_read_only(self) -> None:
        for name in sweep.PRIORITY:
            assert name in REGISTRY and REGISTRY[name].state_changing is False


class TestParameters:
    @pytest.mark.parametrize(
        ("name", "example"),
        [("next", "/account"), ("page", "2"), ("id", "1042"), ("limit", "20")],
    )
    def test_a_typed_parameter_is_also_tested_for_reflection(self, name, example) -> None:
        # A sign-in page writes ?next= into a hidden field, a list page writes
        # ?page= into "page 2 of 9": the hint names more probes, it does not take XSS away.
        hints = hints_for(name, [example])
        assert hints and "auth-like" not in hints
        record = parameter("https://a.test/list", name, example=example, hints=hints)
        plan = steps({"parameter": [record]})
        assert "xss_reflected" in probes_on(plan, name) and len(probes_on(plan, name)) >= 2

    def test_a_credential_parameter_still_gets_no_reflection_probe(self) -> None:
        record = parameter("https://a.test/list", "token", example="abc", hints=["auth-like"])
        assert steps({"parameter": [record]}) == []

    def test_a_text_parameter_gets_the_three_text_probes(self) -> None:
        plan = steps({"parameter": [parameter("https://a.test/search", "q", example="shoes")]})
        assert probes_on(plan, "q") == ["sqli", "ssti", "xss_reflected"]
        for step in plan:
            assert step["params"] == {
                "url": "https://a.test/search?q=shoes",
                "parameter": "q",
                "method": "GET",
                "location": "query",
            }

    def test_body_and_non_get_query_parameters_are_not_planned(self) -> None:
        # Bodies and non-GET requests are left to the state-changing sweep; path,
        # header and cookie locations are covered by their own tests below.
        url = "https://a.test/items"
        records = {
            "parameter": [
                parameter(url, "body_field", location="body", method="POST"),
                parameter(url, "posted", method="POST"),
            ]
        }
        assert steps(records) == []

    def test_a_credential_is_never_probed_or_sent_as_a_sibling(self) -> None:
        url = "https://a.test/report"
        records = {
            "parameter": [
                parameter(url, "token", hints=["auth-like"], example="<redacted>"),
                parameter(url, "signature", example="<redacted>"),
                parameter(url, "page", hints=["file-like"], example="home.html"),
            ]
        }
        plan = steps(records)
        assert sorted(s["probe"] for s in plan) == ["path_traversal", "rfi", "xss_reflected"]
        for step in plan:
            query = dict(parse_qsl(urlsplit(step["params"]["url"]).query))
            assert query == {"page": "home.html"}

    def test_siblings_keep_their_known_values(self) -> None:
        url = "https://a.test/list"
        records = {
            "parameter": [
                parameter(url, "id", hints=["id-like", "numeric"], example="7"),
                parameter(url, "lang", example="en"),
            ]
        }
        first, second = [s for s in steps(records) if s["params"]["parameter"] == "id"]
        assert (first["probe"], second["probe"]) == ("sqli", "xss_reflected")
        for step in (first, second):
            query = parse_qsl(urlsplit(step["params"]["url"]).query)
            assert query == [("id", "7"), ("lang", "en")]

    def test_a_parameter_seen_without_a_value_gets_a_baseline(self) -> None:
        records = {
            "parameter": [
                parameter("https://a.test/a", "file", hints=["file-like"]),
                parameter("https://a.test/b", "next", hints=["url-like"]),
                parameter("https://a.test/c", "id", hints=["id-like"]),
            ]
        }
        urls = sorted((s["probe"], s["params"]["url"]) for s in steps(records))
        assert urls == [
            ("open_redirect", "https://a.test/b?next=%2F"),
            ("path_traversal", "https://a.test/a?file=index.html"),
            ("rfi", "https://a.test/a?file=index.html"),
            ("rfi", "https://a.test/b?next=index.html"),
            ("sqli", "https://a.test/c?id=1"),
            ("ssrf", "https://a.test/b?next=https%3A%2F%2Fexample.com%2F"),
            ("xss_reflected", "https://a.test/a?file=test"),
            ("xss_reflected", "https://a.test/b?next=test"),
            ("xss_reflected", "https://a.test/c?id=test"),
        ]

    def test_distinct_endpoints_sharing_a_name_are_each_probed(self) -> None:
        # /api/users, /api/orders and /api/invoices are different resources that
        # happen to share the id parameter: each must be probed, not capped away.
        records = {
            "parameter": [
                parameter(f"https://a.test/api/{resource}", "id", hints=["id-like"], example="1")
                for resource in ("users", "orders", "invoices")
            ]
        }
        probed = {urlsplit(s["params"]["url"]).path for s in steps(records) if s["probe"] == "sqli"}
        assert probed == {"/api/users", "/api/orders", "/api/invoices"}

    def test_one_route_template_is_probed_on_a_bounded_number_of_urls(self) -> None:
        # /product/1, /product/2, ... are the same endpoint under different ids;
        # the shared ref parameter is probed on at most MAX_URLS_PER_NAME of them.
        records = {
            "parameter": [
                parameter(f"https://a.test/product/{n}", "ref", example="x") for n in range(6)
            ]
            + [parameter("https://b.test/product/1", "ref", example="x")]
        }
        sqli = [s for s in steps(records) if s["probe"] == "sqli"]
        hosts = [s["host"] for s in sqli]
        assert hosts.count("a.test") == sweep.MAX_URLS_PER_NAME and hosts.count("b.test") == 1

    def test_malformed_records_are_ignored(self) -> None:
        records = {
            "parameter": [
                {"type": "parameter"},
                {"attrs": "nope"},
                parameter("ftp://a.test/x", "q"),
                parameter("https://a.test/x?already=1", "q"),
                parameter("https://a.test/x", ""),
            ]
        }
        assert steps(records) == []


class TestPathParameters:
    def test_a_file_path_parameter_gets_the_path_capable_probes(self) -> None:
        records = {
            "parameter": [
                parameter(
                    "https://a.test/download/{file}", "file", location="path", hints=["file-like"]
                )
            ]
        }
        plan = steps(records)
        assert sorted(s["probe"] for s in plan) == ["path_traversal", "rfi", "xss_reflected"]
        for step in plan:
            assert step["params"] == {
                "url": "https://a.test/download/{file}",
                "parameter": "file",
                "method": "GET",
                "location": "path",
                "value": "test" if step["probe"] == "xss_reflected" else "index.html",
            }

    def test_a_concrete_id_segment_is_templated_into_a_placeholder(self) -> None:
        # Recon records a crawled /files/report.pdf as a path parameter whose
        # url is concrete; the plan turns the segment back into a placeholder.
        records = {
            "parameter": [
                parameter(
                    "https://a.test/files/report.pdf",
                    "files_id",
                    location="path",
                    example="report.pdf",
                    hints=["file-like"],
                )
            ]
        }
        urls = {s["params"]["url"] for s in steps(records)}
        assert urls == {"https://a.test/files/{files_id}"}

    def test_an_id_path_parameter_gets_sqli_and_the_reflection_probe(self) -> None:
        # A REST id (/users/{id}) reaches a query like any other id; sqli injects the
        # segment. A "not found" page that echoes it is reflected XSS. Access control
        # is left to the access-control candidates.
        records = {
            "parameter": [
                parameter("https://a.test/users/{id}", "id", location="path", hints=["id-like"])
            ]
        }
        by_probe = {s["probe"]: s for s in steps(records)}
        assert set(by_probe) == {"sqli", "xss_reflected"}
        assert by_probe["xss_reflected"]["params"]["location"] == "path"
        assert by_probe["sqli"]["params"] == {
            "url": "https://a.test/users/{id}",
            "parameter": "id",
            "method": "GET",
            "location": "path",
            "value": "1",
        }


class TestHeaderAndCookieParameters:
    def test_a_plain_header_parameter_gets_the_text_probes(self) -> None:
        records = {
            "parameter": [
                parameter(
                    "https://a.test/track", "X-Forwarded-For", location="header", example="1.2.3.4"
                )
            ]
        }
        plan = steps(records)
        assert sorted(s["probe"] for s in plan) == ["sqli", "ssti", "xss_reflected"]
        for step in plan:
            assert step["params"] == {
                "url": "https://a.test/track",
                "parameter": "X-Forwarded-For",
                "method": "GET",
                "location": "header",
                "value": "1.2.3.4",
            }

    def test_a_plain_cookie_parameter_is_probed(self) -> None:
        records = {
            "parameter": [parameter("https://a.test/", "theme", location="cookie", example="dark")]
        }
        plan = steps(records)
        assert {s["params"]["location"] for s in plan} == {"cookie"}
        assert all(s["params"]["value"] == "dark" for s in plan)

    def test_a_file_like_header_gets_the_path_probes(self) -> None:
        records = {
            "parameter": [
                parameter("https://a.test/r", "X-Template", location="header", hints=["file-like"])
            ]
        }
        assert sorted(s["probe"] for s in steps(records)) == [
            "path_traversal",
            "rfi",
            "xss_reflected",
        ]

    @pytest.mark.parametrize(
        ("name", "location", "hints"),
        [
            ("Authorization", "header", []),
            ("X-Api-Key", "header", []),
            ("Cookie", "header", []),
            ("sessionid", "cookie", []),
            ("sid", "cookie", []),
            ("csrf_token", "cookie", []),
            ("access_token", "cookie", ["auth-like"]),
        ],
    )
    def test_a_credential_header_or_cookie_is_never_probed(self, name, location, hints) -> None:
        records = {
            "parameter": [parameter("https://a.test/x", name, location=location, hints=hints)]
        }
        assert steps(records) == []


class TestEndpoints:
    def test_services_get_cors_and_graphql_gets_its_checks(self) -> None:
        records = {
            "http_service": [{"value": "https://a.test"}, {"value": "https://a.test"}],
            "graphql": [
                {"value": "https://a.test/graphql", "attrs": {"url": "https://a.test/graphql"}}
            ],
        }
        plan = steps(records)
        assert [(s["probe"], s["params"]) for s in plan] == [
            ("graphql_checks", {"url": "https://a.test/graphql"}),
            ("cors", {"url": "https://a.test"}),
        ]

    def test_caps(self) -> None:
        records = {
            "http_service": [{"value": f"https://s{n}.test"} for n in range(30)],
            "graphql": [{"value": f"https://g{n}.test/graphql"} for n in range(30)],
        }
        plan = steps(records, budget=sweep.MAX_BUDGET)
        names = [s["probe"] for s in plan]
        assert names.count("cors") == sweep.MAX_SERVICES
        assert names.count("graphql_checks") == sweep.MAX_GRAPHQL


class TestBudget:
    def records(self) -> dict:
        return {
            "parameter": [
                parameter(f"https://{host}/p", name, example="x")
                for host in ("a.test", "b.test")
                for name in ("q", "r", "s")
            ]
        }

    def test_budget_bounds_the_plan_and_reports_the_rest(self) -> None:
        full = sweep.plan(self.records(), budget=sweep.MAX_BUDGET)
        assert full["considered"] == len(full["steps"]) == 18 and full["left_out"] == 0
        small = sweep.plan(self.records(), budget=4)
        assert len(small["steps"]) == 4 and small["left_out"] == 14 and small["considered"] == 18

    def test_a_small_budget_still_touches_every_host_first(self) -> None:
        plan = steps(self.records(), budget=2)
        assert {s["host"] for s in plan} == {"a.test", "b.test"}
        # The most valuable probe goes first on each.
        assert {s["probe"] for s in plan} == {"sqli"}

    def test_zero_and_nonsense_budgets(self) -> None:
        assert steps(self.records(), budget=0) == []
        assert steps(self.records(), budget=-5) == []
        assert len(steps(self.records(), budget=10**9)) == 18

    def test_the_default_budget_tests_a_medium_surface_without_dropping_it(self) -> None:
        assert sweep.DEFAULT_BUDGET == 120
        records = {
            "parameter": [
                parameter(f"https://a.test/api/{resource}", "id", hints=["id-like"], example="1")
                for resource in (f"r{n}" for n in range(60))
            ]
        }
        planned = sweep.plan(records)
        # sqli and xss_reflected on each.
        assert len(planned["steps"]) == planned["considered"] == 120 and planned["left_out"] == 0

    def test_the_plan_is_deterministic(self) -> None:
        records = self.records()
        again = {"parameter": list(reversed(records["parameter"]))}
        assert steps(records) == steps(again)


class TestLeftOutParametersStaySurfaced:
    def test_a_high_priority_parameter_dropped_by_the_budget_is_still_a_candidate(self) -> None:
        # A budget too small to probe every parameter must not hide the
        # high-priority ones from the agents: rank_candidates surfaces them from
        # the recon records, independent of the sweep budget.
        from buggy.pipeline.report import rank_candidates

        records = {
            "parameter": [
                parameter("https://a.test/a", "file", hints=["file-like"], example="x"),
                parameter("https://a.test/b", "next", hints=["url-like"], example="x"),
                parameter("https://a.test/c", "uid", hints=["id-like"], example="1"),
            ]
        }
        assert sweep.plan(records, budget=1)["left_out"] >= 1
        surfaced = {(c["class"], c["where"]) for c in rank_candidates(records)}
        assert {
            ("file_handling", "GET https://a.test/a"),
            ("ssrf", "GET https://a.test/b"),
            ("access_control", "GET https://a.test/c"),
        } <= surfaced


class TestFraming:
    def test_account_admin_and_form_pages_get_one_clickjacking_run(self) -> None:
        records = {
            "auth_surface": [
                {"value": "https://a.test/account/settings", "attrs": {"kind": "account"}},
                {"value": "https://a.test/admin", "attrs": {"kind": "admin"}},
                {"value": "https://a.test/logout", "attrs": {"kind": "logout"}},
                {"value": "https://a.test/login", "attrs": {"kind": "login"}},
            ],
            "url": [
                {
                    "value": "https://a.test/profile",
                    "attrs": {"form": [{"action": "/profile/save", "method": "POST"}]},
                },
                {"value": "https://a.test/search", "attrs": {"form": [{"method": "GET"}]}},
            ],
            "parameter": [
                parameter("https://a.test/comments", "text", location="form", method="POST"),
                parameter("https://a.test/admin", "name", location="form", method="POST"),
            ],
        }
        framed = [s for s in steps(records) if s["probe"] == "clickjacking"]
        assert [s["params"] for s in framed] == [
            {"url": "https://a.test/account/settings"},
            {"url": "https://a.test/admin"},
            {"url": "https://a.test/profile"},
        ]
        # /comments is only where a form is sent: an action URL is never framed.
        assert framed[0]["why"] == "account page"

    def test_pages_are_capped(self) -> None:
        records = {
            "auth_surface": [
                {"value": f"https://a.test/account/{n}", "attrs": {"kind": "account"}}
                for n in range(30)
            ]
        }
        framed = steps(records, budget=sweep.MAX_BUDGET)
        assert len(framed) == sweep.MAX_FRAME_PAGES


class TestTestingOrder:
    def test_probes_run_in_the_owners_order(self) -> None:
        assert sweep.PROBE_ORDER == (
            "idor", "idor_write", "idor_read_body",
            "sqli", "xss_reflected", "xss_stored", "xss_blind", "xss_dom",
            "command_injection", "ssti", "path_traversal", "rfi", "clickjacking", "csrf",
            "ssrf_canary", "ssrf",
            "open_redirect", "numeric_boundary", "mass_assignment", "graphql_checks", "cors",
            "jwt_alg_none",
        )  # fmt: skip
        assert set(sweep.PROBE_ORDER) == set(REGISTRY)
        shuffled = [{"probe": name, "n": n} for n, name in enumerate(reversed(sweep.PROBE_ORDER))]
        shuffled.append({"probe": "sqli", "n": 99})
        ordered = sweep.by_class(shuffled)
        assert [s["probe"] for s in ordered][:2] == ["idor", "idor_write"]
        assert [s["probe"] for s in ordered][3:5] == ["sqli", "sqli"]
        assert [s["n"] for s in ordered if s["probe"] == "sqli"] == [18, 99]  # order kept
        assert [s["probe"] for s in ordered][-1] == "jwt_alg_none"

    def test_classes_follow_the_probe_order_and_access_control_is_first(self) -> None:
        assert sweep.CLASS_ORDER[:7] == (
            "access_control", "injection", "xss", "file_handling", "misconfiguration", "csrf",
            "ssrf",
        )  # fmt: skip
        assert "csrf" not in sweep.NO_AUTOMATIC_CHECK
        unknown = sweep.by_class([{"probe": "later"}, {"probe": "idor"}])
        assert [s["probe"] for s in unknown] == ["idor", "later"]


INVOICE = "https://a.test/api/orders/{orderId}/invoice"


class TestTemplatedUrls:
    """An API description's /orders/{orderId}/... is requested at a real order, or not at all."""

    def records(self, *more: dict) -> dict:
        return {"parameter": [parameter(INVOICE, "template", hints=["file-like"]), *more]}

    def test_a_placeholder_is_filled_with_an_identifier_recon_saw_there(self) -> None:
        seen = {"type": "url", "value": "https://a.test/api/orders/4711"}
        out = sweep.plan({**self.records(), "url": [seen]})
        assert out["unresolved"] == [] and out["steps"]
        for step in out["steps"]:
            assert step["params"]["url"].startswith("https://a.test/api/orders/4711/invoice?")

    @pytest.mark.parametrize(
        "identifier", ["550e8400-e29b-41d4-a716-446655440000", "507f1f77bcf86cd799439011"]
    )
    def test_a_uuid_or_object_id_a_test_account_reached_fills_it(self, identifier: str) -> None:
        reached = [f"https://a.test/api/orders/{identifier}"]
        plan = steps(self.records(), reached=reached)
        assert plan and all(f"/orders/{identifier}/invoice" in s["params"]["url"] for s in plan)

    def test_the_value_the_walk_put_in_the_placeholder_is_used_whatever_it_looks_like(self) -> None:
        filled = [
            {
                "template": "https://a.test/api/orders/{orderId}",
                "url": "https://a.test/api/orders/ord_9f3",
            }
        ]
        plan = steps(self.records(), filled=filled)
        assert plan and all("/orders/ord_9f3/invoice" in s["params"]["url"] for s in plan)

    def test_a_template_nobody_has_an_identifier_for_is_not_planned_and_is_named(self) -> None:
        # A word is not an identifier: /orders/me or /orders/export fill nothing.
        reached = ["https://a.test/api/orders/me", "https://a.test/api/users/12"]
        out = sweep.plan(self.records(), reached=reached)
        assert out["steps"] == [] and out["considered"] == 0
        assert out["unresolved"] == [INVOICE]

    def test_an_identifier_from_another_host_or_collection_is_not_used(self) -> None:
        reached = ["https://b.test/api/orders/4711", "https://a.test/api/invoices/4711"]
        assert sweep.plan(self.records(), reached=reached)["unresolved"] == [INVOICE]

    def test_the_path_parameter_a_probe_injects_into_stays_a_placeholder(self) -> None:
        records = {
            "parameter": [
                parameter(
                    "https://a.test/api/orders/{orderId}/files/{name}",
                    "name",
                    location="path",
                    hints=["file-like"],
                    example="a.pdf",
                )
            ]
        }
        plan = steps(records, reached=["https://a.test/api/orders/4711"])
        assert plan and {s["params"]["url"] for s in plan} == {
            "https://a.test/api/orders/4711/files/{name}"
        }

    def test_a_url_without_placeholders_is_planned_as_before(self) -> None:
        records = {"parameter": [parameter("https://a.test/search", "q", example="shoes")]}
        out = sweep.plan(records)
        assert out["unresolved"] == [] and len(out["steps"]) == 3


class TestBudgetSpread:
    def test_every_endpoint_gets_its_first_input_before_any_gets_its_second(self) -> None:
        records = {
            "parameter": [
                parameter("https://a.test/admin/reports", name, hints=["id-like"], example="1")
                for name in ("a", "b", "c", "d")
            ]
            + [parameter("https://a.test/orders", "status", hints=["id-like"], example="1")]
        }
        plan = steps(records, budget=6)  # each input costs two runs: sqli and xss_reflected
        inputs = [(urlsplit(s["params"]["url"]).path, s["params"]["parameter"]) for s in plan]
        assert list(dict.fromkeys(inputs)) == [
            ("/admin/reports", "a"),
            ("/orders", "status"),
            ("/admin/reports", "b"),
        ]

    def test_the_same_endpoint_with_another_object_id_is_one_endpoint(self) -> None:
        records = {
            "parameter": [
                parameter("https://a.test/orders/1", "view", hints=["id-like"], example="1"),
                parameter("https://a.test/orders/2", "view", hints=["id-like"], example="1"),
                parameter("https://a.test/users", "sort", hints=["id-like"], example="1"),
            ]
        }
        plan = steps(records, budget=4)  # two runs per input
        paths = [urlsplit(s["params"]["url"]).path for s in plan]
        assert list(dict.fromkeys(paths)) == ["/orders/1", "/users"]


class TestBaselineValue:
    def typed(self, kind: str, **kwargs) -> dict:
        record = parameter("https://a.test/items", "p", **kwargs)
        record["attrs"]["kind"] = kind
        return {"parameter": [record]}

    @pytest.mark.parametrize(
        ("kind", "value"),
        [
            ("integer", "1"),
            ("boolean", "true"),
            ("uuid", "00000000-0000-4000-8000-000000000000"),
            ("", "test"),
            ("string", "test"),
        ],
    )
    def test_a_parameter_without_an_example_starts_from_a_value_of_its_kind(
        self, kind: str, value: str
    ) -> None:
        (step,) = [s for s in steps(self.typed(kind)) if s["probe"] == "xss_reflected"]
        assert dict(parse_qsl(urlsplit(step["params"]["url"]).query)) == {"p": value}

    def test_an_example_wins_over_the_kind(self) -> None:
        (step,) = [s for s in steps(self.typed("integer", example="42")) if s["probe"] == "sqli"]
        assert step["params"]["url"].endswith("?p=42")

    def test_a_file_probe_starts_from_a_file_name_whatever_the_type_says(self) -> None:
        plan = steps(self.typed("uri", hints=["file-like"]))
        (step,) = [s for s in plan if s["probe"] == "path_traversal"]
        query = dict(parse_qsl(urlsplit(step["params"]["url"]).query))
        assert query == {"p": sweep.DEFAULT_VALUE["path_traversal"]}
