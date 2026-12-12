"""Scraping a rules-of-engagement page into an enforceable scope."""

from __future__ import annotations

import pytest

from buggy.program import importer, roe_scrape

ROE_HTML = """
<html><head><title>Acme Security — Rules of Engagement</title></head>
<body>
<h2>In Scope</h2>
<ul>
  <li>www.acme.test</li>
  <li><a href="https://api.acme.test/v1">api.acme.test</a></li>
  <li>*.staging.acme.test</li>
  <li>198.51.100.0/24</li>
</ul>
<h2>Out of Scope</h2>
<ul>
  <li>blog.acme.test</li>
  <li>third-party.example.com</li>
</ul>
<p>Please do not use automated scanning tools against the targets.</p>
<p>Questions? email security@acme.test or see our report.pdf</p>
</body></html>
"""


def test_html_to_text_keeps_links_and_breaks() -> None:
    text, links, title = roe_scrape.html_to_text(ROE_HTML)
    assert title == "Acme Security — Rules of Engagement"
    assert "https://api.acme.test/v1" in links
    assert "In Scope" in text and "Out of Scope" in text
    # script/style stripped, list items on their own lines
    assert "www.acme.test" in text.splitlines()[0] or any(
        "www.acme.test" in line for line in text.splitlines()
    )


def test_extract_scope_splits_by_heading() -> None:
    text, _links, title = roe_scrape.html_to_text(ROE_HTML)
    out = roe_scrape.extract_scope(text, title=title)
    assert set(out.in_scope) == {
        "www.acme.test",
        "api.acme.test",
        "*.staging.acme.test",
        "198.51.100.0/24",
    }
    assert "blog.acme.test" in out.out_of_scope
    assert "third-party.example.com" in out.out_of_scope
    assert out.no_automated_tools is True
    # A document-looking host is not read as a domain, and the email host is not scope.
    assert not any("report.pdf" in a for a in out.in_scope)
    assert "acme.test" not in out.in_scope  # from security@acme.test — not a bare asset line


def test_exclusion_wins_over_candidate() -> None:
    text = "scope\nwww.acme.test\nout of scope\nwww.acme.test\n"
    out = roe_scrape.extract_scope(text)
    assert out.in_scope == [] and out.out_of_scope == ["www.acme.test"]


def _fake_fetch(pages: dict[str, str]):
    def fetch(url: str):
        if url not in pages:
            raise roe_scrape.ScopeImportError(f"404 {url}")
        body = pages[url]
        return body, body.encode()

    return fetch


def test_from_roe_url_builds_an_official_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "https://acme.test/security/rules"
    monkeypatch.setattr(roe_scrape, "_fetch", _fake_fetch({url: ROE_HTML}))
    official = roe_scrape.from_roe_url(url)
    assert official.platform == "roe" and official.handle == "acme.test".replace(".", "-")
    assert "www.acme.test" in official.in_scope
    assert "blog.acme.test" in official.out_of_scope
    assert official.no_automated_tools is True
    assert official.source_sha256  # a page digest is recorded
    # It flows through the normal builder into an enforced RoE.
    roe, _program, _rejected = importer.build_documents(official, engagement="roe-acme")
    enforced = roe["machine_enforcement"]
    assert enforced["mode"] == "enforce"
    assert "www.acme.test" in enforced["in_scope"]
    assert "**.staging.acme.test" in enforced["in_scope"]  # *. becomes any-depth
    assert roe["pipeline"]["passive_only"] is True  # no-automation honoured


def test_from_roe_url_follows_a_scope_subpage(monkeypatch: pytest.MonkeyPatch) -> None:
    landing = (
        '<html><body><h1>Acme</h1><a href="/security/policy">Our bug bounty policy</a>'
        "<p>Welcome</p></body></html>"
    )
    policy = "<html><body><h2>In scope</h2><p>app.acme.test</p><p>api.acme.test</p></body></html>"
    pages = {
        "https://acme.test/": landing,
        "https://acme.test/security/policy": policy,
    }
    monkeypatch.setattr(roe_scrape, "_fetch", _fake_fetch(pages))
    official = roe_scrape.from_roe_url("https://acme.test/")
    assert {"app.acme.test", "api.acme.test"} <= set(official.in_scope)
    assert any("policy" in note for note in official.policy_notes)


def test_from_roe_url_errors_when_nothing_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "https://acme.test/empty"
    monkeypatch.setattr(
        roe_scrape, "_fetch", _fake_fetch({url: "<html><body><p>no assets here</p></body></html>"})
    )
    with pytest.raises(roe_scrape.ScopeImportError, match="no in-scope asset"):
        roe_scrape.from_roe_url(url, follow=False)


def test_from_roe_url_rejects_a_non_http_link() -> None:
    with pytest.raises(roe_scrape.ScopeImportError, match="http"):
        roe_scrape.from_roe_url("ftp://acme.test/scope")
