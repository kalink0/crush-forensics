# SPDX-License-Identifier: Apache-2.0
"""scripts/build_audit_pages.py: the GitHub Pages site built from the audit
reports attached to the releases."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from crush.tests import forensic_report

ROOT = Path(__file__).resolve().parents[2]


def _load_script():
    spec = importlib.util.spec_from_file_location(
        "build_audit_pages_script", ROOT / "scripts" / "build_audit_pages.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


pages = _load_script()


def _run(os_name: str, outcomes: list[str]) -> dict:
    return {
        "schema_version": 1,
        "environment": {
            "os": os_name, "commit": "a" * 40, "crush_version": "0.21.0",
            "repository": forensic_report.DEFAULT_REPOSITORY,
        },
        "corpus": {},
        "results": [
            {"nodeid": f"t{i}", "outcome": oc, "category": "Source Immutability",
             "name": f"test_{i}", "desc": "d"}
            for i, oc in enumerate(outcomes)
        ],
    }


def _combined(outcomes_per_os: list[list[str]], expected: int | None = 3,
              store_expected: bool = True, expected_os: list[str] | None = None,
              labels: tuple[str, ...] = ("Darwin", "Linux", "Windows")) -> dict:
    data: dict = {"schema_version": 1,
                  "runs": [_run(labels[i], oc) for i, oc in enumerate(outcomes_per_os)]}
    if store_expected:
        data["expected_platforms"] = expected
    if expected_os is not None:
        data["expected_os"] = expected_os
    return data


def _release(assets: Path, tag: str, combined: dict, html: bytes = b"<html>r</html>",
             published: str = "2026-09-30T17:54:12Z") -> dict:
    d = assets / tag
    d.mkdir(parents=True)
    (d / pages.HTML_ASSET).write_bytes(html)
    (d / pages.JSON_ASSET).write_text(json.dumps(combined), encoding="utf-8")
    return {"tag": tag, "published_at": published,
            "url": f"https://github.com/x/y/releases/tag/{tag}"}


def test_site_layout_and_files_copied_unchanged(tmp_path):
    assets = tmp_path / "assets"
    ok = _combined([["passed", "passed"]] * 3)
    rels = [
        _release(assets, "v0.21.0", ok, b"<html>21</html>", "2026-09-30T17:54:12Z"),
        _release(assets, "v0.22.0", ok, b"<html>22</html>", "2026-10-20T08:00:00Z"),
    ]
    out = tmp_path / "site"
    pages.build(rels, assets, "v0.22.0", out)

    audit = out / "audit"
    assert (audit / "index.html").read_bytes() == b"<html>22</html>"
    assert (audit / "v0.21.0" / "index.html").read_bytes() == b"<html>21</html>"
    assert (audit / "v0.22.0" / "report.json").read_bytes() == \
        (assets / "v0.22.0" / pages.JSON_ASSET).read_bytes()
    history = (audit / "history.html").read_text(encoding="utf-8")
    # newest first, latest marked, UTC timestamps
    body = history[history.index("<tbody>"):]
    assert body.index("v0.22.0") < body.index("v0.21.0")
    assert "v0.22.0</a> (latest)" in history
    assert "2026-09-30 17:54:12" in history


def test_history_lists_every_release_beyond_one_api_page(tmp_path):
    """The releases API returns at most 100 entries per page; every release
    with a report must still appear -- none may drop out of the archive."""
    assets = tmp_path / "assets"
    ok = _combined([["passed"]] * 3)
    n = 105
    rels = [_release(assets, f"v0.{i}.0", ok, published=f"2026-01-01T00:00:{i % 60:02d}Z")
            for i in range(n)]
    pages.build(rels, assets, "v0.104.0", tmp_path / "site")
    audit = tmp_path / "site" / "audit"
    history = (audit / "history.html").read_text(encoding="utf-8")
    body = history[history.index("<tbody>"):history.index("</tbody>")]
    assert body.count("<tr") == n
    assert sorted(p.name for p in audit.iterdir() if p.is_dir()) == sorted(r["tag"] for r in rels)


def test_workflow_lists_releases_without_a_page_limit():
    """`gh api --paginate` follows every page; `gh release list` stops at
    30 entries (or at its --limit) without saying so."""
    workflow = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert 'gh api --paginate "repos/$REPO/releases"' in workflow
    assert "gh release list" not in workflow


def test_latest_is_githubs_latest_not_the_newest_published(tmp_path):
    """Re-publishing an old release must not make it the site's latest."""
    assets = tmp_path / "assets"
    ok = _combined([["passed"]] * 3)
    rels = [
        _release(assets, "v0.22.0", ok, b"new", "2026-10-20T08:00:00Z"),
        _release(assets, "v0.21.0", ok, b"old", "2026-11-01T08:00:00Z"),
    ]
    pages.build(rels, assets, "v0.22.0", tmp_path / "site")
    assert (tmp_path / "site" / "audit" / "index.html").read_bytes() == b"new"


def test_badge_pass_and_fail(tmp_path):
    assets = tmp_path / "assets"
    rels = [_release(assets, "v1", _combined([["passed", "failed"]] + [["passed", "passed"]] * 2))]
    pages.build(rels, assets, "v1", tmp_path / "site")
    badge = json.loads((tmp_path / "site" / "audit" / "badge.json").read_text(encoding="utf-8"))
    assert badge == {"schemaVersion": 1, "label": "forensic audit",
                     "message": "FAIL · 2 checks", "color": "red"}

    s = forensic_report.release_summary(_combined([["passed", "skipped"]] * 3))
    assert json.loads(forensic_report.render_badge_json(s))["message"] == "PASS · 2 checks"


def test_missing_platform_is_incomplete_with_note(tmp_path):
    """No result from a platform is neither a pass nor a failure: no check
    failed, but the audit did not cover every platform."""
    assets = tmp_path / "assets"
    rels = [_release(assets, "v1", _combined([["passed"]] * 2, expected=3))]
    summary = pages.build(rels, assets, "v1", tmp_path / "site")
    assert summary["verdict"] == "INCOMPLETE"
    history = (tmp_path / "site" / "audit" / "history.html").read_text(encoding="utf-8")
    assert "Only 2 of 3 platforms" in history
    row = history[history.index("<tbody>"):]
    assert 'class="cell-status status-incomplete">INCOMPLETE' in row
    assert "row-failed" not in row and "status-failed" not in row


def test_failed_check_wins_over_missing_platform():
    s = forensic_report.release_summary(_combined([["passed"], ["failed"]], expected=3))
    assert s["verdict"] == "FAIL"
    assert "Only 2 of 3 platforms" in s["missing_note"]


def test_note_names_the_missing_platform_when_recorded():
    named = _combined([["passed"]] * 2, expected=3,
                      expected_os=["Linux", "macOS", "Windows"],
                      labels=("Linux", "Windows"))
    s = forensic_report.release_summary(named)
    assert s["verdict"] == "INCOMPLETE"
    assert s["missing_note"] == ("No results from macOS; it never reached the end of the "
                                 "test run (see the workflow log).")
    two_missing = _combined([["passed"]], expected=3,
                            expected_os=["Linux", "macOS", "Windows"], labels=("Linux",))
    assert forensic_report.release_summary(two_missing)["missing_note"].startswith(
        "No results from macOS and Windows; they never reached")
    # Reports from before expected_os keep the count-only note.
    count_only = _combined([["passed"]] * 2, expected=3, labels=("Linux", "Windows"))
    assert forensic_report.release_summary(count_only)["missing_note"].startswith(
        "Only 2 of 3 platforms produced results")


def test_report_without_expected_platforms_uses_fallback():
    old = _combined([["passed"]] * 2, store_expected=False)
    assert forensic_report.release_summary(old, fallback_expected=3)["verdict"] == "INCOMPLETE"
    assert forensic_report.release_summary(old)["verdict"] == "PASS"
    # a stored value wins over the fallback
    stored = _combined([["passed"]] * 2, expected=2)
    assert forensic_report.release_summary(stored, fallback_expected=3)["verdict"] == "PASS"


def test_badge_incomplete():
    s = forensic_report.release_summary(_combined([["passed", "passed"]] * 2, expected=3))
    assert json.loads(forensic_report.render_badge_json(s)) == {
        "schemaVersion": 1, "label": "forensic audit",
        "message": "INCOMPLETE · 2 checks", "color": "orange"}


@pytest.mark.parametrize("outcomes, verdict, icon", [
    ([["passed"]] * 3, "PASS", ":white_check_mark:"),
    ([["passed"]] * 2, "INCOMPLETE", ":warning:"),
    ([["passed"], ["failed"], ["passed"]], "FAIL", ":x:"),
])
def test_markdown_heading_per_verdict(outcomes, verdict, icon):
    runs = _combined(outcomes)["runs"]
    md = forensic_report.render_markdown_summary(runs, "", 3)
    assert f"\n## {icon} Forensic Integrity Audit &mdash; {verdict}\n" in md


def test_html_verdict_class_per_verdict():
    for outcomes, verdict in (([["passed"]] * 3, "PASS"), ([["passed"]] * 2, "INCOMPLETE"),
                              ([["failed"]] * 3, "FAIL")):
        page = forensic_report.render_html(_combined(outcomes)["runs"], 3)
        assert f'<span class="verdict {verdict.lower()}">{verdict}</span>' in page
        assert f".verdict.{verdict.lower()}{{" in page


def test_latest_without_report_says_so(tmp_path):
    """A latest release without a report gets a page and badge saying so; no
    earlier release's report or verdict stands in for it."""
    assets = tmp_path / "assets"
    rel = _release(assets, "v1", _combined([["passed"]] * 3), b"<html>v1</html>")
    assert pages.build([rel], assets, "v2", tmp_path / "site") is None
    audit = tmp_path / "site" / "audit"
    index = (audit / "index.html").read_text(encoding="utf-8")
    assert "v2</a>, has no audit" in index and "<html>v1</html>" not in index
    assert not (audit / "report.json").exists()
    badge = json.loads((audit / "badge.json").read_text(encoding="utf-8"))
    assert badge["message"] == "no report" and badge["color"] == "lightgrey"
    history = (audit / "history.html").read_text(encoding="utf-8")
    assert "The latest release, v2, has no audit report attached." in history
    assert "(latest)" not in history
    assert (audit / "v1" / "index.html").read_bytes() == b"<html>v1</html>"


def test_errors_are_explicit(tmp_path):
    assets = tmp_path / "assets"
    rel = _release(assets, "v1", _combined([["passed"]] * 3))
    with pytest.raises(pages.PagesError, match="cannot be used in a page"):
        pages.build([rel], assets, "../v2", tmp_path / "s1")
    (assets / "v1" / pages.HTML_ASSET).unlink()
    with pytest.raises(pages.PagesError, match="crush-forensic-audit.html is not attached"):
        pages.build([rel], assets, "v1", tmp_path / "s2")
    with pytest.raises(pages.PagesError, match="cannot be used as a directory name"):
        pages.build([{**rel, "tag": "../x"}], assets, "v1", tmp_path / "s3")
    (assets / "v1" / pages.HTML_ASSET).write_bytes(b"x")
    with pytest.raises(pages.PagesError, match="release v1 is listed twice"):
        pages.build([rel, rel], assets, "v1", tmp_path / "s5")
    with pytest.raises(pages.PagesError, match="no release has an audit report"):
        pages.build([], assets, "v1", tmp_path / "s4")


def test_main_reads_jsonl_and_reports_errors(tmp_path, capsys):
    assets = tmp_path / "assets"
    rel = _release(assets, "v1", _combined([["passed"]] * 3))
    jsonl = tmp_path / "releases.jsonl"
    jsonl.write_text(json.dumps(rel) + "\n\n", encoding="utf-8")
    args = ["--releases", str(jsonl), "--assets", str(assets), "--out"]
    assert pages.main([*args, str(tmp_path / "ok"), "--latest", "v1"]) == 0
    assert pages.main([*args, str(tmp_path / "none"), "--latest", "v9"]) == 0
    assert "latest v9: no audit report attached" in capsys.readouterr().out
    assert pages.main([*args, str(tmp_path / "bad"), "--latest", "../v9"]) == 2
    assert "error: release tag '../v9'" in capsys.readouterr().err


def _load_combine():
    spec = importlib.util.spec_from_file_location(
        "combine_forensic_audit_script", ROOT / "scripts" / "combine_forensic_audit.py"
    )
    assert spec and spec.loader
    combine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(combine)
    return combine


def test_combine_stores_expected_platforms(tmp_path):
    combine = _load_combine()
    run = tmp_path / "run.json"
    run.write_text(json.dumps(_run("Linux", ["passed"])), encoding="utf-8")
    out = tmp_path / "c.json"
    assert combine.main([str(run), "--html", str(tmp_path / "c.html"), "--json", str(out),
                         "--expected", "3"]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["expected_platforms"] == 3
    assert "expected_os" not in data


def test_combine_stores_expected_os_and_writes_the_verdict(tmp_path, capsys):
    combine = _load_combine()
    run = tmp_path / "run.json"
    run.write_text(json.dumps(_run("Linux", ["passed"])), encoding="utf-8")
    out, notes, gh_out = tmp_path / "c.json", tmp_path / "n.md", tmp_path / "gh_output"
    gh_out.write_text("earlier=1\n", encoding="utf-8")
    assert combine.main([str(run), "--html", str(tmp_path / "c.html"), "--json", str(out),
                         "--notes", str(notes), "--expected", "3",
                         "--expected-os", "Linux,macOS,Windows",
                         "--github-output", str(gh_out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["expected_platforms"] == 3
    assert data["expected_os"] == ["Linux", "macOS", "Windows"]
    assert gh_out.read_text(encoding="utf-8") == "earlier=1\nverdict=INCOMPLETE\n"
    assert "No results from macOS and Windows" in notes.read_text(encoding="utf-8")
    assert "No results from macOS and Windows" in (tmp_path / "c.html").read_text(encoding="utf-8")
    assert "INCOMPLETE" in capsys.readouterr().out
    # --expected-os alone gives the count
    assert combine.main([str(run), "--html", str(tmp_path / "d.html"),
                         "--json", str(tmp_path / "d.json"),
                         "--expected-os", "Linux,macOS"]) == 0
    assert json.loads((tmp_path / "d.json").read_text(encoding="utf-8"))[
        "expected_platforms"] == 2


@pytest.mark.parametrize("extra, message", [
    (["--expected", "2", "--expected-os", "Linux,macOS,Windows"], "--expected 2 but"),
    (["--expected-os", "Linux,,Windows"], "distinct, non-empty"),
    (["--expected-os", "Linux,Linux"], "distinct, non-empty"),
])
def test_combine_rejects_inconsistent_expected_os(tmp_path, capsys, extra, message):
    combine = _load_combine()
    run = tmp_path / "run.json"
    run.write_text(json.dumps(_run("Linux", ["passed"])), encoding="utf-8")
    assert combine.main([str(run), "--html", str(tmp_path / "c.html"),
                         "--json", str(tmp_path / "c.json"), *extra]) == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "c.json").exists()


def test_report_links_to_history_only_when_given():
    """The release report links to the overview of all releases; a local
    test run belongs to no release and gets no such link."""
    runs = [_run("Linux", ["passed"])]
    url = "https://kalink0.github.io/crush-forensics/audit/history.html"
    assert f'<a href="{url}">Audit reports of all releases</a>' in \
        forensic_report.render_html(runs, 1, url)
    assert "Audit reports of all releases" not in forensic_report.render_html(runs, 1)


def test_audit_pages_have_the_theme():
    """Report and release history carry the dark/light theme and its toggle;
    a colour written into their CSS directly would stay the same in both."""
    from crush.data import site_theme

    report = forensic_report.render_html(_combined([["passed"]] * 3)["runs"], 3)
    history = forensic_report.render_history_html([], "v1")
    for page in (report, history):
        assert site_theme.CSS in page and site_theme.HEAD_SCRIPT in page
        assert 'id="theme-toggle"' in page
    own_css = forensic_report._CSS.removeprefix(site_theme.CSS)
    # The header is dark in both themes; its verdict colours stay fixed.
    own_css = own_css.replace(
        ".verdict.pass{color:#4ade80}.verdict.fail{color:#f87171}"
        ".verdict.incomplete{color:#fbbf24}", "")
    import re
    assert not re.findall(r"#[0-9a-fA-F]{3,6}\b", own_css)
