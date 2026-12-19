from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from github_baseline import oscal, report
from github_baseline.baseline import ExceptionEntry, evaluate, failed_at_or_above, load
from github_baseline.checks import (
    CHECKS,
    ERROR,
    EXCEPTION,
    FAIL,
    NOT_APPLICABLE,
    PASS,
    RepoContext,
    unpinned_uses,
)

from .fake import FakeClient, archived_repo, hardened_repo, neglected_repo

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 20, tzinfo=UTC)


@pytest.fixture
def baseline():
    loaded = load(ROOT / "baseline.toml")
    for control in loaded.controls:
        if control.check == "ci_healthy":
            control.params["_now"] = NOW
    return loaded


def contexts(*repos):
    responses: dict = {}
    summaries = []
    for summary, canned in repos:
        responses.update(canned)
        summaries.append(summary)
    client = FakeClient(responses)
    return client, [RepoContext(client, s, "octo") for s in summaries]


def results(outcomes, repo):
    return {o.control.id: o.result for o in outcomes if o.repo == repo}


def test_every_control_names_a_known_check(baseline):
    assert len(baseline.controls) == 18
    assert {c.check for c in baseline.controls} <= set(CHECKS)


def test_hardened_repository_passes_everything(baseline):
    _, ctxs = contexts(hardened_repo())
    by_id = results(evaluate(baseline, ctxs, today=NOW.date()), "octo/good")
    failing = {k: v.detail for k, v in by_id.items() if v.status != PASS}
    assert failing == {}


def test_neglected_repository(baseline):
    _, ctxs = contexts(neglected_repo())
    by_id = results(evaluate(baseline, ctxs, today=NOW.date()), "octo/bad")
    expected_fail = {
        "gb-02", "gb-03", "gb-04", "gb-05", "gb-06", "gb-07", "gb-08", "gb-09", "gb-10",
        "gb-11", "gb-12", "gb-13", "gb-14", "gb-15", "gb-16", "gb-17", "gb-18",
    }  # fmt: skip
    assert {k for k, v in by_id.items() if v.status == FAIL} == expected_fail
    assert by_id["gb-01"].status == PASS


def test_unpinned_references_are_listed_once(baseline):
    _, ctxs = contexts(neglected_repo())
    detail = CHECKS["actions_pinned"](ctxs[0], {}).detail
    assert detail.startswith("3 unpinned")
    assert detail.count("actions/checkout@v4") == 1


def test_old_failures_do_not_count_against_ci_health(baseline):
    _, ctxs = contexts(neglected_repo())
    detail = CHECKS["ci_healthy"](ctxs[0], {"_now": NOW, "max_age_days": 90}).detail
    assert "Labeler" in detail and "Old" not in detail


def test_only_own_closed_branches_are_stale():
    _, ctxs = contexts(neglected_repo())
    result = CHECKS["stale_branches"](ctxs[0], {"max_stale": 0})
    assert result.status == FAIL
    assert result.detail.startswith("2 stale")
    assert "wip" not in result.detail


def test_webhook_findings_do_not_leak_the_endpoint():
    _, ctxs = contexts(neglected_repo())
    result = CHECKS["webhooks_healthy"](ctxs[0], {})
    assert result.status == FAIL
    assert "example.net" not in result.detail and "internal" not in result.detail


def test_archived_repository_only_checks_webhooks_and_licence(baseline):
    _, ctxs = contexts(archived_repo())
    by_id = results(evaluate(baseline, ctxs, today=NOW.date()), "octo/old")
    applicable = {k: v.status for k, v in by_id.items() if v.status != NOT_APPLICABLE}
    assert applicable == {"gb-14": FAIL, "gb-16": PASS}


def test_missing_admin_scope_is_an_error_not_a_pass(baseline):
    summary, canned = hardened_repo()
    details = dict(canned["/repos/octo/good"][1])
    del details["security_and_analysis"]
    canned["/repos/octo/good"] = (200, details)
    _, ctxs = contexts((summary, canned))
    by_id = results(evaluate(baseline, ctxs, today=NOW.date()), "octo/good")
    assert by_id["gb-01"].status == ERROR


def test_exceptions_accept_until_they_expire(baseline):
    baseline.exceptions = [
        ExceptionEntry("octo/bad", "gb-15", "The wiki holds the user guide.", date(2027, 1, 31)),
        ExceptionEntry("octo/bad", "gb-17", "Topics follow later.", date(2026, 12, 1)),
    ]
    _, ctxs = contexts(neglected_repo())
    outcomes = evaluate(baseline, ctxs, today=NOW.date())
    by_id = results(outcomes, "octo/bad")
    assert by_id["gb-15"].status == EXCEPTION
    assert by_id["gb-17"].status == FAIL
    assert "expired on 2026-12-01" in by_id["gb-17"].detail


def test_fail_on_threshold(baseline):
    _, ctxs = contexts(neglected_repo())
    outcomes = evaluate(baseline, ctxs, today=NOW.date())
    assert {o.control.id for o in failed_at_or_above(outcomes, "high")} == {"gb-02", "gb-06"}
    assert failed_at_or_above(outcomes, "none") == []
    assert len(failed_at_or_above(outcomes, "low")) == 17


@pytest.mark.parametrize(
    ("ref", "pinned"),
    [
        ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", True),
        ("actions/checkout@v4", False),
        ("actions/checkout@main", False),
        ("org/repo/path@" + "b" * 40, True),
        ("./.github/actions/local", True),
        ("docker://alpine:3", False),
        ("docker://alpine:3@sha256:" + "c" * 64, True),
    ],
)
def test_pinning_rules(ref, pinned):
    assert (unpinned_uses(f"    - uses: {ref}\n") == []) is pinned


def test_validation_of_the_baseline_file(tmp_path):
    bad = tmp_path / "b.toml"
    bad.write_text('[[controls]]\nid="x"\ntitle="t"\ncheck="nope"\n')
    with pytest.raises(ValueError, match="unknown check"):
        load(bad)
    bad.write_text(
        '[[controls]]\nid="x"\ntitle="t"\ncheck="wiki_disabled"\n'
        '[[exceptions]]\nrepo="a/b"\ncontrol="x"\nreason=""\nexpires=2027-01-01\n'
    )
    with pytest.raises(ValueError, match="needs a reason"):
        load(bad)


def test_reports(baseline):
    _, ctxs = contexts(hardened_repo(), neglected_repo(), archived_repo())
    outcomes = evaluate(baseline, ctxs, today=NOW.date())
    markdown = report.render(baseline, "octo", outcomes, NOW, len(ctxs))
    assert "### gb-06: Default branch rejects force pushes and deletion (high)" in markdown
    assert "`octo/bad`" in markdown and "example.net" not in markdown

    document = oscal.render(baseline, "octo", outcomes, NOW, NOW)
    text = json.dumps(document)
    assert "example.net" not in text
    result = document["assessment-results"]["results"][0]
    states = {f["target"]["target-id"]: f["target"]["status"]["state"] for f in result["findings"]}
    assert states["gb-01"] == "satisfied"
    assert states["gb-06"] == "not-satisfied"
    assert len(result["local-definitions"]["inventory-items"]) == 3
    observed = {o["uuid"] for o in result["observations"]}
    for finding in result["findings"]:
        assert {r["observation-uuid"] for r in finding["related-observations"]} <= observed


def test_oscal_document_validates_with_trestle(baseline):
    models = pytest.importorskip("trestle.oscal.assessment_results")
    _, ctxs = contexts(hardened_repo(), neglected_repo(), archived_repo())
    outcomes = evaluate(baseline, ctxs, today=NOW.date())
    document = oscal.render(baseline, "octo", outcomes, NOW, NOW)
    parsed = models.AssessmentResults.parse_obj(document["assessment-results"])
    assert parsed.results[0].findings
