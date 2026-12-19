"""Render outcomes as a Markdown report."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime

from .baseline import Baseline, Outcome
from .checks import ERROR, EXCEPTION, FAIL, NOT_APPLICABLE, PASS

ICON = {PASS: "✅", FAIL: "❌", EXCEPTION: "🟡", NOT_APPLICABLE: "➖", ERROR: "⚠️"}


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(baseline: Baseline, owner: str, outcomes: list[Outcome], started: datetime, repo_count: int) -> str:
    totals = Counter(o.result.status for o in outcomes)
    by_control: dict[str, list[Outcome]] = defaultdict(list)
    for o in outcomes:
        by_control[o.control.id].append(o)

    lines = [
        f"# {baseline.title}: `{owner}`",
        "",
        f"Run {started.strftime('%Y-%m-%d %H:%M UTC')} · baseline v{baseline.version} "
        f"({len(baseline.controls)} controls) · {repo_count} repositories",
        "",
        "> Treat this report as confidential: it lists weaknesses of the repositories it covers.",
        "",
        "| Pass | Fail | Accepted exception | Not applicable | Error |",
        "|---:|---:|---:|---:|---:|",
        f"| {totals[PASS]} | {totals[FAIL]} | {totals[EXCEPTION]} | {totals[NOT_APPLICABLE]} | {totals[ERROR]} |",
        "",
        "## Controls",
        "",
        "| ID | Control | Severity | ✅ | ❌ | 🟡 | ⚠️ | CIS v8.1 |",
        "|---|---|---|---:|---:|---:|---:|---|",
    ]
    for control in baseline.controls:
        c = Counter(o.result.status for o in by_control[control.id])
        lines.append(
            f"| {control.id} | {_cell(control.title)} | {control.severity} | {c[PASS]} | {c[FAIL]} | "
            f"{c[EXCEPTION]} | {c[ERROR]} | {', '.join(control.cis) or '–'} |"
        )

    failing = [c for c in baseline.controls if any(o.result.status in (FAIL, ERROR) for o in by_control[c.id])]
    lines += ["", "## Findings", ""]
    if not failing:
        lines.append("None.")
    for control in failing:
        lines += [f"### {control.id}: {control.title} ({control.severity})", "", f"Fix: {control.remediation}", ""]
        for o in by_control[control.id]:
            if o.result.status in (FAIL, ERROR):
                lines.append(f"- {ICON[o.result.status]} `{o.repo}`: {o.result.detail}")
        lines.append("")

    accepted = [o for o in outcomes if o.result.status == EXCEPTION]
    if accepted:
        lines += ["## Accepted exceptions", "", "| Repository | Control | Reason | Expires |", "|---|---|---|---|"]
        for o in accepted:
            assert o.exception is not None
            lines.append(
                f"| `{o.repo}` | {o.control.id} | {_cell(o.exception.reason)} | {o.exception.expires.isoformat()} |"
            )
        lines.append("")

    lines += ["## By repository", "", "| Repository | " + " | ".join(c.id for c in baseline.controls) + " |"]
    lines.append("|---|" + "---|" * len(baseline.controls))
    repos = sorted({o.repo for o in outcomes})
    index = {(o.repo, o.control.id): o for o in outcomes}
    for repo in repos:
        cells = [ICON[index[(repo, c.id)].result.status] for c in baseline.controls]
        lines.append(f"| `{repo}` | " + " | ".join(cells) + " |")
    lines += ["", "✅ pass · ❌ fail · 🟡 accepted exception · ➖ not applicable · ⚠️ error", ""]
    return "\n".join(lines)
