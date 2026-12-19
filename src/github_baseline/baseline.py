"""Load the baseline file and run its controls against repositories."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from .checks import CHECKS, ERROR, EXCEPTION, FAIL, NOT_APPLICABLE, RepoContext, Result, applies
from .client import ApiError

SEVERITIES = ("high", "medium", "low")


@dataclass
class Control:
    id: str
    title: str
    check: str
    severity: str
    applies_to: list[str]
    cis: list[str]
    remediation: str
    params: dict = field(default_factory=dict)


@dataclass
class ExceptionEntry:
    repo: str
    control: str
    reason: str
    expires: date


@dataclass
class Baseline:
    title: str
    version: str
    controls: list[Control]
    exceptions: list[ExceptionEntry]
    include_archived: bool
    exclude: list[str]
    path: str


@dataclass
class Outcome:
    repo: str
    control: Control
    result: Result
    exception: ExceptionEntry | None = None


def load(path: str | Path) -> Baseline:
    raw = tomllib.loads(Path(path).read_text())
    controls = []
    seen = set()
    for item in raw.get("controls", []):
        control = Control(
            id=item["id"],
            title=item["title"],
            check=item["check"],
            severity=item.get("severity", "medium"),
            applies_to=list(item.get("applies_to", [])),
            cis=list(item.get("cis", [])),
            remediation=item.get("remediation", ""),
            params=dict(item.get("params", {})),
        )
        if control.id in seen:
            raise ValueError(f"duplicate control id: {control.id}")
        if control.check not in CHECKS:
            raise ValueError(f"{control.id}: unknown check '{control.check}'")
        if control.severity not in SEVERITIES:
            raise ValueError(f"{control.id}: severity must be one of {', '.join(SEVERITIES)}")
        seen.add(control.id)
        controls.append(control)
    exceptions = []
    for item in raw.get("exceptions", []):
        expires = item["expires"]
        if isinstance(expires, str):
            expires = date.fromisoformat(expires)
        if item["control"] not in seen:
            raise ValueError(f"exception for unknown control {item['control']}")
        if not item.get("reason", "").strip():
            raise ValueError(f"exception {item['repo']}/{item['control']} needs a reason")
        exceptions.append(ExceptionEntry(item["repo"], item["control"], item["reason"], expires))
    scope = raw.get("scope", {})
    meta = raw.get("baseline", {})
    return Baseline(
        title=meta.get("title", "GitHub baseline"),
        version=str(meta.get("version", "0")),
        controls=controls,
        exceptions=exceptions,
        include_archived=bool(scope.get("include_archived", True)),
        exclude=list(scope.get("exclude", [])),
        path=str(path),
    )


def evaluate(baseline: Baseline, contexts: list[RepoContext], today: date | None = None) -> list[Outcome]:
    today = today or datetime.now(UTC).date()
    outcomes = []
    for ctx in contexts:
        for control in baseline.controls:
            try:
                if not applies(ctx, control.applies_to):
                    result = Result(NOT_APPLICABLE, "Does not apply.")
                else:
                    result = CHECKS[control.check](ctx, control.params)
            except ApiError as exc:
                result = Result(ERROR, str(exc))
            outcome = Outcome(ctx.full_name, control, result)
            if result.status == FAIL:
                for entry in baseline.exceptions:
                    if entry.repo == ctx.full_name and entry.control == control.id:
                        if entry.expires >= today:
                            outcome.result = Result(EXCEPTION, result.detail, result.evidence)
                            outcome.exception = entry
                        else:
                            result.detail += f" (exception expired on {entry.expires.isoformat()})"
                        break
            outcomes.append(outcome)
    return outcomes


def failed_at_or_above(outcomes: list[Outcome], threshold: str) -> list[Outcome]:
    if threshold == "none":
        return []
    limit = SEVERITIES.index(threshold)
    return [o for o in outcomes if o.result.status == FAIL and SEVERITIES.index(o.control.severity) <= limit]
