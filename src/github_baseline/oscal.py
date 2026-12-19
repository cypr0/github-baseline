"""Render outcomes as an OSCAL assessment-results document (JSON).

One observation per repository and control, one finding per control.
A finding is satisfied when no applicable repository fails the control;
accepted exceptions count as satisfied and are noted on the observation.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime

from . import __version__
from .baseline import Baseline, Outcome
from .checks import ERROR, EXCEPTION, FAIL, NOT_APPLICABLE

OSCAL_VERSION = "1.1.2"
NS = "https://github.com/cypr0/github-baseline/ns/oscal"
_ASSET_NS = uuid.UUID("5d0f6f0e-6b8b-4c71-9b1e-2f0a8f3e9c11")


def _ts(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


def _prop(name: str, value: str) -> dict:
    return {"name": name, "ns": NS, "value": value}


def render(baseline: Baseline, owner: str, outcomes: list[Outcome], started: datetime, ended: datetime) -> dict:
    repos = sorted({o.repo for o in outcomes})
    asset_uuid = {r: str(uuid.uuid5(_ASSET_NS, f"github-repository:{r}")) for r in repos}
    inventory = [
        {
            "uuid": asset_uuid[r],
            "description": f"GitHub repository {r}",
            "props": [{"name": "asset-id", "value": r}, _prop("asset-kind", "github-repository")],
        }
        for r in repos
    ]

    observations = []
    observation_ids: dict[str, list[str]] = defaultdict(list)
    for o in outcomes:
        if o.result.status == NOT_APPLICABLE:
            continue
        obs_id = str(uuid.uuid4())
        observation_ids[o.control.id].append(obs_id)
        remarks = f"Result: {o.result.status}."
        if o.exception:
            remarks += f" Accepted exception until {o.exception.expires.isoformat()}: {o.exception.reason}"
        evidence = [{"description": e} for e in (o.result.evidence or [f"GitHub REST API reads for {o.repo}"])]
        observations.append(
            {
                "uuid": obs_id,
                "title": f"{o.control.id} on {o.repo}",
                "description": o.result.detail or o.result.status,
                "props": [_prop("result", o.result.status), _prop("control-id", o.control.id)],
                "methods": ["TEST"],
                "types": ["finding"] if o.result.status in (FAIL, ERROR) else ["control-objective"],
                "subjects": [{"subject-uuid": asset_uuid[o.repo], "type": "inventory-item", "title": o.repo}],
                "relevant-evidence": evidence,
                "collected": _ts(ended),
                "remarks": remarks,
            }
        )

    by_control: dict[str, list[Outcome]] = defaultdict(list)
    for o in outcomes:
        by_control[o.control.id].append(o)

    findings = []
    for control in baseline.controls:
        results = by_control[control.id]
        failing = [o for o in results if o.result.status in (FAIL, ERROR)]
        applicable = [o for o in results if o.result.status != NOT_APPLICABLE]
        accepted = [o for o in results if o.result.status == EXCEPTION]
        if not applicable:
            continue
        state = "not-satisfied" if failing else "satisfied"
        summary = f"{len(applicable) - len(failing)} of {len(applicable)} applicable repositories pass"
        if accepted:
            summary += f", {len(accepted)} of them by accepted exception"
        if failing:
            summary += ". Failing: " + ", ".join(o.repo for o in failing)
        finding = {
            "uuid": str(uuid.uuid4()),
            "title": f"{control.id}: {control.title}",
            "description": summary + ".",
            "props": [_prop("severity", control.severity)] + [_prop("cis-controls-v8.1", s) for s in control.cis],
            "target": {
                "type": "objective-id",
                "target-id": control.id,
                "status": {"state": state},
            },
            "related-observations": [{"observation-uuid": i} for i in observation_ids[control.id]],
        }
        if failing:
            finding["remarks"] = "Remediation: " + control.remediation
        findings.append(finding)

    result = {
        "uuid": str(uuid.uuid4()),
        "title": f"{baseline.title}: {owner}",
        "description": f"Automated assessment of {len(repos)} GitHub repositories owned by {owner}.",
        "start": _ts(started),
        "end": _ts(ended),
        "local-definitions": {"inventory-items": inventory},
        "reviewed-controls": {
            "control-selections": [{"include-controls": [{"control-id": c.id} for c in baseline.controls]}]
        },
        "observations": observations,
        "findings": findings,
    }
    if not observations:
        del result["observations"]
    if not findings:
        del result["findings"]

    return {
        "assessment-results": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": f"{baseline.title}: {owner}",
                "last-modified": _ts(ended),
                "version": f"{baseline.version}+{ended.strftime('%Y%m%dT%H%M%SZ')}",
                "oscal-version": OSCAL_VERSION,
                "props": [_prop("generator", f"github-baseline {__version__}")],
            },
            "import-ap": {
                "href": baseline.path,
                "remarks": "The assessment plan is the github-baseline control file.",
            },
            "results": [result],
        }
    }
