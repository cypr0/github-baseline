"""Command line: python -m github_baseline --owner <login>."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import __version__, oscal, report
from .baseline import SEVERITIES, evaluate, failed_at_or_above, load
from .checks import RepoContext
from .client import ApiError, Client, resolve_token


def list_repositories(client: Client, owner: str) -> list[dict]:
    user = client.get_json(f"/users/{owner}")
    if user.get("type") == "Organization":
        return client.paginate(f"/orgs/{owner}/repos?type=all&per_page=100")
    me = client.get_json("/user")
    if me.get("login", "").lower() == owner.lower():
        return client.paginate("/user/repos?affiliation=owner&visibility=all&per_page=100")
    return client.paginate(f"/users/{owner}/repos?type=owner&per_page=100")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="github-baseline", description=__doc__)
    parser.add_argument("--owner", required=True, help="user or organisation to assess")
    parser.add_argument("--baseline", default="baseline.toml", help="control file (default: baseline.toml)")
    parser.add_argument("--repo", action="append", default=[], help="only this repository (repeatable)")
    parser.add_argument("--out", default="reports", help="output directory (default: reports)")
    parser.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "none"],
        default="high",
        help="exit 1 if a control of this severity or higher fails (default: high)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        baseline = load(args.baseline)
    except (OSError, ValueError, KeyError) as exc:
        print(f"baseline: {exc}", file=sys.stderr)
        return 2

    client = Client(resolve_token())
    started = datetime.now(UTC)
    try:
        repos = list_repositories(client, args.owner)
    except ApiError as exc:
        print(f"cannot list repositories: {exc}", file=sys.stderr)
        return 2

    selected = []
    for repo in sorted(repos, key=lambda r: r["full_name"].lower()):
        if repo.get("fork"):
            continue
        if args.repo and repo["name"] not in args.repo and repo["full_name"] not in args.repo:
            continue
        if repo["full_name"] in baseline.exclude:
            continue
        if repo.get("archived") and not baseline.include_archived:
            continue
        selected.append(RepoContext(client, repo, args.owner))

    outcomes = evaluate(baseline, selected)
    ended = datetime.now(UTC)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "baseline-report.md").write_text(report.render(baseline, args.owner, outcomes, started, len(selected)))
    document = oscal.render(baseline, args.owner, outcomes, started, ended)
    (out / "assessment-results.json").write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")

    counts: dict[str, int] = {}
    for o in outcomes:
        counts[o.result.status] = counts.get(o.result.status, 0) + 1
    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
    print(f"{len(selected)} repositories, {len(baseline.controls)} controls: {summary}")
    print(f"wrote {out / 'baseline-report.md'} and {out / 'assessment-results.json'}")

    blocking = failed_at_or_above(outcomes, args.fail_on)
    if blocking:
        print(f"{len(blocking)} failing result(s) at severity '{args.fail_on}' or higher", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
