# github-baseline

Check every repository of a GitHub user or organisation against a security
baseline that lives in a file, and get the result twice: as a Markdown report
for people and as an [OSCAL](https://pages.nist.gov/OSCAL/) assessment-results
document for tools.

```text
$ github-baseline --owner octo
12 repositories, 18 controls: fail 32, not-applicable 70, pass 114
wrote reports/baseline-report.md and reports/assessment-results.json
```

It only reads. Every call is a `GET` against the GitHub REST API, and it has no
dependencies outside the Python standard library.

## What it checks

The baseline is [`baseline.toml`](baseline.toml). Each control names a check,
the repositories it applies to, a severity and a remediation hint.

| ID | Control | Severity |
|---|---|---|
| gb-01 | Secret scanning is enabled | high |
| gb-02 | Push protection blocks secrets before they land | high |
| gb-03 | Dependabot alerts are enabled | medium |
| gb-04 | Dependency updates are automated (Renovate or Dependabot) | medium |
| gb-05 | Third-party actions are pinned to a full commit SHA | medium |
| gb-06 | Default branch rejects force pushes and deletion | high |
| gb-07 | `GITHUB_TOKEN` is read-only by default | medium |
| gb-08 | GitHub Actions cannot approve pull requests | medium |
| gb-09 | Workflows are healthy (latest run did not fail) | medium |
| gb-10 | Private vulnerability reporting is enabled | medium |
| gb-11 | A security policy (`SECURITY.md`) is published | low |
| gb-12 | Head branches are deleted after merge | low |
| gb-13 | No stale branches of merged or closed pull requests | low |
| gb-14 | Webhooks deliver, and archived repositories have none active | medium |
| gb-15 | The wiki is disabled unless it is used | low |
| gb-16 | Public repositories carry a licence | low |
| gb-17 | Description and topics are set | low |
| gb-18 | Code scanning (CodeQL) is configured | low |

Archived repositories are only checked for gb-14 and gb-16. Change severities,
drop controls or tune parameters in your own copy of the file.

### Accepted exceptions

A failing control can be accepted for one repository, with a reason and an
expiry date. Until it expires the result is reported as an accepted exception;
after that it fails again.

```toml
[[exceptions]]
repo = "octo/handbook"
control = "gb-15"
reason = "The wiki holds the user guide."
expires = 2027-06-30
```

## Output

- `reports/baseline-report.md`: totals, one table per control, every finding
  with its fix, accepted exceptions and a repository × control matrix.
- `reports/assessment-results.json`: OSCAL 1.1.2 assessment results. One
  inventory item per repository, one observation per repository and control,
  one finding per control with `satisfied` or `not-satisfied`. Each finding
  carries its severity and, where one fits, a CIS Controls v8.1 safeguard ID
  as a property.

The exit code is 1 when a control at or above `--fail-on` (default: `high`)
fails, so a scheduled run turns red when it matters.

**Both files describe weaknesses.** Do not publish them: keep the scheduled run
in a private repository (see below) or somewhere else that only you can read.

## Run it

```bash
gh auth login                      # or export GITHUB_BASELINE_TOKEN=...
uvx --from git+https://github.com/cypr0/github-baseline github-baseline --owner <you>
```

Options: `--baseline <file>`, `--repo <name>` (repeatable), `--out <dir>`,
`--fail-on high|medium|low|none`.

### Token

A fine-grained personal access token with access to all repositories and these
repository permissions, all read-only: Administration, Contents, Actions, Pull
requests, Webhooks, Code scanning alerts (Metadata is implied). A check that
cannot see what it needs reports an error, never a pass.

### On a schedule

[`examples/scheduled-run.yml`](examples/scheduled-run.yml) runs weekly in a
**private** repository and keeps the reports as a workflow artifact for 90
days. Store the token as the secret `GITHUB_BASELINE_TOKEN`.

## Mapping to CIS Controls

The `cis` field lists CIS Controls v8.1 safeguard IDs as an informative
mapping. It holds identifiers only and no CIS text. Review it before you rely
on it. CIS Controls® is a trademark of the Center for Internet Security; this
project is not affiliated with it.

## Development

```bash
uv run --group dev pytest
uv run --group dev ruff check
```

The tests run offline against canned API responses. One of them validates the
OSCAL output with [compliance-trestle](https://github.com/oscal-compass/compliance-trestle).

## Licence

[MIT](LICENSE)
