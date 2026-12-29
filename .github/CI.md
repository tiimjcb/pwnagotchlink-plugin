# CI and releases

All jobs use standard GitHub-hosted `ubuntu-latest` runners. No personal runner,
PAT or deployment key is required.

## Contributions

Open PRs against `develop`. Only PRs from this repository's `develop` branch may
target `main`. The required `CI` check aggregates Python, Quality and Release
configuration. Validation runs on PRs, pushes to main/develop and manual dispatch,
without path filters. PR code runs through `pull_request`, not `pull_request_target`.
Credentials are not persisted and validation only receives contents:read.

- Python: compilation, simulated Pwnagotchi unit tests and release gate tests.
- Quality: targeted Ruff checks, TOML parsing, actionlint and Gitleaks (current
  working tree, with redacted logs; this is not a historical secrets audit).
- Release configuration: stable version/production API required on main;
  beta/preprod mismatches are informational on develop, including release preparation.
- No live backend calls, Pi installation or physical device validation.

API compatibility requirements and contract test instructions are documented in
[CONTRIBUTING.md](../CONTRIBUTING.md) and [docs/API-Compatibility.md](../docs/API-Compatibility.md).
The contract tests run as part of the Python suite and therefore gate `CI`.

## Tags and releases

Push a tag consisting of **v followed by the exact `__version__`**:

| Tag | Required remote branch tip | API | Publication |
|---|---|---|---|
| vX.Y.Z-test.N (N >= 1) | develop | https://api-preprod.pwnagotch.link | Pre-release, never latest |
| vX.Y.Z | main | https://api.pwnagotch.link | Stable release, latest |

The workflow reruns CI on the tag, then checks its format, Python version,
literal backend constant and any config.toml backend override. The checked-out
commit must match both the remote tag and the current remote branch tip.
Remote refs are checked again before release creation and publication.
The Git tag keeps v; the release title and plugin version omit it. No second tag
is created. Numeric tags without v trigger validation but are rejected.

The plugin is published unchanged with its SHA-256 file. A release is created as
a draft with its assets, then published after a final remote check. Failure can
leave a draft: inspect and remove it before retrying. Branch pushes never publish.
An invalid tag remains present without producing a release. Existing releases
are not overwritten; retrying after success fails. Inspect remote state first.
Validation and publication are not an atomic transaction: avoid merging changes
into the release branch while publication is running.

Prepare production through a stable configuration PR to develop, then develop →
main, then a stable tag on main. Afterwards prepare the next beta on develop.

## GitHub repository settings

### main and develop

After the initial branch push (main initially contains only README.md), configure
an active ruleset for both branches. Add `CI` after its first run on develop;
the workflow reaches main with the first develop → main PR.

- Require a pull request before merging.
- Require status checks to pass: CI, with GitHub Actions as its source.
- Require branches to be up to date before merging.
- Require conversation resolution before merging.
- Restrict deletions and block force pushes; no permanent bypass.

Require approvals only if another maintainer is available. Do not require a
third-party approval for a solo-maintained repository. Do not enable merge queue
without adding merge_group support. Use main as the default branch. Use merge
commits for develop → main to preserve shared ancestry; avoid squash/rebase for
release PRs. Direct contributions to develop.

### Tags and publication

Create an active tag ruleset for [0-9]* and v[0-9]*:
- Restrict updates, restrict deletions and block force pushes.
- Optionally restrict creations with a maintainer bypass; remember that bypasses
  may also bypass immutability rules.

Create the `release` environment and allow only the v[0-9]* Tag pattern, with no
Branch rule. Manual approval is optional. Enable release immutability in General.

In Actions settings, allow actions/checkout, astral-sh/setup-uv and github/codeql-action, require full
commit SHA pinning, keep default token permissions read-only and disable Actions
PR creation/approval. Only publish requests contents:write. Require approval for
external contributor workflows according to repository policy.

Do not create manual releases or parallel workflows that bypass validation.
Administrators and contents:write tokens can publish through other means: limit
write access to trusted maintainers. Disable the previous cross-repository
publication workflow before switching the production repository to this history.

## Local checks

```sh
python -m pip install -r .github/requirements-ci.txt
python -m unittest discover -s tests -v
python -m unittest discover -s .github/scripts -p 'test_*.py' -v
ruff check --select E9,F63,F7,F82 pwnagotchlink.py tests .github/scripts
python .github/scripts/validate_release.py --channel preprod
```

The iOS app and plugin update URLs will be adapted separately.

See [SECURITY-SETUP.md](SECURITY-SETUP.md) for Dependabot, CodeQL and private reporting.
