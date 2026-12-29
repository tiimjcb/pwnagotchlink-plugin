# Repository security configuration

## Enabled on GitHub

- Dependabot vulnerability alerts and automatic security fixes.
- GitHub private vulnerability reporting is enabled as an additional channel.
  The documented reporting channels in SECURITY.md are email and Discord private messages.
- Secret scanning and push protection.

Version-update PRs for pip CI dependencies and GitHub Actions target develop,
weekly on Monday at 08:00 Europe/Paris. Minor/patch updates are grouped; major
updates remain separate. Dependency PRs still require normal validation and review.

Dependabot reads .github/dependabot.yml from the default branch. It will only
activate this new configuration after the file reaches main. Security-update PRs
always target the default branch, main, regardless of target-branch. The main
source check deliberately rejects those direct PRs: port the fix onto a branch
for develop, validate and merge it there, then deliver develop → main. Close the
original Dependabot PR once the correction is incorporated. Do not bypass main's
source restriction or change production version/API settings just to merge a bot PR.
Alerts scan dependencies on the default branch, not just develop.

The pip manifest is .github/requirements-ci.txt: these are test/tool dependencies,
not an inventory of packages installed on the Pwnagotchi. Maintain the image too.

## CodeQL advanced setup

The committed codeql.yml scans Python and GitHub Actions on PRs and main/develop
pushes, plus a weekly schedule (which runs from the default branch). It uses
standard GitHub-hosted runners and pinned actions, with no build/install step.
Allow github/codeql-action@* alongside the existing checkout and setup-uv actions.
Do not enable CodeQL default setup in parallel with this advanced workflow.

The first real GitHub execution must confirm scanning/upload success. CodeQL is
initially separate from required CI; findings appear in Security and PR annotations.
After the first successful scans, decide which findings should block merges using
code-scanning protection rules. Do not require nonexistent checks before bootstrapping.

## Visibility

The Security tab is not reserved to the owner: public visitors can read the
security policy and published advisories and submit private vulnerability reports.
Dependency/security alert details and administration are permission-controlled.
Code-scanning annotations on public PRs can be visible to readers. Private reports
are not ordinary public issues.

## Migration order

1. Keep the branch ruleset disabled during the explicitly authorized history replacement.
2. Disable the old cross-repository export workflow and retire obsolete write credentials.
3. Push the prepared branches only when the maintainer authorizes the force-push.
4. Review the first CI and CodeQL runs; check Dependabot manifest detection on main.
5. Add CI as a required GitHub Actions check and reactivate the branch ruleset.
6. Keep the tag ruleset active. Do not create a release tag during bootstrap.

No dependency fixes are auto-merged. No security scanner replaces maintainer review.
