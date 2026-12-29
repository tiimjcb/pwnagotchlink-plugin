# Contributing

- Open pull requests against **develop**.
- Fork the repository, create a focused branch and describe the problem, your change, and how you validated it.
- Use conventional commit titles such as `fix:`, `feat:`, `chore:`, etc...
- **Never include pairing tokens, enrollment codes, private captures or personal logs.**

## Two different APIs

- **Local plugin API (iPhone ↔ Pwnagotchi):** HTTP routes and SSE served by the
  plugin on your Pwnagotchi, under `/plugins/pwnagotchlink/`. The iOS app uses
  this API for status, handshakes, configuration and device commands.
- **Backend API (iPhone → backend • Pwnagotchi → backend):** the hosted
  PwnagotchLink service for enrollment, notifications and Live Activities.
  It has separate preproduction and production environments. The iOS app checks your plugin is compatible with the backend environment it is using.

`BACKEND_BASE_URL` selects the plugin's **outgoing backend destination**. It does
not change the Pwnagotchi address used by the iPhone or the local plugin routes.

## Important: match the backend environment and plugin version to your iOS build

**Before testing your changes on a device, adjust both `__version__` and
`BACKEND_BASE_URL` in `pwnagotchlink.py` to match the iOS app you are using.**

| iOS app used for testing | Plugin `__version__` | `BACKEND_BASE_URL` |
|---|---|---|
| TestFlight | Add `-test.N` to the version, for example `0.1.1-test.1` (N >= 1) | `https://api-preprod.pwnagotch.link` |
| Normal production app | Remove the `-test.N` suffix, for example `0.1.1` | `https://api.pwnagotch.link` |

- Use a version series compatible with your app; changing the suffix does not make an incompatible local plugin API compatible. Otherwise, the app will reject your plugin.
- Do not put the Git tag's `v` prefix in `__version__`.


These are **only** local testing adjustments. Do not commit those unrelated version/backend-environment switches in your PR.

## Security reports

For suspected vulnerabilities, follow [SECURITY.md](SECURITY.md). Email
[contact@pwnagotch.link](mailto:contact@pwnagotch.link) or contact the maintainer
by private message on [Discord](https://discord.gg/Y6KWAsBdeC). Do not open a
public issue or share details in public channels.

## Local checks

Use Python 3.13 and an isolated virtual environment:

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r .github/requirements-ci.txt
python -m unittest discover -s tests -v
python -m unittest discover -s .github/scripts -p 'test_*.py' -v
ruff check --select E9,F63,F7,F82 pwnagotchlink.py tests .github/scripts
```

Tests simulate Pwnagotchi and require no physical device or live backend.
Keep the plugin in `pwnagotchlink.py`. Add regression coverage when changing
behavior; preserve authenticated routes and avoid logging sensitive data.

## Local API compatibility with the iOS app

This section concerns the **local plugin API**, not the hosted backend API.
Preserve its contract when changing implementation. Existing clients
must still be able to send the same requests and decode their responses. This
means preserving routes, HTTP methods, authentication and CSRF requirements,
query/body field names and types, response status codes, field types,
required/optional/null behavior, error codes, units and SSE event names/payloads.

A request and its response do not need to be identical; their existing contract
must remain compatible. Prefer backward-compatible additions over replacements.

If a contract change is necessary, describe **exactly what changes and why** in
the PR: affected routes/events, before/after request and response examples,
status/error/type/semantic changes, impact on existing iOS versions and the
compatibility or migration strategy.

Coordinate breaking changes with the iOS maintainer before merging. Passing plugin tests alone does not establish iOS compatibility. Never regenerate test expectations just to make a change pass.

Run the contract tests with the rest of the Python suite. Update or add cases
for the behavior you change, including errors and optional/null values where
relevant. See [API compatibility](docs/API-Compatibility.md) for coverage and limits.

> To make it easier if you have to change something in there, please join the [Discord](https://discord.gg/Y6KWAsBdeC) to directly discuss about this.

## Backend enrollment and Premium features

The PwnagotchLink backend is required for Premium notifications and Live
Activities. Local status, handshakes, configuration and device commands use the
local plugin API instead.

See [Backend enrollment](https://github.com/tiimjcb/pwnagotchlink-plugin/wiki/Backend-enrollment)
to see how the plugin enrolls itself with the backend when you have an active
Premium subscription.

## Backend API changes

Preserve the plugin's outgoing backend request/response contracts as well.
If a PR changes backend integration, identify it explicitly as a **backend API**
change, list affected endpoints and payloads, and explain why it is necessary.
Coordinate any required server or iOS changes with the maintainer. The local API
contract tests do not validate the live backend; report mocked backend tests and
any environment-specific integration testing separately.

## Releases (maintainers)

Only same-repository PRs from develop may target main. Stable releases use main;
betas use develop. Preparing a stable version on develop is allowed: beta
configuration checks are informational on development PRs.

Tags must use `v` followed by the exact plugin version:
`vX.Y.Z-test.N` for beta, `vX.Y.Z` for stable. The release title and plugin version omit `v`; the GitHub release remains attached to the prefixed tag. Tag only the current branch tip.

Tag pushes validate and publish automatically; branch pushes never publish.
See [.github/CI.md](.github/CI.md) for publication and repository protection rules.
