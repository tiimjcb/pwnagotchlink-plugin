# Local plugin API compatibility

This document covers the local HTTP/SSE API served by the Pwnagotchi plugin
for the iOS app, under `/plugins/pwnagotchlink/`. It does not describe the hosted
backend API used separately by the iPhone and Pwnagotchi. `BACKEND_BASE_URL`
selects that hosted backend, not the local API address.

The plugin and companion iOS app are released independently. Refactoring plugin
internals must preserve requests accepted by deployed clients and responses those
clients can decode. This is **API contract compatibility**, not request/response
identity. Atomicity instead describes an operation completing entirely or leaving
state unchanged; configuration transaction tests cover that separate concern.

## Review requirements

Preserve route paths, methods, signing/CSRF requirements, query parameters, JSON
input keys/types, output keys/types, optional versus null behavior, HTTP statuses,
stable error codes, units and SSE event names/payloads. Keep existing aliases.
Additional fields are generally preferable to renaming or replacing fields, but
new enum values and behavioral changes also need compatibility review.

When a contract change is necessary, the PR must explain:
- Exactly which routes/events change, with before/after request and response examples.
- Why the change is necessary and which existing clients are affected.
- How compatibility is preserved, or how the iOS rollout/migration is coordinated.
- Which tests prove the intended behavior, including errors and missing/null values.

Do not silently update expectations to accept a breaking change. Discuss breaking
changes with the iOS maintainer before merging. Never use real tokens or captures
in contract fixtures.

## Automated coverage

Run `python -m unittest discover -s tests -v`. The required CI check includes
`tests/test_api_contract.py`, which sends requests through Flask routing and the
existing signing helper. System actions are mocked; captures and databases are
synthetic and temporary. No physical device or live backend is used.

The frozen, hand-reviewed expectations check required field presence, JSON types,
selected values/units, response statuses and content types. Additional fields are
allowed. The matcher explicitly distinguishes booleans from numbers. Cases cover:

- Ping and status payloads, including nullable hardware information.
- Receiver GPS without data and with a valid fix, Unix seconds and zero coordinates.
- Phone GPS JSON disable requests and invalid-payload errors.
- Handshake list/detail/delta consistency and nested capture metadata.
- Paginated snapshots, query parameters, continuation and expired-token errors.
- Reboot JSON acknowledgement and method errors without executing system actions.
- Initial SSE stream_info and receiver_gps_updated event framing and payloads.

Existing tests additionally exercise pairing/enrollment JSON inputs, mutation
method/authentication/CSRF requirements, encrypted configuration transactions,
GPS mutations, update flows and handshake reconciliation.

This is a targeted baseline of current plugin behavior, not an exhaustive formal
schema for every route or proof that all iOS decoder versions accept every payload.
It does not cover every enum variant, nullable combination or SSE event. Add focused
cases when modifying uncovered behavior. A coordinated iOS decoding/integration
suite can strengthen this baseline in a later change.
