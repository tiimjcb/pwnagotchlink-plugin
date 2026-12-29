## Summary

Describe the problem or use case and what this pull request changes.

## Related issue

Link the relevant issue, if any (for example, `Fixes #123`).

## API compatibility

Identify the API layer affected: **local plugin API (iPhone ↔ Pwnagotchi)**,
**hosted backend API (iPhone/Pwnagotchi → backend)**, or both.
Does this change any HTTP request/response or SSE contract?
If not, state "No API contract changes".

For each change, explain:
- The affected route/method or SSE event and why the change is needed.
- Exact before/after request and response examples, including status/error codes,
  field names/types, optional/null values, units and behavior where affected.
- The impact on existing iOS versions and the compatibility or migration plan.
- The local contract tests or mocked backend tests added/updated, and any
  coordinated iOS or backend changes required.

## Validation

Describe the checks you ran and their results. If you tested on a Pwnagotchi,
include the image/fork version and hardware model. Mention anything not tested.

## Screenshots or logs

Include these only when they help explain or validate the change.
Remove tokens, enrollment codes, passwords, precise GPS coordinates,
and personal or network information before posting.

## Checklist

- [ ] This PR targets `develop` (except maintainer release PRs from `develop` to `main`).
- [ ] The change stays focused, with relevant documentation updated if needed.
- [ ] Tests cover behavior changes where applicable, or the validation section explains why not.
- [ ] Existing API contracts are preserved, or all changes and their iOS impact are documented above.
- [ ] No secrets or private data are included.
