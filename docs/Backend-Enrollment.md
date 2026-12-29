# Backend enrollment

Backend enrollment associates a locally paired Pwnagotchi with the PwnagotchLink
backend for Premium features. **Local pairing and backend enrollment are separate.**
Local status, handshakes and configuration use the plugin API; notifications and
Live Activities additionally use the hosted backend.

## Why the PwnagotchLink backend is needed

The hosted PwnagotchLink backend, part of [pwnagotch.link](https://pwnagotch.link),
is **required for Premium notifications and Live Activities**. The plugin's
local HTTP/SSE connection to the iPhone cannot deliver remote notifications or
keep a Live Activity updated when the app is not actively receiving that stream.

After enrollment, the Pwnagotchi sends capture events and Live Activity state or
heartbeats to the backend over the Internet. The backend checks the association
and Premium entitlement, then sends notifications and Live Activity updates
through Apple's push service (APNs). The iOS app registers the required push
tokens separately; notification delivery also depends on the user's permission
and successful token registration.

Enrollment establishes the authenticated association that lets the backend
route those updates to the paired iPhone. It requires an active Premium
subscription. Enrollment alone does not grant notification permission or finish
all push-token registration steps.

The backend is not a proxy for ordinary local controls: status, handshake
browsing, configuration and device commands still use the local plugin API.
Without backend access, those local features remain available when the iPhone
can reach the Pwnagotchi, but backend-powered notifications and Live Activity
updates are unavailable.

## Participants and prerequisites

- **iOS app:** already locally paired, with an active Premium entitlement.
- **Plugin:** reachable through its authenticated local HTTP API, with Internet
  access and `local_mode = false`.
- **Backend:** the same environment for both participants: preproduction for
  TestFlight/PREPROD builds, production for the normal production app.

`BACKEND_BASE_URL` selects the plugin's outgoing backend destination. It does not
change its local address or `/plugins/pwnagotchlink/` routes.

## Initial enrollment sequence

This diagram describes the current successful interactive path observed in the
current implementation. Error paths, retries and preference synchronization are
summarized below rather than expanded into every message.

```mermaid
sequenceDiagram
    autonumber
    participant App as iOS app
    participant Pi as Pwnagotchi plugin (local API)
    participant API as Hosted backend API

    Note over App,Pi: Local pairing already established
    App->>Pi: GET /plugins/pwnagotchlink/status (signed)
    Pi-->>App: Device status and backend token presence
    App->>API: GET /healthz
    App->>Pi: GET /plugins/pwnagotchlink/backend/check (signed)
    Pi->>API: GET /healthz
    Pi-->>App: Backend reachability result

    App->>API: POST /subscription/verify (signed StoreKit transaction, device_id, client_id)
    API-->>App: enrollment_grant and client_access_token
    Note over App,Pi: Connection checks are refreshed before reservation
    App->>API: POST /register (device metadata, client_id, enrollment_grant)
    API-->>App: temp_code and optional expires_at
    App->>Pi: POST /plugins/pwnagotchlink/register (code, local signature and CSRF)
    Pi->>Pi: Load or persist enrollment key and sign pairing proof
    Pi->>API: POST /register-get-token (code, device_id, public key, pairing proof)
    API-->>Pi: Backend device token
    Pi->>Pi: Persist backend token separately from local pairing token
    Pi->>API: GET /hello (backend Bearer token)
    API-->>Pi: Token validation result
    Pi-->>App: ok, registered, hello_ok
    App->>App: Store client_access_token

    App->>Pi: GET /plugins/pwnagotchlink/backend/test (signed)
    Pi->>API: GET /hello (backend Bearer token)
    Pi-->>App: Backend token validation result
    App->>Pi: GET /plugins/pwnagotchlink/status (signed)
    Pi-->>App: has_backend_token = true
    Note over App,API: Fetch association/preferences, then handle notification choice
```

## Credentials have different roles

| Credential | Purpose |
|---|---|
| Local pairing token | Signs iPhone requests to the plugin; not the backend device token |
| Enrollment grant | Authorizes the backend enrollment reservation after subscription verification |
| Temporary enrollment code | Relays the reservation from the app to the plugin |
| Plugin enrollment key | Signs enrollment proof, bound to the code, device and currently paired client; retained for reenrollment |
| Backend device token | Authorizes the plugin's outgoing backend requests |
| Client access token | Authorizes the iOS app's backend requests |

Never include real values, private keys or StoreKit transactions in issues, logs,
examples or pull requests. The enrollment private key stays on the Pwnagotchi.

## Completion and notifications

A token being stored does not alone mean the full setup is complete. The iOS app
tests the plugin's backend access, confirms status and retrieves the backend
association/preferences. The user then chooses whether to enable notifications.
Local completion is recorded after the API test and notification choice.

Notification enrollment is a separate step: iOS permission, the system's APNs
registration callback and backend acknowledgement are required. Live Activity
token synchronization also follows its own lifecycle. Neither is represented as
part of the temporary-code exchange above.

## Failure and recovery

- Local pairing remains separate from backend setup; backend failure does not
  imply that local pairing must be replaced.
- Local mode blocks outgoing backend enrollment; network reachability alone does
  not prove that the backend token is valid.
- The plugin can store its token before a subsequent /hello check fails. Treat
  partial progress explicitly instead of assuming enrollment is all-or-nothing.
- The shared iOS recovery coordinator retries incomplete work and checks existing
  tokens before reenrollment when necessary. Temporary failures must not erase a
  valid token. Invalid-token/device-not-found responses can require reenrollment;
  pairing, ownership and entitlement failures require their own handling.
- Existing enrollment identity keys are preserved during backend token recovery.
- Recovery after relaunch or network return is supported; force-quitting the app
  does not guarantee background execution.

See [CONTRIBUTING.md](../CONTRIBUTING.md) and
[local API compatibility](API-Compatibility.md) before changing any contract.

## Source references

- Plugin: `_handle_register_temp_code`, `_backend_enrollment_proof`,
  `_handle_backend_diagnostic` in `pwnagotchlink.py`.

This page documents source behavior, not a new live integration test.
