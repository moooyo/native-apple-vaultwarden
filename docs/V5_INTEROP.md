# v5 interoperability matrix

**Development observations, 2026-12-15.** These results use synthetic accounts in disposable loopback-only Vaultwarden containers and the macOS SwiftPM [live tests](../Tests/VaultCoreTests/LiveVaultwardenIntegrationTests.swift). They describe specific operations on the convergence development branch, not a minimum supported server version. The two server runs were taken during implementation, not against identical committed release candidates. A differing result is not by itself a diagnosis of the server or client.

| Operation and direction | Vaultwarden 1.37.5 | Vaultwarden 1.34.3 | Scope |
| --- | --- | --- | --- |
| PBKDF2 registration, sign-in, item and folder writes, text Send and reads | Pass | Pass | Host → server → host; revision shortcut, local keys, export and relock |
| Argon2id sign-in, local write and read, relocation | Pass | Pass | Two loopback names for the same instance; not a two-server TLS test |
| SignalR notification and pull | Pass | Pass | Second OpenVault client → server → first OpenVault client |
| Concurrent edits and review | Pass | Pass | Two OpenVault clients; use-server and keep-copy actions |
| Attachment creation, upload, sync, download and delete | Pass | Pass | One host round trip; not a general upload protocol guarantee |
| Login with Device | Pass | **Fail: HTTP 404** | Requester and approver are both OpenVault; not qualified on 1.34.3 |
| Authenticator enrollment, challenge and disable | Pass | Pass | Disposable accounts only |
| Master password change and KDF upgrade scenario | Pass | **Fail: HTTP 422** | The combined scenario failed; the individual failing operation was not isolated |

The first 1.34.3 run completed 6/8 in 10.950 s. A subsequent version-discovery run identified 1.37.5 but failed during a concurrent export API change before tests started. The explicit 1.37.5 run completed 8/8 in 13.468 s. A repeat after introducing read-only handling for unknown item/login content passed 8/8 in 12.504 s. Keep both negative results; do not add an unverified fallback or mark all older releases compatible.

The [consistency-hardening runs](V5_EVIDENCE.md#consistency-hardening--2026-12-15) repeat the 1.37.5 scenarios. They do not change the historical 1.34.3 results or establish independent-client compatibility.

## Scope freshness qualification

The [second-edition R23 rule](V5_BUSINESS_SEMANTICS.md#r23-shortcut-eligibility-before-reading) asks a different question from endpoint interoperability: can an unchanged account revision prove that a particular remote inventory has not changed? The existing shortcut and CRUD tests do not qualify this property. The [constant-marker probe](V5_EVIDENCE.md#second-edition-review--2026-12-15) used a stub only.

| Scope and required independent changes | 1.37.5 marker coverage | 1.34.3 marker coverage | Proposed default |
| --- | --- | --- | --- |
| Items and folders: create, edit, move, rename, lifecycle and removal | Unverified | Unverified | Enumerate |
| Sends: create, edit, access change, expiry and removal | Unverified | Unverified | Enumerate |
| Memberships, collections and policies: grant, modification and withdrawal | Unverified | Unverified | Read current applicable authority |
| Attachments and file Sends: metadata changes and removal | Unverified | Unverified | Enumerate metadata; verify binary effects separately |

For each proposed exception record server family/build, endpoint, operation, actor and client version, date, base completeness, marker semantics and independent inventory comparison. Exercise missed hints, changes within one timestamp granularity interval, simultaneous writes and unchanged controls. A contradiction disqualifies that scope from shortcut reuse. No age allowance or real-server capability is granted by this table; do not infer one from another version or operation.

## Reproduction

Use an authorized disposable fixture only. The [runner](../Scripts/test-integration.sh) defaults to a fixed tag, prints the disposable server binary version, and cleans up the container and tunnel on exit. Run the two versions separately. An externally supplied URL bypasses the disposable fixture, so unset it explicitly.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
env -u OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION=1 ./Scripts/test-integration.sh --ssh-host test-env --port 18361 --image docker.io/vaultwarden/server:1.37.5
env -u OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION=1 ./Scripts/test-integration.sh --ssh-host test-env --port 18359 --image docker.io/vaultwarden/server:1.34.3
```

## Qualification still required

**G3 is open.** No row above is independent-client interoperability. Repeat with a pinned independent client and a pinned server on the same candidate. For each direction create, read, edit an unrelated field, read again, and compare semantic fields inside the fixture. Record pass, fail or blocked separately by direction, operating system, client build and server version. Include organization membership and revocation, per-item keys, passkey extensions, attachments, Sends, import/export formats and unknown-field preservation. Do not enable lossy updates for an unsupported shape. Split endpoints, custom roots, pins, headers and mutual TLS require an isolated approved network fixture. Local doubles and the loopback alias check cannot close these rows.

**G5 and G6 are separate.** No signed provider, physical device, distribution archive, notarization or external submission is implied. See the [release gates](V5_DELIVERY.md#7-release-evidence-and-commands).
