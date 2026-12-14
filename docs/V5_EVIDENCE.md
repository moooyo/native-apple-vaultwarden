# Local-first implementation evidence

**2026-12-14 · Development only.** Implementation `189f2f7`, based on `05f2734`. SwiftPM, live and unsigned build checks refer to this implementation; scale measurements and simulator boards are development snapshots, not a release-candidate rerun. The [design](ARCHITECTURE_V5.md) and [delivery plan](V5_DELIVERY.md) remain the acceptance contract. Tests used disposable stores, generated data, test doubles and a throwaway Vaultwarden instance. No installed vault conversion, distribution or submission was performed.

## What the checks establish

| Scope | Evidence | Limit and next owner |
| --- | --- | --- |
| G1: builds and dependency boundaries | All 17 SwiftPM test targets passed in three consecutive runs with zero recorded issues. The standard run reports 637 cases, including ten explicit skips (eight live, two scale), run separately below. The repository boundary script and unsigned macOS and iOS Simulator host and provider builds passed. The iOS QR scanner retains the existing AVFoundation Sendable capture warnings. | Engineering: repeat from the intended clean release revision. Static assertions and simulator builds do not verify signed entitlements. |
| G2: retention and recovery | R1 retained sign-out and file reopen, R2 equal subjects on distinct servers, stale removal assessments and stale session rejection in `V5AccountTests`. The delivery barrier holds the remote lane while checking local read-after-write for an item and text Send. `V5CommandAttemptTests` covers overlapping claims, stale callbacks, restart and deletion after a possible create. A macOS child exits via `_exit` after a claimed create and during a second uncommitted transaction. Reopen must recover the first claim without retaining any of the second transaction. | Storage: still missing the complete interruption matrix, low-storage tests and an installed-store activation/rollback drill. No blanket exactly-once claim. |
| G2: projection coverage | R3/R4 in `AutoFillV3CoreTests` and `V5ProjectionJournalTests` exercise rejected publications, unchanged-pull repair, incomplete prefix, pruning, compaction and reopen. A successful pull does not certify OS publication. | Platform: test real disabled/re-enabled providers, interrupted OS calls and multi-account cold launch on signed devices. |
| G2: publication and transfer | R5 in `R5SendPublicationAndRecoveryTests` and `R5SendWorkspaceViewModelTests` covers offline, ambiguous and rejected effects, exact ciphertext reconciliation, deferred revocation and sharing eligibility. R6 in `V5TransferR6Tests` checks 200 records, one host batch on import and at most two including final sync, plus resume and export tests. | Transfer: host batch counts are not OS call counts. At this baseline files required connectivity. See the subsequent file recovery evidence below. The share path still materializes the final export payload. |
| G3: server compatibility | Eight live tests passed in 12.336 seconds, including a confirmed Send link and an empty server list after revocation, against a disposable `vaultwarden/server:latest` container through the integration runner. PBKDF2 and Argon2id, personal CRUD, folders, Sends, SignalR, conflicts, attachments, device approval, authenticator and account changes are exercised by those tests. | Protocol: the image tag is mutable. Pin a release for qualification. Two OpenVault instances are not an independent client. No independent Bitwarden client matrix or live CA, mTLS, header and split-endpoint matrix. |
| G4: scale | See the measurements below. The scheduler tests cover admission, cancellation, resource limits, account fairness and lock priority. | Performance: measure unlock, rendering, cold launch, writer and worker wait, memory and pressure on reference devices. No physical iPhone latency or provider footprint result. |
| G5: interface | A stationary development snapshot passed MacReview (13 boards, 26 images), iPhone Simulator (7 tests, one optional gallery skipped), and iPad Simulator (5 tests, one optional gallery skipped). Both simulator suites had zero failures. The three catalogs have 126 new keys with Simplified Chinese translations; this is a catalog check, not a translation quality review. | Product: fixture checks do not exercise the signed provider, real biometrics, device lock, OS scheduling, VoiceOver or the complete localization matrix. Later editor conflict and projection status refinements require dedicated UI coverage. |
| G6: signing and distribution | Not run. | Release owner: signed host/provider verification, supported distribution channels, archives and any explicitly approved notarization/submission. |

## Mac Release measurements

Apple M5 Pro, arm64, macOS 27.3. The deterministic R7 fixture has 20,000 rows, five warm-ups and 100 measured queries per class. These are storage reads of page one, limit 50, not UI latencies. The oracle checks ordered IDs and hit counts. Two preliminary runs during compilation exceeded the proposed 10 ms budget for `银行` (11.31 and 12.76 ms P95). The isolated SwiftPM Release run below passed the four reference queries. Short common ASCII terms still use a bounded scan, not CJK postings.

| Query | Hits | Materialized | Cold ms | Warm median ms | Warm P95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| `生产` | 1 | 1 | 0.21 | 0.03 | 0.04 |
| `生产线` | 1 | 1 | 0.20 | 0.03 | 0.04 |
| `银行` | 2,000 | 50 | 8.97 | 1.46 | 1.50 |
| `银行卡` | 2,000 | 50 | 1.26 | 0.86 | 0.89 |

The opt-in scale run rebuilt the encrypted search indexes at each tier and measured `银行` with the same warm-up and sample counts. The 100k tier is a stress result, not a supported latency guarantee. Sizes are the database file after close, not resident memory.

| Rows | Insert ms | Rebuild ms | Warm P95 ms | Bytes |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 4.76 | 1.81 | 0.06 | 339,968 |
| 1,000 | 43.49 | 21.04 | 0.24 | 2,093,056 |
| 10,000 | 1,050.25 | 474.32 | 1.15 | 24,068,096 |
| 20,000 | 1,291.76 | 717.77 | 2.40 | 53,219,328 |
| 100,000 | 6,557.14 | 3,993.97 | 58.10 | 255,234,048 |

**Account interference.** A imports 10,000 logins, builds the index and syncs with a mock server. B repeatedly reads a one-result warm page. Before caching the most recent page's ID bindings, B's P95 rose from 0.038 to 14.446 ms (1,491 concurrent samples). The first optimized run measured 0.029 to 0.140 ms (1,997 samples). Two consecutive repeats measured 0.028 to 0.131 ms (1,918 samples) and 0.029 to 0.127 ms (1,980 samples). Both stayed within the 10 ms absolute interference threshold. Keep one host writer for now. This workload does not establish acceptable cold-page, filtered-page or concurrent unlock latency.

## Reproduction

Use a disposable checkout with Xcode selected. The original run used iOS 27.2 simulators (iPhone 18 Pro and iPad mini A20 Pro). Run one performance command at a time. The integration command requires an approved disposable server host and the UI command requires matching phone and tablet simulators. Set `OPENVAULT_IPHONE_SIM_ID` and `OPENVAULT_IPAD_SIM_ID` for the local devices. The Xcode project is generated with the repository's existing XcodeGen instructions.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
env -u OPENVAULT_INTEGRATION_URL swift test --disable-automatic-resolution
./Scripts/verify-security-boundaries.sh
swift test -c release --disable-automatic-resolution --filter 'Phase6SearchR7Tests|Phase2SQLCipherFTS5Tests|coreSearchRelevanceCJKMetacharactersAndFolderSync'
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --filter 'v5IndexScaleTiers|v5AccountInterference|r7TwentyThousandEntriesBenchmarkAndOracle'
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --filter v5AccountInterference
env -u OPENVAULT_INTEGRATION_URL ./Scripts/test-integration.sh --ssh-host test-env --port 18357
./Scripts/test-ui-regression.sh
xcodebuild -project OpenVault.xcodeproj -scheme OpenVault -configuration Debug -destination 'platform=macOS' -onlyUsePackageVersionsFromResolvedFile CODE_SIGNING_ALLOWED=NO build
xcodebuild -project OpenVault.xcodeproj -scheme OpenVault-iOS -configuration Debug -destination 'generic/platform=iOS Simulator' -onlyUsePackageVersionsFromResolvedFile CODE_SIGNING_ALLOWED=NO build
```

## Remaining implementation boundaries

- Profile selection uses the endpoint tuple. There is no user-confirmed relocation of a retained binding or scoped live connectivity check before activation. The two Keychain slots bound unused staging; they do not provide an operation history.
- The UI uses stable local IDs. Wire-keyed tables and outbox rows are still remapped at acknowledgement. The single-command path has a 40 ms join window; local confirmation does not imply a successful network effect. Unresolved effects may require review. The implementation does not provide general server idempotency.
- Explicit account removal is conservative: resolve pending work before removal. There is no force-discard of unreviewed work. The schema update is additive, not a separately verified cutover of an existing installed vault.
- Search has a separate rebuildable index generation, not the full external projection journal. The current UI does not provide a complete degraded browsing overlay during rebuild. Some business operations remain on the container rather than dedicated account services.
- Imports rely on the user reselecting the same source. After cancellation already committed rows remain. Checkpoints are not an undo log. Bitwarden JSON, encrypted JSON and CSV have import and export paths; browser CSV, Apple Passwords CSV, 1PUX and credential exchange JSON are import-only. KDBX is not implemented.

**Release decision: not qualified.** These checks cover specific development paths. Every missing mandatory gate above remains open.

## File recovery follow-up — 2026-12-14

Implementation `8121f25` supersedes the online-only limitation of the initial development baseline. A local receipt means that encrypted bytes and the job were accepted, not that server publication succeeded. Manual recovery is available from Sync Status; it is not a byte-range resume protocol.

- Two complete SwiftPM runs passed across 17 targets (655 reported tests, including eight live and two scale skips). The eight live cases ran separately and passed in 11.570 seconds. The opt-in scale tiers were not rerun for this change. Both unsigned platform builds and repository boundary checks passed. The 23 targeted tests passed in eight consecutive runs after explicit SQLCipher teardown was added to the upload fixture. One earlier targeted test process had exited abnormally during late database cleanup despite passing assertions.
- `FileUploadRecoveryViewModelTests`: exercise redacted list recovery, account switching, active action gates, reprompt forwarding, cross-scene updates, local-only status feedback and removal counts. The 23 new UI keys have English and Simplified Chinese translations. The development snapshot passed MacReview (13 boards), iPhone (7 cases, one optional skip) and iPad (5 cases, one optional skip). Later cross-scene refresh changes were verified by the ViewModel suite and both builds, not by a dedicated device UI test.
- `FileUploadStoreTests`: reject duplicate claims, invalid transitions and stale unlock generations. A macOS child process exits in the middle of local finalization. Reopening must retain the in-flight job, its bytes and its unverified Send marker.
- `FileUploadRecoveryTests`: restore a multi-chunk attachment after sign-out, database reopen and removal of the original source. Check account isolation, incomplete staging cleanup, an injected second-chunk write failure, missing bytes, a protected offline parent, denied reprompt, direct file Send continuation, revoked destinations, ambiguous reservation and upload replies, and a deliberately different downloaded ciphertext. Count reservation and upload requests; verify no automatic DELETE or duplicate POST.
- The disposable Vaultwarden suite additionally runs the host attachment path against the real server, downloads and compares the original bytes, and confirms the upload journal is empty. The fault matrix uses a controlled transport, not production data.
- Remaining limits: the server API used here cannot establish a lost file Send upload acknowledgement from its listing. A remote reservation may remain after local discard. Interrupted Azure reservations without a new signed URL require review. Signed-device background execution, storage pressure and large-file footprint still require qualification. None of these checks closes the other release gates.

```sh
swift test --disable-automatic-resolution --filter 'FileUpload|AttachmentEndToEndTests|sendsGeneratorHistorySSHAndBackgroundLifecycle'
```
