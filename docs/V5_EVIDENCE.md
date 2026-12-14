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

- Normal sign-in selects a profile by endpoint tuple. Explicit relocation uses a provisional login and a read-only sync before activation. It requires an unlocked source and the same protected user key, so a signed-out account or even a legitimate rewrap needs separate recovery. There is no generic live probe for every settings edit, historical configuration browser or multi-account bulk move.
- Schema 11 extends stable local IDs to working rows and queued commands. Remotely discovered records may use their existing wire ID as an implicit local key. No automatic conversion of a previously remapped development store is provided. The single-command path has a 40 ms join window; local confirmation does not imply a successful network effect. Unresolved effects may require review. The implementation does not provide general server idempotency.
- Explicit account removal is conservative: resolve pending work before removal. There is no force-discard of unreviewed work. The schema 11 development boundary is not a separately verified cutover of an existing installed vault.
- Search uses a separate derived generation and source revision rather than the full external projection journal. The foreground vault list can browse direct pages during recovery. Full-text search is deferred, not approximated; operations that require indexed results still use the strict API. Some business operations remain on the container rather than dedicated account services.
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

## Per-account server relocation — 2026-12-14

Implementation `1d64a75` adds an explicit Settings flow for a server that has already moved. It is not server-to-server data transfer. Normal sign-in at an unrelated address still allocates a separate binding.

- Twelve Core tests cover a retained offline create, no old headers on the candidate, single-use approval, stale session and retry rejection, split endpoint changes and reset, shared profiles and 2FA, unrelated keys, existing destination bindings, stale backups, blocked work, Keychain staging failure, SQL rollback, reopen and retry. Recovery tests reconstruct the interrupted marker, inactive slot and retired inbox on disk; they do not simulate a physical power failure or a hardware Keychain outage.
- Six ViewModel tests cover fresh settings, confirmation, unsupported services, immutable 2FA routes, expiry, cancellation, late previews and localization. All 34 added catalog keys have English and Simplified Chinese values. A development snapshot passed MacReview (13 boards, 26 images), iPhone Simulator (7 tests, one optional skip) and iPad Simulator (5 tests, one optional skip). These are general regressions, not a dedicated relocation UI or signed-device test. Final form and network-state refinements were checked by tests and both unsigned app/provider builds.
- One initial full run exceeded the R6 two-generation snapshot budget during concurrent builds. A scheduled retry now retains the original lease and defers when import or sync is busy. A deterministic test holds the sync lane while a retry wakes. The unchanged 200-item R6 budget and three subsequent full SwiftPM runs passed (17 targets, 673 reported tests per run including eight live and two scale skips). Static repository boundaries passed. Scale benchmarks were not rerun.
- All eight disposable Vaultwarden tests passed separately in 13.035 seconds. With the flag below, the Argon2id account signs in again through a different loopback name for the same instance, syncs and reads the original item under the same local ID. This is not evidence for two independent deployments, proxy/TLS changes, independent clients or full attachment byte availability. Inventory coverage compares IDs, ownership and selected revisions, not every encrypted field or file body. The user must trust the reviewed addresses before login. Release gates remain open.

```sh
swift test --disable-automatic-resolution --filter 'ServerRelocation|V5TransferR6Tests|V5AccountTests|Phase2AccountSessionFSMTests|Phase5Homelab'
env -u OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION=1 ./Scripts/test-integration.sh --ssh-host test-env --port 18357
```

## Search recovery — 2026-12-14

Implementation `da6e626` keeps the main vault schema at 10. Only the disposable user-key-encrypted search database moves to schema 5. The foreground list can browse the authoritative vault without waiting for the index writer. Browse uses most-recently-modified order, not the requested name or type order. Nonblank text searches are explicitly deferred. No recovery operation changes a password, clears a command or requires a network request.

- Three consecutive final SwiftPM runs passed across 17 targets, each reporting 692 cases including eight live and two opt-in scale skips. One earlier full run failed the relocation rollback fixture's old-lease assertion: a single-save delivery could change the preview before the injected SQL failure. The fixture now stages an import, cancels its scheduled retry and requires an eligible pending command; the rollback assertions are unchanged. All 24 targeted Core recovery and relocation cases passed before the final three runs.
- Six ViewModel tests exercise deferred vs empty results, auto-reload, retry and bounded status polling, filtering, pagination, account and lock fences. All 13 added UI catalog keys have English and Simplified Chinese values with matching placeholders. A development snapshot passed MacReview (13 boards, 26 images), iPhone Simulator (7 cases, one optional skip) and iPad Simulator (5 cases, one optional skip). These are general UI regressions, not fault injection on signed devices. Subsequent folder pagination, timeout handling and empty-state refinements were checked with the ViewModel suite and/or final unsigned macOS and iOS builds. Static repository boundaries passed. The eight disposable Vaultwarden cases passed separately in 12.909 seconds. No release qualification is implied.
- `SearchRecoveryTests` uses a held writer gate, a blocked cache path, a corrupt encrypted cache, missing FTS and CJK data, an injected second-batch SQL failure and a malformed source name. It verifies restart on cursor changes, 521 equal-date collection members across bounded pages, stable offline input, a missed deletion notification, locked and suspended sessions, eight concurrent readers sharing one pass, and a second account with an overlapping item ID. A broken source item is not silently repaired or discarded.
- Recovery reads bound the number of encrypted item payloads fetched and summaries decrypted. Aggregate counts can still scan the account, and the reconciler keeps per-ID hashes and folder metadata in memory. These are not constant-memory or constant-time guarantees. Progress counts rows examined, not elapsed time. A continuously changing vault may require another attempt after three invalidated passes.
- The derived database clears its coverage stamp on partial writes. A macOS child exits inside the finalization transaction after committing two batches. On reopen both batches remain, but the interrupted stamp does not. The test rejects a mismatched expected count before successfully finalizing. This tests process termination, not hardware power loss. Row and posting counts are not proof against arbitrary same-count corruption.
- The two-account workload now calls `interactiveSummaries` and checks readiness and IDs, not just the strict query API. While A imported, indexed and synced 10k rows, B's warm one-item read initially measured 0.241 to 6.914 ms P95 (1,983 concurrent samples). Publishing per-account revision numbers only after the outer SQL commit avoided queueing those checks behind unrelated writes. Repeats measured 0.555 to 0.405 ms (6,292 samples during other builds) and 0.031 to 0.177 ms (2,592 samples). This does not measure cold-page or unlock latency.
- With the Release scale flag, the five `银行` storage tiers (100, 1k, 10k, 20k and 100k rows) measured 0.05 / 0.22 / 1.27 / 2.21 / 75.28 ms P95. Rebuilding the indexes from existing summaries took 2.42 / 51.59 / 433.74 / 755.87 / 5663.36 ms. This excludes source decryption; the 100k case is stress characterization, not a supported target.
- The 20k Release R7 storage oracle with 100 warm samples measured P95 of 0.06 / 0.06 / 2.19 / 1.48 ms for `生产`, `生产线`, `银行`, `银行卡` respectively. The common two-character ASCII scan `se` took 13.93 ms P95. These are storage timings on the development Mac, not device UI latencies.

```sh
swift test --disable-automatic-resolution --filter 'SearchRecovery|interruptedMaterialization|V5ProjectionJournalTests'
swift test -c release --disable-automatic-resolution --test-product VaultStorageTests --filter 'Phase6SearchR7Tests|Phase2SQLCipherFTS5Tests'
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultStorageTests --filter v5IndexScaleTiers
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter v5AccountInterference
```

## Permanent local entity IDs — 2026-12-14

Implementation `45358bc` changes the main SQLCipher schema to 11. An immutable account/kind binding replaces the three alias tables. Items, folders, cached text Sends and their commands keep their working keys. File Send upload jobs have their own UUID; the first Send record uses the server reservation ID. The mapping is not an idempotency key or proof that the server retained a file.

- On synthetic stores, `StableEntityBindingTests` verifies namespace collisions, rejection of wire command targets, successor rebasing across reopen, a macOS child exiting during acknowledgement, and a failed schema 11 upgrade that leaves the version, legacy binding and pending command intact. If any prior remap exists, upgrade stops. Do not deploy over a previously remapped store. An explicitly scoped conversion is separate work, not tested or authorized by the development results here.
- Full pulls and single-item push tests verify local folder references, blind indexes, attachments and suggestion publication. Duplicate creation echoes remain unresolved until a clean unique match. Simulations compare local pages directly to local rows and compare the translated inventory to the server. Attachment recovery covers offline parents, uncertain replies and late leases. Send tests check that clear/refetch, later edits and revocation preserve the same local target.
- Three consecutive final SwiftPM runs passed across 17 targets, each with 703 reported cases including eight live and two scale skips. An earlier run during concurrent builds exceeded the existing 15 ms budget for the 2,200-item FTS benchmark. The unchanged benchmark and nine storage/attempt tests passed together on three isolated repeats. The Release two-account workload passed with 10,000 imported rows and 2,504 concurrent samples (B warm-page P95 0.030 ms alone, 0.157 ms under load). The separate five-tier search benchmark was not rerun.
- The final disposable Vaultwarden run passed all eight cases in 14.956 seconds, including distinct local and wire IDs, two client instances, relocation via loopback alias, conflict resolution and attachment round trips. This is not an independent third-party client matrix. Unsigned macOS and iOS app/provider builds and static repository boundaries passed. No UI was changed; the separate screenshot suite and physical device checks were not run. Release gates remain open.

```sh
swift test --disable-automatic-resolution --filter 'StableEntityBindingTests|V5CommandAttemptTests|OutboxAndIdentityTests|Phase2IncrementalSyncAndOutboxTests|V5AccountTests|R5Send|AttachmentEndToEndTests|FileUploadRecoveryTests'
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter 'v5AccountInterference|localEntityIdentity'
env -u OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION=1 ./Scripts/test-integration.sh --ssh-host test-env --port 18357
```

## Convergence review — 2026-12-14

At `f008c62` the standard local suite passed (17 targets, 703 cases, 10 skips), as did the repository boundary checks. Three additional observations in a disposable copy exposed gaps in that coverage. The probes used [SyncTestHarness](../Tests/VaultSyncTests/SyncTestFixtures.swift), an activated writer, host-managed projections and `syncIfNeeded` with a fake transport. No live server or installed vault was involved.

| Proposed regression | Input and measured result | Assessment |
| --- | --- | --- |
| R8 | After seeding one confirmed item, decode a full-sync body with valid profile and empty sibling lists. Missing, null and empty `ciphers` each produced 1 → 0 local items, one deletion and zero decode drops. A malformed member produced 1 → 1, no deletion and one drop. | Missing and null failed the retention requirement. No remote deletion was observed. |
| R9 | Fence the writer in the sync handler before returning changed protected key material. The lease was no longer accepted, but a queued update changed from no issue to `accountKeyChanged`. | The stale response modified pending work. |
| R10 | Defer one of two independent deletes, then sync at the same fixed time. One command was due, two were flushed and none remained. | The later retry ran early. |

The probes recorded observations, not correctness assertions. Their successful exit is not a pass for these behaviors. The temporary copy was removed. All three findings remain open at this baseline; [work packages A–C](V5_CONVERGENCE.md#3-execution-order) specify permanent checks and ownership.

## Convergence implementation — 2026-12-15

Implementation `7983092`, based on `58194f8`. The [plan](V5_CONVERGENCE.md) is the decision record, not a completion certificate. This delivery keeps the main schema at 11 and the disposable search schema at 5. No existing vault was converted. Results use synthetic inputs on arm64 macOS with Xcode selected via `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer`.

### Implementation versus the plan

| Area | Evidence and remaining boundary |
| --- | --- |
| A | [Authority tests](../Tests/VaultSyncTests/V5ConvergenceAuthorityTests.swift) cover actual JSON missing/null/empty/invalid, case collisions, partial pages, dependent scopes, duplicate rejection, writer rejection and reopen. One account-wide rescan is deliberately more conservative than per-scope watermarks. A degraded pull can defer unrelated delivery until the next complete pull. |
| B | [Route tests](../Tests/VaultCoreTests/V5ConvergenceRouteTests.swift) and [attempt tests](../Tests/VaultStorageTests/V5CommandAttemptTests.swift) exercise retired contexts, a configuration replacement in the same session, background generation renewal, reactivation, rollback and process exit. The host uses immutable profile/subject plus the existing configuration version and login/unlock incarnation. A fenced callback cannot settle a new attempt. This is not an exhaustive interruption drill for every OS service or a proof that changed wrapping implies a different underlying key. |
| C–D | [Delivery scenarios](../Tests/VaultSyncTests/V5ConvergenceDeliveryTests.swift) and [writer tests](../Tests/VaultStorageTests/V5ConvergenceAttemptTests.swift) cover clock rollback, deadline equality, manual and fast delivery, restart, competition, FIFO, parent prerequisites, uncertainty, throttling and independent failures. The [host supervisor](../Sources/VaultCore/Sync/AccountSyncSupervisor.swift) coalesces queued refreshes; pull, delivery, publication and inbox results remain distinct. Retry-After is a floor for the affected command, not a negotiated server-wide rate-limit model. |
| E | **Retain serial command delivery per account.** [Capacity tests](../Tests/VaultSyncTests/V5ConvergenceCapacityTests.swift) compare widths 1/2/4 across four independent accounts, eight commands each, with exact transport inventory and empty outboxes. Separate barriers exercise cancellation and binary capacity. These are correctness experiments, not evidence for parallel writes within one account. |
| F | [Storage](../Tests/VaultStorageTests/V5ConvergenceDerivedStorageTests.swift) and [host](../Tests/VaultCoreTests/V5ConvergenceDerivedCoverageTests.swift) oracles cover dropped notifications, folder fan-out, access changes, transaction rollback, source-only changes, cold sinks, compacted markers and cross-account identity coverage. |
| G | Kind- and namespace-typed dispatch targets protect the repository and file paths. Sync pull and merge decisions are separate, and the mixed Send/transfer/tools extension was split by responsibility. [Feature tests](../Tests/VaultViewModelsTests/V5ConvergenceSyncAndCapabilityTests.swift) cover narrow doubles and multi-window outcomes. Raw strings remain in DTOs and parts of the public API. |
| H | [Transfer tests](../Tests/VaultCoreTests/V5ConvergenceTransferTests.swift) and [handoff tests](../Tests/VaultViewModelsTests/V5ConvergenceTransferViewModelTests.swift) cover stable source revision, byte and row ceilings, mid-export mutation, cancellation, low disk, lock, file ownership, interrupted staging and checkpoint receipts. The user-facing export path hands off a protected file. Import parsing still retains the bounded source and plan, and encrypted JSON must fit its whole-document cap. File unlink is not a physical erasure guarantee. |
| I–J | See [pinned server matrix](V5_INTEROP.md). Independent client, self-hosted network matrix, signed provider, physical-device measurements, accessibility qualification and channel approval are **not established**. No distribution action was taken. |

### Failures and corrections

R8 and R9 originally produced ten failing expectations. R10 initially sent two deletes when only one was due. The new assertions test the intended outcomes, not successful execution of observation probes. Duplicate Pascal/camel spelling required preserving sync scope keys before decoder normalization. Older tests assumed immediate delivery after reconnect; the test clocks now advance explicitly, with separate assertions that real claim deadlines cannot be bypassed. The first dependency-chain test also exposed a stale successor snapshot after update acknowledgement; dispatch now reloads rebased successors. Pending issue commits advance search coverage, so the crash oracle now expects two source commits and one snapshot obligation, not an unqualified revision of one. Tests that resumed an active host by reopening SQLCipher directly now exercise the host suspension and recovery protocol.

Intermediate builds failed on changed route and attempt arguments, transfer limit and model definitions, session capability wiring, and fixture labels. A red test indexed a queue after a failed count expectation; the prerequisite is now required before indexing. Other intermediate failures involved folder search fixtures and transfer fixtures signing in while offline. The final runs below supersede those intermediate checks; the negative server matrix is not superseded.

A loaded full-suite run observed the 40 ms acceptance window ending with an attempt still in flight and a delayed create acknowledgement changing the baseline of a recent-use-only test. The fixtures now wait for the network gate or finish a full sync before measuring those specific transitions. A separate full run failed when trash immediately followed a still-unconfirmed creation. The writer now preserves immutable create bytes and coalesces only unsent successors, including visibility changes. A deterministic storage regression covers the sequence without relying on request timing.

### Resource observations

- Release R7, 20k summary fixture, 100 warm samples per query, first page of 50, ordered results checked: `生产` 0.05 ms, `生产线` 0.06 ms, `银行` 2.23 ms, `银行卡` 1.54 ms P95. `se` took 28.41 ms via bounded scan. The 100k stress tier took 58.12 ms for `银行`. These are index workloads, not device unlock times.
- A 10k import plus sync and a second account's interactive reads initially took 60 s with 5,260 concurrent samples. Replacing repeated whole-account SSH inventory reads with primary-key probes reduced the run to 30 s, 2,714 samples, P95 0.029 ms alone and 0.219 ms under load. These are development observations, not controlled thermal or device tests.
- Initial H9 at 200/10k/20k records: 4/157/313 pages, 64 rows maximum, export durations 0.008/2.869/11.035 s, cancellation 38.6 ms. The final implementation uses the stable primary key for bounded pages and the transactional folder/source revision instead of a full folder scan at every page. H9 samples the whole test process's cumulative peak RSS including data generation, import, caches and index work. Its instrumented page and flush buffers are not a substitute for physical-device memory evidence.

The revised H9 run passed with 0.67 ms cancellation latency after the third page started and no leftover staged files. Timings below exclude fixture import. The higher process peaks include the preceding fixture imports and do not show constant end-to-end memory.

| Items | Pages | Max rows | Peak tracked buffer bytes | File bytes | Cumulative process peak RSS (bytes) | Export time (s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 200 | 4 | 64 | 89,767 | 21,259 | 70,860,800 | 0.007 |
| 10,000 | 157 | 64 | 136,026 | 1,134,019 | 175,079,424 | 0.362 |
| 20,000 | 313 | 64 | 136,023 | 2,269,579 | 249,626,624 | 0.629 |

### Convergence reproduction

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
env -u OPENVAULT_INTEGRATION_URL -u OPENVAULT_SCALE -u OPENVAULT_TEST_RELOCATION swift test --disable-automatic-resolution
swift test --disable-automatic-resolution --filter V5Convergence
./Scripts/verify-security-boundaries.sh
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultStorageTests --filter 'v5IndexScaleTiers|r7TwentyThousandEntriesBenchmarkAndOracle'
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter v5AccountInterference
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter scaleExportResidencyAndCancellationBenchmark
./Scripts/test-ui-regression.sh
```

Use the unsigned builds in [Reproduction](#reproduction) and only the authorized disposable environments in the [server matrix](V5_INTEROP.md#reproduction). Do not mix builds into qualification timings. Development runs used separate temporary DerivedData directories and some overlapped other checks.

### Checked development results and decision

- `7983092`: three consecutive standard runs, each 17 test products and 759 reported cases, 11 opt-in skips and zero recorded issues. The 55-case convergence filter passed with its H9 scale case skipped; the three final full runs additionally include the claimed-create visibility regression. The eight live and three scale skips were exercised separately during development. Final Vaultwarden 1.37.5 run: 8/8 in 13.962 s. The two 1.34.3 failures in the matrix remain outside the verified scope.
- Static boundary script, shell syntax and whitespace checks passed. Both unsigned host builds succeeded and included their AutoFill `.appex`. Existing AVFoundation Sendable warnings remain in the iOS scanner. Interface regression: Mac offscreen checks with 13 boards and 26 images, iPhone 7 cases including one optional skip, iPad 5 including one optional skip, no failures. The 45 added English and Simplified Chinese strings have matching format arguments. Builds, interface and scale runs were development snapshots before the final queue correction, not a signed release-candidate rerun.
- **Release decision: not qualified.** Engineering must still complete the broader interruption and device budget matrix. Protocol owners need independent-client and network evidence. Platform owners need real lifecycle, accessibility and signed-provider checks. Release owners need separately authorized channel artifacts and recovery drills. Do not infer release approval from this merge.

## Post-convergence review — 2026-12-15

Review baseline `b1d7f3d`. The local standard run reported 759 cases in 17 test products, 11 opt-in skips and no issues. The static boundary script passed. Additional offline observations used a disposable source copy, the pinned local SQLCipher dependency, synthetic data, controlled transport callbacks and status doubles. No production vault, live server or platform submission was involved. The probes were removed; R11–R15 below are proposed permanent regressions, **not** passing assertions in the repository.

| ID | Experiment | Observed result |
| --- | --- | --- |
| R11 | Enqueue a newer encrypted update inside the first update handler, then acknowledge the original and flush again. | First flush confirmed one. The newer local value survived but remained `inFlight`, the next flush sent zero, and even a future wake plan was idle. Reopening reported conflict. |
| R12 | Restore the item while trash is claimed, then return a successful simulated trash response and pull a server listing showing trash. | The item was locally active, both commands disappeared, the original acknowledgement could not commit and the next pull left zero active and one trashed. Archive reversal was not separately exercised. |
| R13 | Seed five active records, directly delete A without notifying search, optionally run an unrelated patch for B, then read and settle. | Without B the index detected lag and returned four. With B it reported ready and returned five including A, while the source held four. The delayed patch used an internal entry point; UI frequency is unknown. |
| R14 | Return a clean pull, then fail the pending-work read or the projection-health read separately. | Both cases set an error but reported fully synchronized with no attention needed. The healthy control reported success without an error. This tested the view model, not a screenshot. |
| R15 | Supply a valid personal item and sibling scopes except Sends, with an eligible local update. | Three pulls produced zero attempts. This is a documented conservative policy with a progress cost, not evidence of data loss or a claim about typical server responses. |

The first temporary sync harness exited with signal 11 after printing observations. After replacing detached teardown with awaited cleanup, three repetitions exited normally; a separate transport-level reversal run also reproduced R12. This is not a confirmed product crash. See the [K–Q consistency plan](V5_CONSISTENCY.md) for the required behavior and verification boundaries. G2 remains open.

## Consistency hardening — 2026-12-15

Development baseline `dd9b9ab`. The preceding review remains a historical record. The [K–Q contract](V5_CONSISTENCY.md) is tested against disposable SQLCipher databases, synthetic encrypted inputs, local test servers, controlled responses and explicit clock boundaries. There is no new schema or automatic conversion of installed data. No experiment used an installed vault.

### Implementation and controls

- **K/L, sync and storage:** The original R11, R12 and R15 traces failed before their fixes. Tests now enter the real dispatch loop, not just the unclaimed storage CAS. The visibility model records decisions separately from server application and request order. Withhold the reply on either side of a reversal, verify no blind replay, review the exact head, then confirm the inverse. Also exercise archive, edits during PUT, deletion during confirmation, rejection and cancellation, folder rename, text Send mutations, receipt references, deadlines and retired permits. A child exits inside or after the receipt transaction. Reopening must show the old head under review plus a fresh successor, or only the rebased successor, respectively.
- **M, search:** R13 reproduced the stale five-item result with a delayed unrelated patch. The writer journal has its own target and three cursor keys for applied revision, materialization identity and derived revision. The delta planner rejects a missing prefix, mismatched store, or structural marker. The rebuild compares an ordered, length-delimited membership digest and count. The tests cover the 64/65 boundary, rollback, recent-use gaps, same-ID pruning and process death between stores. These are recovery proofs, not two-database atomic commits.
- **N, host and UI:** Four original status tests produced nine failures. Permanent tests exercise six independent observation failures after clean, partial and not-yet-run pulls, concurrent windows, overlapping completions, bounded freshness retries, stale values, read-only recovery and English/Simplified Chinese presentation. A real host sample is rechecked across queue, attempt, rescan and lease transitions. The status tests verify presentation and announcement decisions, not physical VoiceOver behavior.
- **O/P, command admission:** A partial pull grants only positive evidence for the current command and permit. R15 omits Sends for three pulls, verifies one personal PUT, no dependent attempt, no direct bypass after reopen, then one Send revocation on recovery. Malformed items, paging, missing key, unknown fields, missing parent or item, stale configuration and insufficient collection rights are denial controls. An absent item is not authority to delete. The global shortcut remains invalid after incomplete observations. Organization changes require conservative evidence; not every partial inventory can make progress. File jobs stay on the separate staged-upload and verification path.

### Corrections during integration

- Freezing every retry initially broke offline cancellation. The replacement path now requires a known non-effect and preserves the deadline and count under a fresh command identity. Multi-step Send revocation also reduces the unattempted tail before checking whether its predecessor can be retired. An earlier attempt to normalize every deferred update violated a pre-existing FIFO test and was removed.
- The old dirty-inventory HTTP 400 fixture expected direct dispatch without evidence. It now asserts zero writes first and obtains a clean item before checking the actual HTTP conflict. R10 and interrupted-delivery fixtures now present positive remote targets. Folder tests separate a blocked local delete from an authoritative omission that must preserve protected references. A bootstrap attempt to persist a rescan marker before its account existed produced foreign-key failures and stalled a transport barrier; the run was stopped and the marker now requires the account.
- A route-only Swift test process once exited with signal 11 after reporting its assertion pass. The test now awaits suspension before deleting its isolated store; three isolated reruns exited normally. Several intermediate builds saw unfinished access modifiers, search finalization signatures, test DTOs and Send helpers. The first UI run failed during iOS compilation, not during an interaction. A standalone `swift build --build-tests -c release` prebuild also failed to resolve compatible test modules; the measurements below use `swift test -c release` instead.
- Additional integration controls exposed timing assumptions: a local save's bounded return is not an offline transport receipt. The inverse, Send cancellation and server-move fixtures now wait on the real delivery gate before inspecting known non-effects. This did not extend the production save window. The Send tests also compare wire revision precision rather than sub-millisecond `Date` values. New search controls were corrected to encrypt the replacement fields with the right key context and compare rank order with a fresh rebuild rather than assume local-ID order.

### Reproduction and scope

Use the environment and full-suite command in [convergence reproduction](#convergence-reproduction). The following filters are in addition to the three standard runs. Run the resource commands sequentially, without simulator tests or concurrent builds. The command-cost fixture samples 500 single-item transactions, measures time to enter the writer transaction and time to return from acceptance, then drains with synthetic receipts and no network. Entry time includes actor scheduling and transaction setup; it is not bare SQLite lock time or an end-to-end UI save. The search edit control counts certified deltas separately from full passes. The export measurement's process high-water mark includes fixture preparation.

```sh
swift test --disable-automatic-resolution --filter V5Consistency
swift test --disable-automatic-resolution --filter 'V5Consistency|V5Convergence|V5CommandAttemptTests|Phase2IncrementalSyncAndOutboxTests|SearchRecoveryTests|DeterministicSimulationTests'
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultStorageTests --filter commandCost
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultStorageTests --filter 'v5IndexScaleTiers|r7TwentyThousandEntriesBenchmarkAndOracle' --no-parallel
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter r6Import200BrowserCSVLoginsAggregatedPublicationBudget
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter v5AccountInterference
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter scaleExportResidencyAndCancellationBenchmark
```

### Checked development results

- **Candidate `b0db8bd`**, arm64 macOS 27.3, Xcode 27.2 (27B52), Apple Swift 6.4.2. Three consecutive standard runs each reported 801 cases in 135 suites from 17 products, 12 opt-in skips and zero issues (789 non-skipped). Per-product counts and the skipped set matched across runs. `V5Consistency` selected 42 cases in four products, including one opt-in cost measurement. The combined filter selected 125 cases, two opt-in skips, zero issues. The combined run preceded the last ancestor-retention and fixture timing changes; the full runs include them.
- Both unsigned Debug hosts built with the embedded AutoFill provider. Each bundle contained both executables and the credential-provider extension point in the built property list. `otool -L` showed no private framework paths on the four executables and three split debug libraries. A symbol check of both providers and their split debug libraries found no host `VaultCore` or `VaultContainer` implementation symbols. Static boundary checks, script syntax, whitespace, local links, and all 34 added EN/zh-Hans string pairs and format placeholders passed. The initial simulator build still reported the existing AVFoundation Sendable warnings. A successful UI run captured 13 Mac review boards (26 PNGs) and passed iPhone (7 reported, 1 optional skip) and iPad (5 reported, 1 optional skip) with zero failures. The runner exported 49 images in total. UI work overlapped integration, before the final storage adjustments and extra status retry freshness check. It is not a signed-device, entitlement, physical keyboard or VoiceOver qualification.
- Disposable Vaultwarden 1.37.5 passed 8/8 on `b0db8bd` in 13.113 seconds, following two 8/8 development runs in 15.537 and 15.090 seconds. These are internal synthetic-client tests with relocation enabled. No distribution or external submission. The negative 1.34.3 results in the earlier [interoperability record](V5_INTEROP.md) still apply.

### Resource measurements

The initial combined Release filter ran the cost, search and tier fixtures concurrently; its 20k common two-character ASCII P95 was 30.56 ms. The first two-account run overlapped R6 and recorded 0.032 → 0.178 ms over 2,802 loaded reads. These preliminary figures are not isolated measurements. The reruns below separate those tasks; R7 and the tier sweep use `--no-parallel`. The standard suite skips four scale cases and eight live cases; these were exercised separately, without enabling scale work in the standard run.

- **Acceptance and drain:** 500 synthetic writes. Writer entry P95 0.004 ms, local acceptance P95 0.364 ms, claim and mock receipt drain 166.575 ms. There is no equivalent pinned UI latency comparison here.
- **Search:** 20k entries, 100 warm samples, first 50. R7 rare short / long and common short / long P95: 0.04 / 0.03 / 2.70 / 1.82 ms. The common two-character ASCII scan still took 13.51 ms P95. P95 for the common short CJK query at 100 / 1k / 10k / 20k / 100k: 0.06 / 0.20 / 1.22 / 2.42 / 47.52 ms. The 100k tier is stress-only. Ordered results and bounded page materialization passed, not a universal latency claim.
- **Transfer:** R6's 200 distinct inputs and publication bounds passed. Account A imported, indexed and synchronized 10k items while B made 2,998 interactive reads over 34 s; B P95 0.090 → 0.250 ms, below the absolute 10 ms interference trigger. This does not measure unlock contention. For 200 / 10k / 20k rows the CSV exports took 0.007 / 0.324 / 0.612 s, at most 64 rows and 136,020 tracked buffered bytes. Temporary output: 21259 / 1134019 / 2269579 bytes; cumulative process peak RSS: 72482816 / 192020480 / 267026432 bytes. Cancellation on the 20k JSON fixture took 0.74 ms and left the staging directory empty.

The encrypted index files at 100 / 1k / 10k / 20k / 100k were 339,968 / 2,093,056 / 24,068,096 / 53,219,328 / 255,234,048 bytes. Rebuilding their search indexes took 1.82 / 21.35 / 353.38 / 752.37 / 4,231.96 ms. The mixed query P95s were 0.10 / 0.40 / 3.56 ms; rare and common single-character CJK were 0.08 / 3.37 ms; missing bigram and missing long token were 0.04 / 0.03 ms. The two-character ASCII workload evaluated 20,000 candidates while materializing only 50 summaries. **Its 13.51 ms warm P95 missed the 10 ms target** even in isolation. Keep the broader search budget open; the 100k stress result is not a supported-device claim.

### Qualification decision

**Not release qualified.** The G1–G6 evidence is incomplete. The checks above are development evidence, not a claim of exactly-once execution or a full state-space proof. Engineering still owns low-disk, sustained resource pressure, hardware lifecycle, pinned stalled-save baselines and remaining cancellation/fault combinations. The reference iPhone search budget, signed provider footprint, OS publication and independent client round trips require separate qualification. Protocol owners must verify access changes and server-specific behavior with independent clients. Accessibility owners still need real assistive-technology sessions. Release owners must verify signed artifacts, entitlements and distribution separately. No existing gate or threshold was waived.

## Business semantics review — 2026-12-15

**Observed on `0fe8668`, not implementation evidence for R–Y.** The standard run reported 801 tests in 17 products, 12 opt-in skips and no issues. The repository static boundary script passed. An isolated source copy with the local SQLCipher dependency, synthetic accounts, mock transport and deterministic barriers produced 17 observations across seven host and two view-model test methods. Both final runs produced the same observations. The probes printed outcomes rather than asserting product correctness and were removed. No production account, live interoperability, new Release timing or physical device was involved.

| Proposed ID | Experiment | Observation and limit |
| --- | --- | --- |
| R16 | Edit a protected offline text Send, keeping the existing protection versus specifying it again. | Local protection was reported in both cases. Only the explicit replacement retained the setting in the queued creation and mock confirmation. Both reported publication. This is not a test of a live recipient. |
| R17 | After a confirmed create, edit offline, optionally trash or archive, then reconnect without a competing edit. | Edit alone flushed once and drained. Both combined cases flushed zero across two full syncs, left two commands and an update conflict, and did not hide the remote item. |
| R18 | Delete B remotely with or without a pending edit of A. Force a full pull, poll again, then list offline. | Both polls skipped with no pending commands or rescan. Only the pending-A case still listed B as published. A separate online list read is a different path. |
| R19 | Advance the remote folder revision while a rename is pending; review each choice. | Keep Local Copy returned to the same conflict with one folder and zero writes. Use Server left the local name visible with an idle command scheduler until another pull. No other operation family was proven by this probe. |
| R20 | Hold a retry after a prior success and failure. Separately complete a newer request with failure before an older success. | The paused retry reported busy and up to date. Older success restored green alongside an error; the newer failure had already cleared busy. The overlap was injected at the view model, not demonstrated through every production entry point. |
| R21 | Exercise five due scheduler decisions for an uncertain folder create without a matching echo, with jitter disabled. | Ten mock service calls, five proposed delays of two seconds, one effect attempt and work still due. No duplicate creation. This measures decisions, not hours of battery use. |
| R22 | Import the same 1,000 synthetic items offline at batch sizes 64, 65 and 250. | All accepted. Full search passes / deltas: 0/16, 15/1 and 4/0. Full coordination may reuse existing hashes; these counts are not full decryptions or elapsed-time measurements. |

[Business semantics and recovery closure](V5_BUSINESS_SEMANTICS.md) defines the proposed fixes, permanent controls and qualification requirements. R16 blocks affected publication. Previous results remain scoped to their tested revisions; G1–G6 are not closed by this review.

## Second-edition review — 2026-12-15

**Observations at `476d5fc`, not passing implementation tests.** In a disposable source copy, two targeted Swift test methods ran twice with identical observations, using synthetic data, the local SQLCipher dependency, the existing stub service and a status double. The probes recorded results rather than asserting the desired behavior and were removed. No repository runtime changes, full-suite rerun, live server, signed device or new performance measurements were part of this review.

| Proposed ID | Experiment | Observation and limit |
| --- | --- | --- |
| R23 | After a clean pull, the stub removed a Send independently without changing the account revision. Its list was empty and the host had zero queued commands. Compare ordinary and forced refresh. | Ordinary refresh skipped, retained the cached object and reported no rescan. Forced refresh removed it. This establishes a client dependency, **not** the behavior of any real server version. |
| R24 | Start a scene without a verified pull, provide healthy local observations and emit the same outcome shape as a successful single-item push. | The scene changed from unverified to fully synchronized and advanced the successful-pull time. This exercised the view model, not an end-to-end SignalR connection. |

The [second edition](V5_BUSINESS_SEMANTICS.md) assigns R23 to T and R24 to V. A passing transport request, a matching account revision and a healthy local sample answer different questions. No additional server capability is certified by these observations.

## Storage decision — 2026-12-15

**Baseline `5b1688a`, macOS, SwiftPM, synthetic SQLCipher files.** [Decision](V5_STORAGE_DECISION.md): reserve host 12 and retain search 5. The application still uses 11/5. The [fixture](../Tests/VaultStorageTests/V5StorageGateFixture.swift) adds candidate relations to fresh test files only. Most files deliberately keep version 11 to exercise the current writer on reopen. Only the separate staging experiment writes version 12. This is not a migration implementation.

| Experiment | Observed result and boundary |
| --- | --- |
| Unmodified host 11 | Different lifecycle states encoded to the same ancestor. Consuming an attempted command removed its attempt; a missing account revision and an empty queue yielded no delivery wakeup after reopen. |
| Intent and ownership | Keep, Replace and Clear, predecessor and four fact states survived working-row deletion and reopen. Wrong account, missing or dual owner, wrong version, protected input changes and malformed coverage were rejected. Exact revision text, including adjacent sub-millisecond tokens, survived three reopens. No production codec is implied. |
| Application and recovery | A stale Send generation could not commit. A rolled-back complete listing retained the omitted sibling and debt. Successful application removed the missing sibling while preserving a pending edit; eviction invalidated proof without erasing that edit or base. The test has one required scope. |
| Verification | The earliest eligible query used `verification_due`. A server floor prevented early reservation. Two callers obtained one reservation; duplicate or superseded settlements failed. With supplied zero-jitter deadlines and periodic reopens, seven virtual days charged eight command and 32 scope rounds, no effect attempts. This tests persistence, not the production scheduler or call counts. |
| Resolution | Nested rollback preserved the original conflict. A lost response and retry produced one local folder copy and one create. Retrying after confirmation did not recreate work; after pruning, stale input was rejected. A separate 65-expired-row run deleted 64, 1 and 0 over successive turns with reopen, retaining the unexpired row and another account's expired row. |
| Lifecycle | Writer fencing, unlock, session removal, reauthentication and route replacement rejected stale permits without consuming inputs. Database relocation rollback and commit covered a reused profile ID, explicit scoped invalidation and a surviving sibling. Authorized-store deletion cascades were checked separately. No destination network login or Keychain cutover. |
| Nine macOS child exits | Two inventory commits (before/after), three final verification boundaries (before reservation commit, reserved, settled), two copy commits (before/after) and two staging DDL commits (before/after). Staging reopened with integrity `ok` and either 11/no candidate tables or 12/all four. The current writer rejected 12. The distinct source remained at 11 with its pending input. No pointer switch or data conversion. |

**Negative results.** An early Send fixture used the remote merge API to simulate a local edit and failed four checks. Using actual local acceptance fixed the setup without dropping checks. An intermediate Swift Testing macro expansion failed to compile; extracting the isolated transaction result fixed it.

**Revision fidelity remains open.** Two initial standard runs each failed the three post-reconnect checks in [R5](../Tests/VaultCoreTests/R5SendPublicationAndRecoveryTests.swift); a nine-test Send filter passed. A later core run failed three [concurrent Send revision checks](../Tests/VaultCoreTests/V5ConsistencySendTests.swift). A temporary diagnostic first used the wrong summary property; after correction, controlling only the mock text Send creation time reproduced all six failures together. With wire time `2026-12-15T01:01:01.005Z`, R5 flushed zero and retained `deleteConflict` despite the elapsed retry floor. With `.003Z` both methods passed. On this host repeated fractional ISO-8601 parsing and formatting changed `.005Z` to `.004Z` to `.003Z`; `.003Z` stayed fixed. Of 1,000 millisecond inputs in that second, 104 changed between the first and second round trips. Original random timestamps were not captured; the control demonstrates a reproducible failure mode, not the cause of every historical failure. All temporary diagnostics and mock overrides were removed. Do not loosen revision matching or infer a fix from a passing random run.

**Reproduction.** Unset `OPENVAULT_SCALE`, `OPENVAULT_INTEGRATION_URL` and `OPENVAULT_TEST_RELOCATION`. Use `swift test --disable-automatic-resolution --test-product VaultStorageTests --filter V5StorageGate` for the [storage](../Tests/VaultStorageTests/V5StorageGateTests.swift) and [lifecycle](../Tests/VaultStorageTests/V5StorageGateLifecycleTests.swift) cases. For the joint run use `swift test --disable-automatic-resolution --filter 'V5StorageGate|V5ConsistencySearchJournal|V5ConsistencySearchCoverage|V5ConsistencyCommand|V5ConvergenceAttempt|V5CommandAttempt|V5ConvergenceRoute|ServerRelocationTests|V5AccountTests|VaultStorageLifecycleTests|StableEntityBindingTests|FileUploadStoreTests'`. Omit the filter for the standard run.

Baseline storage reported 72 tests with two opt-in skips. Final candidate: 16 tests in two suites, no skips or issues. Joint: 76 reported, one opt-in skip, no issues. The entire storage product passed both normally and with `--no-parallel` (88 reported, two opt-in skips each). The static repository boundary check passed.

**Standard regression was not consistently green.** The final two runs each reported 817 tests across 17 products, including 12 opt-in test skips. The first passed; the second failed only R5 at lines 465–467 (three assertions). The production sources, package definition and core test product were unchanged from the baseline. The new tests belong only to the storage product. This qualifies the isolated representation, not the existing Send path. No live service, installed store, scale benchmark, app build, signed device or release gate was exercised by this decision.

## Revision fidelity and storage review — 2026-12-15

**Baseline `888a0ee`, revision fix `b7eb7b4`.** The [revised decision](V5_STORAGE_DECISION.md#review-of-the-decision-at-888a0ee) retains the host 12 target and search 5. No migration, installed-store inspection or real account was involved. Host 11 can already store exact wire times. Its original producer and comparison paths could not reliably preserve them.

### Fixed-wire checks

- On the original implementation four selected methods recorded **11 issues**: six in the two existing Send scenarios, one at the first failed millisecond round trip, two collapsed fractional revisions and two lost account-marker values. The [mock](../Tests/VaultCoreTests/VaultCoreTestSupport.swift) supplies a deterministic creation time only for those two Send scenarios. Both original post-reconnect and concurrent-edit assertions remain in place.
- After the fix all four passed. The [precision suite](../Tests/VaultSyncTests/RevisionFidelityTests.swift) covers every millisecond in one second, a second conversion through Unix time, adjacent seven-digit revisions, equivalent offsets, padded zeros, an end-of-second fraction, folder encoding, integer markers and scalar/wrapped ISO markers. These are client observations, not proof of any server's revision coverage.
- The [cipher test](../Tests/VaultSyncTests/V5ConsistencyTests.swift) verifies adjacent wire revisions through acceptance, acknowledgement, successor rebase, SQLCipher reopen and the encoded next request. The [Send tests](../Tests/VaultCoreTests/V5ConsistencySendTests.swift) check a seven-digit acknowledgement in the cache and successor across reopen. The [browse test](../Tests/VaultStorageTests/RevisionOrderingTests.swift) compares mixed widths and offsets across one-row pages, including a tie. Raw tokens are not used as lexical sort keys.
- Historical drift is not inverted or silently corrected. No widening of the comparison window, automatic conflict dismissal or backfill. The expression used to order fallback host reads may require a sort outside the existing raw-text index. Large-store latency was not measured here.

### Candidate challenges

The [storage experiments](../Tests/VaultStorageTests/V5StorageGateTests.swift) exercised the existing writer and the test-only DDL. A folder acknowledgement that needs to advance its next frozen command failed and rolled back both command and working state. **This negative test is intentional:** the candidate cannot be activated with the current writer. A separate dispatch generation and a positive protected-successor test remain mandatory.

The first three review methods recorded eight issues across two methods, including follow-on failures after a live draft lost its envelope and a reservation was made empty. Replacing a scope row erased its outstanding checks. The [revised fixture](../Tests/VaultStorageTests/V5StorageGateFixture.swift) rejects those operations, preserves scope work on in-place reinvalidation and rejects edits to a consumed receipt. A retry at expiry now fails even before pruning. A full reservation uniqueness index then displaced the due index in the query plan. Restricting uniqueness to non-null reservations restored the original due-index check. The final candidate and ordering selection passed 19/19, including the original nine macOS process-exit cases. These tests are not a production migration, automatic scheduler or full resolution implementation.

### Regression and builds

Use `swift test --disable-automatic-resolution` with scale, integration and relocation opt-ins unset. Select `--filter 'RevisionFidelityTests|RevisionOrderingTests|V5ConsistencyTests|V5ConsistencySendTests|R5SendPublicationAndRecoveryTests|ServerRelocationTests|V5StorageGate'` for the joint paths. During development 58 selected methods passed before the last two candidate tests were added. Both final standard runs reported 824 methods across 17 products and 139 suites each, 812 executed, the same 12 opt-in skips and no issues. Release passed 17/17 across three products with `-c release --filter 'Phase2SQLCipherFTS5Tests|RevisionFidelityTests|RevisionOrderingTests|revisionFidelityAcrossCipherReceiptAndReopen|publishedSendOfflineModificationAndRevocationAreTruthful|vaultContainerConcurrentUpdateSendWhileInFlight|sendUpdateDuringInFlightPutPreservesLatestAndDrainsFIFO'`. Static repository boundaries passed. Unsigned Debug builds succeeded for macOS and the generic iOS Simulator. No live interoperability, UI, physical device, distribution or scale qualification is claimed.

## Host revision ordering scale — 2026-12-15

**Question.** Does lossless revision ordering make the [direct fallback](../Sources/VaultCore/Core/SearchRecovery.swift) expensive while the derived search index is unavailable? Measure [host reads](../Sources/VaultCore/Storage/DirectBrowseStore.swift), not search schema 5, decryption, UI rendering or unlock. The R7 warm text-search budget is not an acceptance threshold for this path.

**Method.** Production sources at `c8c1e63`, Apple M5 Pro (Mac17,12, 48 GiB), macOS 27.3, Swift 6.4.2, Release, SQLCipher. Run the [opt-in test](../Tests/VaultStorageTests/RevisionOrderScaleTests.swift) alone with `OPENVAULT_SCALE=1 swift test --disable-automatic-resolution -c release --test-product VaultStorageTests --no-parallel --filter RevisionOrderScaleTests`. No live account, installed database or application migration is involved.

- Fresh encrypted host files, one account, active login rows with synthetic encoded names and same-size placeholder payloads, 250 rows per write. Each tier permutes revision rank by `(row * 7919 + 17) % size`. Four rows share each instant. Mixed wire dates use six or seven digits and one `+01:00` offset per 64 rows; the 20k control uses fixed-width UTC milliseconds. The oracle orders integer ticks descending then ID ascending, independently of the product comparator.
- Each page includes lease and revision checks, query fingerprint, exact count, 50 rows and at most one lookahead. Check total, restart state, ordered IDs and cursor presence outside timing. Use the first page's actual cursor for page two. For depth 90%, reuse its account, fingerprint and revision with the oracle's preceding boundary; this is one keyset read, **not** a SQL offset or elapsed time to scroll all prior pages.
- Report one first read after connection reopen separately from five warm-ups and 100 measured reads per class (nearest-rank P50/P95). Reopen excludes connection setup and does not flush the OS file cache. Each class runs serially on the isolated writer, without competing reads or writes. Plans and statement counters describe the page SELECT, not its separate count.
- **Current** runs the application path. **Indexed** runs the same path after creating an active-only expression index on account, normalized revision descending and ID ascending in the disposable file. **Seek** adds an inclusive revision bound while retaining strict exclusion of the last returned tuple. **Raw** orders by timestamp text and is timed only for the fixed-width control. Raw and seek are test-only SQL equivalents for the unfiltered active workload, not separate application builds.

### Isolated page results

Milliseconds, P50 / P95. Reopen is one first-page observation in ms. All tiers use mixed data unless labeled UTC. The second page of the 100-row tier is the final page. 100k is a stress case, not a support promise.

| Rows | Path | Reopen | First 50 | Next 50 | At 90% |
| --- | --- | ---: | ---: | ---: | ---: |
| 100 | current | 0.775 | 0.152 / 0.161 | 0.211 / 0.217 | — |
| 100 | indexed | 0.231 | 0.059 / 0.061 | 0.064 / 0.066 | — |
| 1,000 | current | 1.836 | 0.802 / 0.836 | 1.396 / 1.436 | 1.291 / 1.332 |
| 1,000 | indexed | 0.417 | 0.070 / 0.076 | 0.076 / 0.080 | 0.075 / 0.080 |
| 10,000 | current | 49.952 | 47.886 / 49.994 | 52.207 / 55.009 | 16.351 / 17.061 |
| 10,000 | indexed | 1.069 | 0.193 / 0.203 | 0.206 / 0.217 | 0.205 / 0.219 |
| 20,000 UTC | current | 104.490 | 92.791 / 100.255 | 104.562 / 118.269 | 30.452 / 31.760 |
| 20,000 UTC | indexed | 1.780 | 0.325 / 0.340 | 0.328 / 0.354 | 0.352 / 0.367 |
| 20,000 UTC | raw | — | 0.404 / 0.429 | 0.392 / 0.426 | 0.390 / 0.415 |
| 20,000 UTC | seek | — | — | 0.346 / 0.357 | 0.338 / 0.362 |
| 20,000 | current | 102.428 | 98.247 / 120.039 | 106.612 / 115.159 | 34.208 / 35.554 |
| 20,000 | indexed | 1.750 | 0.348 / 0.372 | 0.343 / 0.356 | 0.340 / 0.357 |
| 20,000 | seek | — | — | 0.336 / 0.378 | 0.342 / 0.369 |
| 100,000 | current | 558.787 | 492.739 / 536.122 | 553.437 / 622.226 | 181.562 / 235.456 |
| 100,000 | indexed | 7.527 | 6.868 / 7.439 | 6.699 / 7.201 | 6.819 / 7.091 |
| 100,000 | seek | — | — | 6.519 / 6.946 | 6.797 / 7.139 |

The 43 distributions cover 4,300 timed page reads plus warm-ups. On mixed input, raw text displaced 41 of the first 50 positions at 100 rows and all 50 positions at every larger tier. This is a positional comparison, not the number of missing members. The raw timing is meaningful only for the fixed-width UTC control.

| Mixed rows | Index build (ms) | Logical database growth (bytes) |
| ---: | ---: | ---: |
| 100 | 0.39 | 12,288 |
| 1,000 | 1.33 | 61,440 |
| 10,000 | 17.63 | 569,344 |
| 20,000 | 35.60 | 1,130,496 |
| 100,000 | 204.35 | 5,701,632 |

Growth is the change in `page_count × page_size`, not peak disk use or WAL size. Each build time is one observation with the original scope index retained. It does not measure write amplification.

### Consecutive pages

A separate `--filter revisionOrderScroll` run followed actual cursors from the first page to exhaustion in a new 20k mixed file. Both paths returned all 400 pages of 50 in exact order, no duplicates, omissions or pagination restarts. The sum covers database calls only; these are distributions across different page positions, not repeated reads of a single page. The count-only probe used five warm-ups and 100 measurements before each traversal.

| Path | Sum of reads (ms) | Page P50 (ms) | Page P95 (ms) | Separate count P95 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Current | 29,532.99 | 72.940 | 119.193 | 0.432 |
| Indexed | 245.08 | 0.597 | 0.724 | 0.291 |

The second index build took 37.87 ms and again added 1,130,496 logical bytes. Do not subtract independently sampled percentiles. The indexed traversal is slower per page than repeatedly reading the same few pages; report both.

### Why the difference matters

The current page SELECT used `idx_cipher_scope` to constrain the account and lifecycle, then `USE TEMP B-TREE FOR ORDER BY`. At 20k mixed rows, the first page took 202,749 SQLite VM steps; page two took 262,565. At 100k the corresponding counts were 1,002,749 and 1,302,584. A 50-row result limit did not bound the work. The fixed-width 20k UTC control still regressed from 0.429 ms raw to 100.255 ms current first-page P95. Offset parsing alone cannot explain the cost.

With the candidate index the page SELECT reported zero sorts and 1,132 / 1,266 / 1,276 VM steps at first / second / 90% for both mixed tiers. The existing cursor predicate already produced an index range search. The explicit seek variant did not consistently improve P95. The separate exact total is still evaluated on every read; do not interpret bounded page SELECT steps as constant cost for the whole operation.

**Decision and limits.** Require indexed ordering in the [host 12 design](V5_STORAGE_DECISION.md#revision-identity-is-not-a-deadline). This is a local active-only experiment, not a production index, multi-device qualification or evidence about normal indexed text search. Both scale methods passed separately in Release. With opt-ins unset, the standard suite reported 826 tests across 17 products (812 executed, 14 skipped including these two, no issues). Static repository boundaries passed. No runtime or installed schema changed.

## Host ordering index trade-offs — 2026-12-15

**Scope.** Baseline `16392fa`, Apple M5 Pro (48 GiB), macOS 27.3, Swift 6.4.2, Release, synthetic SQLCipher files. [Tests](../Tests/VaultStorageTests/RevisionOrderCostTests.swift) use the [same active login distribution](#host-revision-ordering-scale--2026-12-15) and application writer. No production schema changes. Here **stored** means SQLite `TEXT GENERATED ALWAYS AS (revision_order(revision_date)) STORED NOT NULL` plus an index, not an application-maintained column or a trigger. **Expression** stores the same key only in an index. Neither replaces the raw revision used for dispatch.

**Reproduce.** Unset integration and relocation opt-ins. Run `OPENVAULT_SCALE=1 swift test --disable-automatic-resolution -c release --test-product VaultStorageTests --no-parallel --filter RevisionOrderCostTests` alone. For individual measurements filter `revisionOrderTradeoffs`, `revisionOrderConsolidated` or `revisionOrderScopes`. The first two rotate baseline → expression → stored, expression → stored → baseline, then stored → baseline → expression, at each scale. Every cell below is the median of three runs on separate fresh files, not a pooled percentile. Compare each candidate with its own run group's current schema 11 baseline. The 100k tier is stress only.

- **Seed:** sum of storage calls inserting batches of 250 rows with indexes already present. No network, field encryption, transport, presentation or row construction in timing. File size is logical page count times page size after seeding, not WAL peak. Row size and page packing affect the result.
- **Read:** first and 90%-deep pages of 50 after reopen, five warm-ups then 100 measurements per class and run. Same count, lease, revision, cursor and lookahead. Expression uses the host method; the stored test query substitutes the column in both cursor and ordering. Compare every page against integer ticks and ID, and require an indexed deep plan without a temporary sort. Baseline latencies are [measured separately](#isolated-page-results), not repeated in this matrix.
- **Write:** 500 distinct existing-item edits with an expected-revision check, transactional outbox acceptance and two synthetic blind entries, then 500 favorite changes and 250 archive/restore pairs (two commits per pair). Append 1,000 new items in four transactions with import receipts, queued creates and blind entries. These are storage workloads, not end-to-end saves or full imports. P50/P95 include commits and automatic checkpoints; no write samples were discarded. Append and seed are totals, not four-sample tail claims.
- **Writes** in the second table count SQLite page-cache writes per workload (`SQLITE_DBSTATUS_CACHE_WRITE`), not filesystem bytes, checkpoint copies or flash wear. **REINDEX** and **stored refresh** are individual maintenance operations after the append, so 21k or 101k items. Refresh rewrites the revision input to itself with the index present; raw tokens do not change. The refresh measurement is not a minimum-cost migration algorithm. After maintenance, reopen and verify foreign keys, integrity, exact stored keys, row count and latest IDs.

### Additional active-only index

Both candidates retain `idx_cipher_scope` and add an active-only index on account, ordering key descending and ID ascending. The STORED column is introduced on an empty test table only.

| Rows | Layout | Seed (ms) | First / deep P95 (ms) | Save P50 / P95 (ms) | Save P95 change | Classify / hide + restore P95 (ms) | Append 1k (ms) | File (MiB) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20,000 | baseline | 305.40 | — | 0.2692 / 0.3476 | — | 0.1243 / 0.3049 | 62.27 | 18.53 |
| 20,000 | expression | 524.92 | 0.3415 / 0.3547 | 0.3200 / 0.4608 | +32.6% | 0.1510 / 0.3432 | 70.19 | 19.71 |
| 20,000 | stored | 565.81 | 0.3433 / 0.3537 | 0.3172 / 0.4348 | +25.1% | 0.1447 / 0.3344 | 68.54 | 23.63 |
| 100,000 | baseline | 2,900.81 | — | 0.2706 / 0.3703 | — | 0.1295 / 0.3136 | 63.91 | 91.84 |
| 100,000 | expression | 5,952.68 | 6.8895 / 6.9249 | 0.2904 / 0.3945 | +6.5% | 0.1230 / 0.3411 | 66.86 | 97.83 |
| 100,000 | stored | 6,208.67 | 6.3954 / 6.4489 | 0.2846 / 0.3655 | -1.3% | 0.1118 / 0.2766 | 69.00 | 117.41 |

| Rows | Layout | Seed writes | Save writes | Classification writes | Hide + restore writes | Append writes | REINDEX (ms) | Stored refresh (ms) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20,000 | baseline | 15,888 | 10,356 | 3,004 | 3,688 | 791 | — | — |
| 20,000 | expression | 27,390 | 11,845 | 3,004 | 4,194 | 828 | 42.01 | — |
| 20,000 | stored | 28,455 | 11,845 | 3,004 | 4,013 | 827 | 33.12 | 112.93 |
| 100,000 | baseline | 130,556 | 10,339 | 3,004 | 3,682 | 797 | — | — |
| 100,000 | expression | 239,279 | 11,828 | 3,004 | 4,185 | 836 | 227.85 | — |
| 100,000 | stored | 244,580 | 11,825 | 3,004 | 4,007 | 842 | 198.90 | 2,504.57 |

At 20k, the additional indexes increased median run-level save P95 by 32.6% and 25.1% respectively, above the [20% investigation threshold](V5_DELIVERY.md#target-workloads) when using the matched local control. The absolute differences were 0.1132 and 0.0872 ms. The stored 20k save P95 ranged from 0.3938 to 1.2841 ms; retain the outlier, do not infer a reliable save-speed win from a small difference in medians. Both candidates wrote 11,845 pages for the 500 saves versus 10,356 in the control. Both maintained the raw lifecycle index as well as the new chronological one. Test that cost directly rather than treating the regression as inherent to either representation.

### Consolidated lifecycle index

In the second experiment only, replace the original scope index in **fresh empty candidate files** with one index on account, deletion time, archive time, normalized order key descending and permanent ID ascending. Keep all other indexes. Both leading lifecycle values are null for active items. This is not an instruction to drop an existing index on an installed store. Run new matched controls because timing can vary between series.

| Rows | Layout | Seed (ms) | First / deep P95 (ms) | Save P50 / P95 (ms) | Save P95 change | Classify / hide + restore P95 (ms) | Append 1k (ms) | File (MiB) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20,000 | baseline | 315.93 | — | 0.2843 / 0.3643 | — | 0.1345 / 0.3181 | 66.06 | 18.53 |
| 20,000 | expression | 373.84 | 0.3417 / 0.3565 | 0.2866 / 0.3718 | +2.1% | 0.1468 / 0.3362 | 65.25 | 18.80 |
| 20,000 | stored | 385.59 | 0.3487 / 0.3514 | 0.2844 / 0.3645 | +0.1% | 0.1350 / 0.2844 | 67.27 | 22.72 |
| 100,000 | baseline | 3,034.59 | — | 0.2870 / 0.3664 | — | 0.1377 / 0.3236 | 66.28 | 91.84 |
| 100,000 | expression | 3,336.18 | 8.6675 / 8.6257 | 0.2637 / 0.3446 | -5.9% | 0.1103 / 0.2933 | 67.84 | 93.25 |
| 100,000 | stored | 3,467.06 | 8.7082 / 8.8592 | 0.2646 / 0.3397 | -7.3% | 0.1180 / 0.2584 | 67.61 | 112.83 |

| Rows | Layout | Seed writes | Save writes | Classification writes | Hide + restore writes | Append writes | REINDEX (ms) | Stored refresh (ms) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20,000 | baseline | 15,888 | 10,352 | 3,004 | 3,688 | 791 | — | — |
| 20,000 | expression | 18,098 | 10,429 | 3,004 | 3,686 | 802 | 51.34 | — |
| 20,000 | stored | 19,163 | 10,429 | 3,004 | 3,505 | 801 | 33.72 | 91.68 |
| 100,000 | baseline | 130,556 | 10,339 | 3,004 | 3,682 | 797 | — | — |
| 100,000 | expression | 142,051 | 10,429 | 3,004 | 3,687 | 801 | 248.32 | — |
| 100,000 | stored | 147,352 | 10,429 | 3,004 | 3,509 | 807 | 207.08 | 685.87 |

At 20k the consolidated designs brought saves close to their matched baseline. Run-level P95 values were 0.3643 / 0.3595 / 0.3816 ms for baseline, 0.3700 / 0.3733 / 0.3718 for expression and 0.3593 / 0.3645 / 0.3735 for stored. Neither candidate reached a 20% slowdown in any consolidated save run. Seed writes rose 13.9% and 20.6% respectively, not zero. At 100k, the consolidated index was slower for active reads than the narrower additional index, but avoided most of the write and space overhead. Treat small timing differences as local variation; the page counts and size differences are more stable. Do not extrapolate the byte ratio to other payload sizes.

**Rule changes differ from ordinary rebuilds.** A separate 1k adversarial fixture generated keys with an intentionally obsolete raw-text function and reopened with the production function. `REINDEX` alone corrected expression order. It did not refresh stored values; recomputing the input restored the expected order. Both passed integrity and reference checks after repair. Maintenance timings above measure unchanged normalization, not a live algorithm upgrade. A rule change needs exclusive admission, a versioned rebuild and verification before reads; the stored alternative also needs a row refresh. These are different operations, not times to add together by default.

### Filtered reads and equal timestamps

Separate 20k mixed fixture for each layout: 16k active, 2k archived, 2k trashed, 1k active favorites. The first four columns are the page SELECT only (51 materialized, ordered first 50 checked), without the total query or lease and cursor work. The final column is a full 90%-deep active page after making all 20k items active with the same revision. Each is one series of 100 measured reads after five warm-ups. P95 in ms. Do not pool these with the three-run results above.

| Design | Layout | Favorites | Archived | Trash | All | Deep tie |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Additional | expression | 0.1539 | 13.3025 | 12.4743 | 32.1225 | 1.2087 |
| Additional | stored | 0.1628 | 11.2126 | 11.5500 | 23.7376 | 1.2390 |
| Consolidated | expression | 0.1598 | 11.1340 | 11.6868 | 34.9337 | 1.4566 |
| Consolidated | stored | 0.1712 | 11.6156 | 12.3986 | 23.4365 | 1.2654 |

All favorite cases used the candidate index without a temporary sort. All archived, trash and all-item plans still used a temporary B-tree: the timestamp prefix of the lifecycle index is not fixed in these queries. The stored alternative reduced all-item P95 here, but the advantage did not extend to every filtered case. A separate preliminary additional-only run also favored stored on the all-item scan (23.09 vs 41.34 ms). Large tie groups preserve correctness but add work inside the tie.

**Recommendation.** Prefer the [consolidated expression design](V5_STORAGE_DECISION.md#revision-identity-is-not-a-deadline) for host 12. It has almost the same active-page latency as consolidated STORED, a smaller file and simpler rule-change recovery. At 100k the narrower additional expression index was faster on the active path (6.89 vs 8.67 ms first-page P95), at the cost of 239,279 vs 142,051 seed page writes. The consolidated expression still adds initial load work relative to baseline. No scope here establishes that every real query uses the same plan. These single-writer Mac results do not qualify end-to-end latency, cross-account interference, signed hardware, concurrent rebuilds or release readiness. No installed data, search schema, production query or runtime index was changed.

**Checks.** Both Release cost matrices passed (36 isolated files, 300 aggregate records cross-checked). The four-layout scope run passed all 20 measured distributions. Two default runs, the second after extending scope coverage to the consolidated layout, each reported 831 tests across 17 products, 814 executed and 17 opt-in skips with no issues. Both small correctness tests run by default. Static repository boundaries passed. The earlier full raw/seek scale suite was not repeated; its prior results remain separate.

## Schema 12 admission and slots — 2026-12-15

**Test-only investigation against `e976b22`.** Two independent gates from the [implementation plan](V5_SCHEMA_12.md), not a new production schema. Only new synthetic SQLCipher files in isolated test directories. No installed file, real Keychain, application selection, external effect or production migration. The running formats remain 11/5.

### Admission and WAL recovery

**Decision: separate inspection from recovery.** In the macOS admission selection, 16 methods (27 Swift Testing cases) exercised 20 child-process exits, including contention, staged-copy interruption and the four witness barriers. The exit count includes the child writers used to leave WAL frames behind. [Admission tests](../Tests/VaultStorageTests/Schema12AdmissionTests.swift) use the pinned SQLCipher framework with the host key setup and deterministic revision function. The [fixture](../Tests/VaultStorageTests/Schema12AdmissionFixture.swift) uses a small role/format marker and a pending-input table, not the final schema 12 manifest. One control also uses a real fresh host 11 database and its matching writer.

1. **Unadmitted source:** require host-private ownership and quiescence of the entire file family. A separate, pre-provisioned, nonblocking process lock is a coordination protocol, not proof that a nonparticipating writer has stopped. Reject missing, empty, symlinked, unexpected or ambiguous families, including an unresolved rollback journal. Never create on an existing-store path. Do not use a read-only SQL handle on the original for zero-write inspection.
2. **Isolated inspection:** while exclusively held, copy the encrypted main file and the WAL if present to a new private location. Do not copy the transient SHM. Check source membership, file identity, size and modification times again after copying and after inspection. Open the copy read-only, letting SQLCipher construct its own WAL index. Validate supported version, store role, identity, generation, codec, order rule, required objects, integrity and any independently trusted minimum commit. An inspection result is not authority to publish, deliver, migrate, checkpoint or select the copy.
3. **Selected-store recovery:** require separate authorization for sidecar maintenance. Without releasing ownership, recheck the source family, open the selected original without `CREATE`, check the opened file for replacement and revalidate the observed committed state before an explicit checkpoint. The experiment exercises a successful truncate checkpoint, not a requirement to truncate on every resume. On a failed or busy recovery do not admit a writer. Never promote a temporary copy. Normal resume performance and any no-copy path for an already authenticated selection are separate questions.

| Control | Observation |
| --- | --- |
| Clean WAL-mode database, ordinary read-only open | The original acquired SHM. In contrast, inspection on a private copy left the source bytes, filenames, identities, sizes and modification times unchanged. No claim about access timestamps. |
| Version in WAL only | A child committed 11 → 12 or 12 → 13 and exited without closing. The immutable negative control saw the old main-file version. Copy inspection saw the committed version, including refusal of 13 without a source checkpoint. These are marker changes in a synthetic file, not an upgrade. |
| Exit before/after commit | Flushed uncommitted frames were ignored. Committed input survived with and without the original SHM. A second interrupted transaction with spilled frames did not erase the earlier committed WAL prefix. Recovery repeated without duplicate input. |
| Exit during inspection or on either side of checkpoint | A main-only orphan never became the selected source. After restarting before or after checkpoint, the same two committed inputs and sequence were visible. OS lock ownership ended at process exit. |
| Refusals | Competing process, wrong key/role/store/generation, versions 0/5/11/13, unknown codec, order maintenance, missing table/index/column, duplicate metadata, orphan SHM, rollback journal, linked sidecar, main replacement at four barriers and WAL replacement before open. The real host 11 specimen retained its queued command and reopened with its own writer. |
| Missing WAL or last frame shortened by one byte | Both could present an internally consistent **older** checkpoint with the correct store identity and generation. Integrity alone passed. An independently supplied lower bound of commit 2 rejected observed commit 1 without mutating the source. A lower bound of 1 did not detect that loss. |

**Four witness boundaries.** A test-only atomic file records `clean:1`, then `prepared:2` before SQL, then `clean:2` after SQL commit. The process exits before preparation, after preparation, after SQL commit or after publication. With the WAL present, inspection preserved the committed prefix. Without the committed WAL, `clean:2` detected a stale checkpoint, but `prepared:2` + observed sequence 1 described **both** a legitimate pre-commit exit and a committed write whose WAL disappeared. Do not automatically cancel a prepared record, treat a lower bound as definitive proof of loss, or assume a post-commit-only marker closes the window. These are process exits, not simulated device power loss. File durability, witness identity, rollback detection and bounded overhead require a separately qualified design.

**Remaining H1 blocker:** the minimum commit is an injected test oracle, not a durable external record or a solution to cross-store atomicity. Identity and generation cannot attest the latest accepted input. Define the trusted selection/checkpoint evidence and its update ordering, including an interrupted evidence update, and require review when continuity cannot be established. A stale lower bound can miss later loss; one recorded too early can block a valid rollback. Never declare an unverified checkpoint current, regenerate missing input or delete a suspicious WAL. A failed copy, unavailable storage or ambiguous selection must preserve the original. Qualify actual OS file protection, low disk, coordinated writer exclusion, owned orphan cleanup, full manifests, iOS suspension, read pools and cutover separately. Copying a live database is not validated here.

**Fixture history:** throwing checks initially failed Swift Testing macro expansion. The test open then reported SQLite 14 with `NOFOLLOW`; canonicalizing only the trusted temporary parent via `realpath` fixed the setup. One concurrent parameter run observed a busy lock instead of the intended format refusal. The fixture now explicitly unlocks and serializes its own process-exit matrix; a dedicated two-process lock test still requires refusal. No wait, retry or weaker assertion was used to accept an unexpected outcome.

### Stable slots and business versions

**Question.** A reviewed same-entity head A must be replaced by R ahead of receipt-linked B and later C. The [current claim predicate](../Sources/VaultCore/Storage/CommandAttemptStore.swift) excludes a row if an earlier slot for that account, entity kind and local target exists. Deleting A and appending R would leave B → C → R. Merely making B wait for the appended R creates a cycle with that predicate. This is a counterexample to the proposed append algorithm, not a claim that today's UI implements that algorithm.

**Candidate shape.** The [fixture](../Tests/VaultStorageTests/Schema12SlotFixture.swift) uses separate test tables in synthetic host files. Their names are not a prescription for adding another queue to production. Map `queue_slot` to the outbox position, `business_version` to the immutable accepted intent, and `slot_attempt` to effect history. A position has one active version; this is not a one-row-per-position lifetime constraint. A version is not a preparation generation, and neither identifies a specific dispatch attempt.

| Identity | Rule |
| --- | --- |
| Account + permanent target + slot | Give a new decision at the tail a new position. Preserve the reviewed head's position for a permitted same-target substitution. A copy with a different permanent target requires a new position. |
| Business version | Never update the original envelope. Bind the new version to the reviewed predecessor and advance the active pointer under the same transaction as the decision receipt. Protect a receipt-linked version against substitution. |
| Preparation generation | Advance on a material dispatch change. Keep the original import association and do not transfer an attempt to the successor. A confirmed base must not be inferred from an optimistic working value. |
| Attempt | Match account, position, version, preparation, attempt and current permit. Preserve the floor and spent count on proven non-effect. A possible effect is not eligible for automatic replay. |

**Observed in the [slot tests](../Tests/VaultStorageTests/Schema12SlotTests.swift):** 10 methods, 15 cases and four real macOS process exits. The control used the actual schema 11 writer in the same synthetic database. An early fixture tried to import B after recording A's conflict; the existing writer correctly rejected that ordering. The corrected control claims A, accepts B and C, then records the conflict. An earlier compile error also required constructing a new row rather than assigning to an immutable revision.

- **Position:** append after deletion produced B → C → R. A reviewed same-position version change yielded R → B → C at the original three IDs. Confirming R advanced only B's preparation. B remained blocked on its parent until folder confirmation, then settled its own receipt and advanced C. A void response or a revision without the required base kept the waiting successor blocked until a verified pair arrived.
- **Fencing:** stale version, preparation, attempt, duplicate confirmation and a retired permit were rejected. The same committed decision returned the prior result. A changed target, slot or reviewed version could not reuse it. Changed tail, overlapping choice, expired offer and expired but unpruned receipt were rejected. A simulated server floor survived replacement; a claim one millisecond early failed. Uncertain work could not be replayed or replaced. Verified confirmation and reviewed local discard were separate exits.
- **Transactions:** 26 invalid SQL cases plus five uncertain-state mutations exercised constraints and explicit pre-insert conflict guards, including replacement inserts. Deferred pairing failure at outer commit rolled back revision bookkeeping. Nested savepoint rollback and sibling isolation held. Killing the child before/after replacement produced the old/new chain and matching receipt state. Killing it before confirmation commit preserved R as uncertain after explicit recovery; after commit B advanced exactly once and retained its import link. Retrying a committed result is distinct from supplying a fresh, revalidated offer to an uncommitted operation.

**Interleaving found during validation.** Testing an incomplete head response separately from a pending folder missed a failure. B retained its older revision and base while waiting for fresh evidence. After reopen, confirming its folder incorrectly released B because the old revision was non-null. The combined void/revision-only controls recorded six issues in both Release and Debug, including stale-generation failures. The candidate now persists `parentOnly` only when the writer has verified the base and the folder is the last blocker. Folder acknowledgement cannot release a generic waiting slot. Both response shapes now exercise both orders of parent confirmation and verified read, with reopen between changes. A non-null cached value is not proof of readiness.

**Scope limits.** These are relational and writer-transition experiments, not a general equivalence proof. A supplied verified base is a fixture input, not service evidence. The candidate conservatively treats an interrupted in-flight attempt as uncertain. It does not implement a production transport marker, remote matching policy, field reducer, all action/target pairs, the external review UI or the W scheduler. A retry of a committed decision is a result lookup, not authorization to change the request. Before integration, bind the full reviewed scope, proposed action and authority to that lookup. Require the typed writer to prove that any dependent successor can inherit the new predecessor; otherwise preserve it for review.

**Storage limits.** The experimental lineage lives with its slot. Define bounded superseded-input retention before admitting repeated replacements in production. The deferred FK proves a slot has its active version; it does not force a separately inserted successor to become active. Keep insertion, pointer switch, receipt and consumption inside one typed transaction and reject unattached successors in the production consistency check. Never recycle versions after receipt pruning. Explicit insert guards and negative tests are not permission for general parent deletion: a cascade alone cannot distinguish authorized consumption from loss. Validate the real schema, actual import and effect integrations, signed app lifecycle and generation fences before activation.

### Reproducing the two gates

**Candidate `fd0d4ba`** (admission `3b23061` and `95e3c1c`, slots `fd0d4ba`). On macOS, the final Release selection passed 26/26 methods across two suites, 42 expanded cases including 24 child exits. The Debug joint selection included the same 26 methods across 187 reported tests in five products; 185 executed, two opt-in workload skips, no issues. Three consecutive standard runs on unchanged test sources each reported 857 tests across 17 products and 143 suites: 840 executed, the same 17 opt-in skips and no issues. Static repository boundaries passed. No real-server, iOS device, performance or release qualification is implied.

Run in a disposable macOS checkout of the test candidate with the repository's pinned SQLCipher package. The first two commands isolate the two experiments. The Release filter selects both. These filters do **not** claim that future `V5Semantics` tests exist.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
unset OPENVAULT_SCALE OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION
swift test --disable-automatic-resolution --test-product VaultStorageTests --filter Schema12Admission
swift test --disable-automatic-resolution --test-product VaultStorageTests --filter Schema12Slot
swift test --disable-automatic-resolution -c release --test-product VaultStorageTests --no-parallel --filter Schema12
swift test --disable-automatic-resolution --filter 'DatabaseKeyProviderTests|VaultStorageLifecycleTests|V5StorageGate|Schema12|RevisionFidelityTests|RevisionOrderingTests|V5CommandAttemptTests|V5Consistency|V5Convergence|ServerRelocationTests|FileUploadStoreTests|SearchRecoveryTests'
swift test --disable-automatic-resolution
./Scripts/verify-security-boundaries.sh
```

## Continuity and commit witnesses — 2026-12-15

**Baseline `a9202f0`.** Follow-up to the [admission experiments](#admission-and-wal-recovery), not a schema switch. Test-only synthetic files on an Apple M5 Pro, macOS 27.3, Swift 6.4.2, SQLCipher 4.17.0. No installed store, real credentials, server, platform Keychain or app lifecycle. These are process-exit and file-loss experiments, not device power-loss tests.

### What can be established

A valid database identity, readable pages and a matching schema do not establish freshness. A witness can **detect a contradiction**, not recover missing rows. The [test protocol](../Tests/VaultStorageTests/Schema12ContinuityFixture.swift) assumes an exclusive owner and an independently surviving, current witness. The marker describes a store incarnation, not an account or a projection. Inside the outer SQL transaction update one tip with the data: monotonically increasing sequence, non-reused commit UUID and previous UUID. Compare the expected predecessor under the writer. Never charge a nested savepoint or each row separately. The external 512-byte record binds format, policy, store UUID, generation, phase and tip. A test-only MAC detects damage and mismatched records; it cannot prevent replay. An atomically updated SQL tip does not by itself protect against loss of the whole transaction.

| Policy | Boundary | What an interrupted run establishes |
| --- | --- | --- |
| Baseline | No external witness | No independent continuity evidence. Performance control only. |
| Lifecycle | Publish dirty before a writing session and clean at a quiescent close | Clean matching close is checkable. Dirty means review even if the WAL is intact: it cannot prove the last accepted tip. Accepting all dirty restarts would silently accept lost work. |
| Post | Commit SQL, publish and sync the exact tip, **then** expose success or any dependent effect | A matching published tip covers acknowledged work under the stated assumption. A DB exactly one step ahead with the expected parent is a candidate to finish publication, not repeat the mutation. SQL commit followed by loss before publication can be invisible. |
| Paired | Publish prepared target, commit SQL, publish clean target, then expose success or dependent effects | Prepared + exact target can finish publication. Prepared + its predecessor requires review: pre-commit exit and post-commit WAL loss have the same observation. A live writer that actually observed rollback may clear its own preparation after checking the prior state; restart cannot infer that fact. |

**Failure matrix.** The [continuity tests](../Tests/VaultStorageTests/Schema12ContinuityTests.swift) force sub-process exits at the intent boundary, after spilling uncommitted frames, after SQL commit, after the policy's publication step and after an external test observer records success. For lifecycle the publication step is deliberately a no-op until close. The observer is never an input to admission. The quiescent inspection copy reads the sequence, pending inputs and tip from the same view. For each committed case, the test also shortens the last WAL frame by one byte and separately removes the WAL. Only synthetic files are damaged.

- With intact frames, the visible input count and tip changed together. With the last committed frames lost, post and paired detected rollback after publication, including after reported success. An interrupted post-only commit before publication fell back to an apparently matching older state. A paired preparation flagged that ambiguity but also flagged an ordinary pre-commit exit. Completing a matching outstanding publication never replayed the SQL input.
- A missing, short, oversized, torn, wrong-policy, wrong-generation, wrong-store or damaged witness cannot authorize work. A stale open file descriptor must not certify another file at the selected path. A failed witness write after SQL success blocked the next transaction; it did not undo the committed database mutation. Same sequence but different tip, wrong parent or an unexplained gap is not a normal restart.
- Restoring only an earlier database was detectable with the current witness. Restoring **both** the old database and the old valid witness produced a matching pair for both per-commit policies. Neither a local MAC nor a counter under the same restore boundary proves that this is the latest history. Detecting a coordinated restore requires a further independently trusted non-rollback authority. Do not claim this property for a second local file, an ordinary Keychain value or the server revision.

**Effect barrier.** The [dispatch experiment](../Tests/VaultStorageTests/Schema12ContinuityEffectTests.swift) uses a real synthetic host 11 writer, nested attempt and unconfirmed-create marker in one outer transaction, and a file standing in for the remote effect. With the marker transaction present, recovery could see the marked creation. Losing that WAL restored a queued, unmarked create. Publishing the post witness before the effect made the mismatch detectable. The deliberate effect-before-witness control left an external effect and an apparently consistent, unmarked queue. The test never dispatched a real request. This rules out gating only the UI receipt; it does not prove end-to-end transport recovery.

**Additional controls.** A lifecycle dirty record required review while the writer was live; publishing the checked, quiescent tip after checkpoint and close detected a later database-only restore. When a second transaction committed but its publication was interrupted, loss of the entire WAL also lost a previously successful save. Both per-commit policies detected that older checkpoint, not just a missing final frame. The child matrix covers 15 policy/stage combinations, two consecutive-write interruptions and four dispatch barriers (21 process exits). The first compile needed Codable capture types for Swift Testing exit tests. No production logic changed.

### Witness write costs

[Release workload](../Tests/VaultStorageTests/Schema12ContinuityCostTests.swift): fresh encrypted files, one writer, 20k mixed items and the same test-only consolidated expression index in every arm. Reuse the [ordering benchmark](#host-ordering-index-trade-offs--2026-12-15) save and import primitives. Run 500 separate edits with outbox and two blind entries and four append transactions of 250 new rows with receipts. Verify 1,500 pending rows, 1,000 import receipts and the expected final tip on reopen. The baseline does not write a tip. All other arms update it inside each outer SQL transaction. The lifecycle arm syncs its external dirty/clean records only at the edges; those timings are separate from the edits. Edge cost is marker I/O, not the cost of closing or checkpointing a database.

Each witness publication encodes a fixed-size authenticated record, writes the existing private file, calls `fsync` and verifies file identity. Provisioning and initial seeding are outside timing. The exclusive benchmark writer caches its current tip, not a witness reload on every save. Compare opening the file on each publication with holding a descriptor for the session; the latter still verifies the path. No skipped sync or delayed publication. This is a lower-level cost trial, not a proof that the current app fences all readers or that `fsync` guarantees physical persistence on all Apple devices.

Three invocations per descriptor strategy, four rotated policy orders per invocation, 12 files per policy per strategy. In total 96 fresh files, 48,000 timed saves and 96,000 appended rows. Each value is the median of the 12 run-level measures. Save times are nearest-rank percentiles within each 500-edit run; changes are relative to each strategy's **own** median baseline P95. The threshold count compares each candidate with the matching run's baseline. No outliers removed.

**Open for each publication**

| Policy | External syncs | Save P50 / P95 / P99 (ms) | P95 change | Paired runs above +20% | 500 saves (ms) | Append 1k (ms) | Lifecycle edges (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 0 | 0.3167 / 0.4916 / 2.0640 | — | — | 204.17 | 74.24 | — |
| lifecycle | 2 | 0.3352 / 0.4913 / 2.0989 | -0.1% | 3/12 | 196.99 | 71.34 | 0.376 |
| post | 504 | 0.3756 / 0.5242 / 2.1265 | +6.6% | 5/12 | 241.31 | 71.58 | — |
| paired | 1008 | 0.4512 / 0.7142 / 2.2459 | +45.3% | 8/12 | 266.96 | 72.56 | — |

**Reuse a descriptor**

| Policy | External syncs | Save P50 / P95 / P99 (ms) | P95 change | Paired runs above +20% | 500 saves (ms) | Append 1k (ms) | Lifecycle edges (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 0 | 0.3623 / 0.6699 / 2.3499 | — | — | 250.82 | 75.61 | — |
| lifecycle | 2 | 0.3761 / 0.7043 / 2.3043 | +5.1% | 3/12 | 221.55 | 74.76 | 0.327 |
| post | 504 | 0.4068 / 0.7818 / 2.3671 | +16.7% | 5/12 | 260.81 | 76.68 | — |
| paired | 1008 | 0.4690 / 0.8363 / 2.4404 | +24.8% | 6/12 | 283.37 | 77.83 | — |

**Interpretation.** Per-run baseline P95 ranged from 0.4031 to 10.1508 ms with repeated open and 0.4586 to 8.8210 ms in the cached series. Run order and machine noise matter. An initial 12-round series before adding the path identity check measured post +40.5% and paired +43.6% versus its own baseline. Keep that observation separate, not pooled. The final post runs exceeded the +20% investigation threshold in 5/12 rounds in each strategy, versus 8/12 and 6/12 for paired. The two-phase median P95 exceeded +20% in both strategies. Do not claim descriptor reuse is faster or that post passed the performance gate. Batch totals are similar because there are four outer commits, not 1,000. No inference about flash wear, physical-device latency, real imports, UI delay or long-term contention.

**Outcome.** Prefer post for the next isolated integration experiment, conditional on an explicit publication fence, independent surviving witness and a recovery path for post-commit failures. Lifecycle alone trades normal crash availability for review. Paired detects an unresolved preparation but cannot tell whether it actually committed when the WAL is missing. Do not disable ordinary WAL recovery, treat missing evidence as proof of a clean start or silently repair a suspect selection. A marker is not a backup. See the [implementation gate](V5_SCHEMA_12.md#commit-continuity-gate).

### Continuity reproduction

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
unset OPENVAULT_SCALE OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION
swift test --disable-automatic-resolution --test-product VaultStorageTests --filter Schema12Continuity
swift test --disable-automatic-resolution -c release --test-product VaultStorageTests --no-parallel --filter 'Schema12|RevisionOrderingTests|Phase2SQLCipherFTS5Tests'
OPENVAULT_SCALE=1 swift test --disable-automatic-resolution -c release --test-product VaultStorageTests --no-parallel --filter continuityBarrierCost
OPENVAULT_SCALE=1 swift test --disable-automatic-resolution -c release --test-product VaultStorageTests --no-parallel --filter continuityCachedCost
```

Repeat the two cost commands serially three times each; the measured order was cached/open, open/cached, cached/open. Never run workloads concurrently. The clean-close and consecutive-write functional controls were added after the cost runs without modifying the benchmark or its fixture.

**Verification at `acfa26e`.** The Release selection above reported 46 tests, 44 executed and two opt-in costs skipped (run separately). The joint Debug filter from [the previous gates](#reproducing-the-two-gates) reported 197, 193 executed and four opt-in skips. The first standard run passed; the second recorded two issues in one unchanged [attachment test](../Tests/VaultCoreTests/AttachmentEndToEndTests.swift): the pending state was not `verifying` at line 278 and the following path threw `FileUploadPendingError`. All six attachment tests passed in isolation. Three further standard runs on the same build passed consecutively, each with 867 reported across 17 products and 146 suites, 848 executed and the same 19 opt-in skips. Static repository boundaries passed. The original timing and cause are not established. No production or attachment code changed.

## Option C simplification (Stage 1) — 2026-12-15

**Supersedes the host schema 12 design (`405bae0`).** For OpenVault's personal-vault scope (≤ 5,000 items), the [simplification plan](V5_SIMPLIFICATION.md) cancels host schema 12 and removes the isolated storage-gate, admission, slot, continuity, and direct-browse scale prototypes (`V5StorageGate*`, `Schema12*`, `RevisionOrderCost*`, `RevisionOrderScale*`, and the superseded planning docs `V5_SCHEMA_12.md`, `V5_STORAGE_DECISION.md`, `V5_BUSINESS_SEMANTICS.md`). Exact wire `RevisionTimestamp` preservation and `RevisionOrderingTests` / `RevisionFidelityTests` remain in force. Historical references above describe archived experiments in git history.

## Option C simplification (Stage 2) — 2026-12-15

Replaced the secondary SQLCipher FTS5 search database (`SearchIndexStore`, `SearchCoveragePlan`, `VaultReadPool`, `DirectBrowseStore`, `SearchRecovery*`) with `InMemoryVaultIndex` built lazily while unlocked, refreshed incrementally via `contentHash` diffs, and wiped on lock/sign-out/removal. Preserved `SearchIndexDocumentBuilder`'s strict secret-exclusion allowlist. Verified with full SwiftPM suite (17 products, 762 tests across 132 suites, 0 failures), `./Scripts/verify-security-boundaries.sh`, and unsigned macOS + iOS Simulator builds.

## Option C simplification (Stage 3) — 2026-12-15

Completed the personal-vault simplification on host schema 11: moved text Sends and interactive Folder CRUD to online-only direct server operations (closing R16, R18, R19, R23), removed `OutboxSuffix`, added pre-head `deletedDate`/`archivedDate` lifecycle ancestor comparison to `OutboxCipherPayload` and `mustFailClosedOnRemoteState` (closing R17), added monotonic `syncExecutionSequence` fencing and `SyncOutcome.isIncremental` isolation to `SyncStatusViewModel` and `RealtimePushCoordinator` (closing R20/R24), bounded `.unconfirmedCreate` verification to 8 exponential-backoff rounds before parking on `command_attempt` (closing R21), and enforced open-time `user_version` checks on `.readWrite`/`.readOnly` and no-create-on-reopen / no-create-on-iOS-resume guards. Verified with full SwiftPM suite (17 products, 761 tests across 134 suites, 0 failures), `./Scripts/verify-security-boundaries.sh`, and unsigned macOS + iOS Simulator builds.

## Option C follow-up slimming — 2026-12-15

- **Dead offline-Send & stale UI string cleanup (`7d674d3`, -4,287 net lines):** Collapsed `SendStore` to a read-only cache, removed `.send` outbox paths, narrowed `SendPublicationState` to `.published`/`.publishUncertain`, removed `SyncStatusHeadline.localRepairNeeded` and 26 obsolete localization entries. Verified: 17 products, 752 tests across 132 suites (0 failures), security boundary check, unsigned macOS + iOS Simulator builds.
- **Online-only import folders & Cipher-only outbox (`ab44c2a`, -1,091 net lines):** Replaced offline transfer folder staging with replay-safe online `createImportedFolder` and removed all Folder/Send outbox, binding, and metadata-head code. Verified: 17 products, 747 tests across 132 suites (0 failures), security boundary check, unsigned macOS + iOS Simulator builds.
- **AutoFill snapshot delta overlay, 3-way merge, and multi-lane worker pool removal (`34e4369`, -4,321 net lines):** Removed `.ovdel v3` delta segments, `projection_change` journal, `CipherThreeWayMerger` + `SyncEngine+ConflictResolution` (preserving R17 pre-head lifecycle ancestor comparison), and simplified `NonCooperativeWorkerPool` to a lock-bounded GCD queue. Verified: 17 products, 731 tests across 130 suites (0 failures), security boundary check, unsigned macOS + iOS Simulator builds.
- **Sync Status slimming & single-pass personal export (-4,020 net lines):** Removed `SyncStatusSamplingServicing`, `ProjectionHealthServicing`, 6-source `SyncStatusObservation` wrappers, and 20k-item paged streaming export in favor of concrete `SyncStatusReport` reduction (preserving R20/R24 isolation) and single-pass atomic `0600` personal export; synchronized `README.md` and `docs/ARCHITECTURE.md` / `docs/V5_SIMPLIFICATION.md`. Verified: 17 products, 723 tests across 129 suites (0 failures), `./Scripts/verify-security-boundaries.sh`, and unsigned macOS (`OpenVault` + `OpenVaultAutoFill-macOS`) + iOS Simulator (`OpenVault-iOS` + `OpenVaultAutoFill-iOS`) builds.



