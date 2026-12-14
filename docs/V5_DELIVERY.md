# OpenVault v5 delivery and verification plan

**Status:** Proposed, 2026-12-14. No phase is marked complete by this document.

**Contract:** [Architecture v5](ARCHITECTURE_V5.md). The original scenarios reference I1–I10. The second edition adds I11–I15 without changing those historical requirements.

**Review baseline:** `a981cbc`. Timings and observations below describe that baseline, not the proposed implementation.

**Follow-up:** The [convergence plan](V5_CONVERGENCE.md) adds R8–R10 at `f008c62`, [consistency hardening](V5_CONSISTENCY.md) defines R11–R15 and the [second-edition business semantics and recovery plan](V5_BUSINESS_SEMANTICS.md) covers R16–R22 at `0fe8668` and R23–R24 at `476d5fc`. These extend rather than replace the original scenarios and gates.

## 1. Start with reproducible evidence

The original review used a disposable copy of the core, the existing mock transport and synthetic accounts, and a local SQLCipher build. All seven observations ran under macOS Release. The ordinary SwiftPM suite and repository static checks passed separately; eight live-server cases were skipped. No physical-device, live-server, distribution, or Apple store approval is implied. The temporary experiments were removed. The first deliverable is permanent, deterministic regression coverage, not a new database.

Use the [core harness](../Tests/VaultCoreTests/VaultCoreTestSupport.swift), [identity publisher double](../Tests/VaultCoreTests/AutoFillV3CoreTests.swift), [account and outbox tests](../Tests/VaultCoreTests/Phase4AccountEngineAndUnifiedOutboxTests.swift), and [search benchmarks](../Tests/VaultStorageTests/Phase2SQLCipherFTS5Tests.swift). Share test doubles inside tests only. Record observable state on disk, remote fixture state, and sink inventories, not just method return values.

| ID | Reproduction and v4 observation | Required regression oracle | Owner phase |
| --- | --- | --- | --- |
| R1 | Sign in, go offline, create a login, sign out. Queue count 1 → 0, local row absent, remote count 0. | After timeout or non-destructive sign-out and restart, the intent is recoverable. Reauthenticate and reconnect: exactly one intended remote item in the controlled fixture. Explicit discard is separately confirmed. | 1, 2 |
| R2 | Two mock servers return the same user ID for different accounts. Only the second appears locally. | Both accounts survive restart and route independently. Editing, locking, syncing, and removing either leaves the other intact. Cover both login flows. | 2 |
| R3 | Fail suggestion writes during create and forced full sync. A failed full publication cleared the pending target. | A failed sink leaves visible lag even when the pull succeeds. Re-enable the sink with no server change; eventual publication repairs it. Repeat through push completion. | 1, 4 |
| R4 | Fail the first two suggestion writes for A, then create B successfully. Only B was published, with no pending work. | The checkpoint stays behind until both are covered, including across restart. Add C while publishing A+B; C cannot be implicitly acknowledged. | 1, 4 |
| R5 | Create a text Send offline. A non-disabled draft had a share URL different from the confirmed URL after sync. | No link or share/copy action until confirmation. A pending remote deletion does not claim immediate revocation. Test failed and ambiguous responses. | 1, 3, 9 |
| R6 | Import 200 distinct browser CSV logins. Observed 200 incremental publisher calls and 200 snapshot generation advances. | All 200 appear exactly once. For a single uninterrupted 200-row batch, at most two logical host publication batches per sink including final reconciliation, excluding injected retries. Measure actual OS calls separately. | 6 |
| R7 | Search 20,000 synthetic entries using one short and one long token per matched set. Short tokens materialized and sorted the entire hit set. | Identical expected result IDs and rank rules for each query, bounded page materialization, and the agreed latency budget in section 5. | 6 |

For R3/R4, use a login with username, password, and a valid matching URI. Assert that the mock observed a publish attempt; a test with no eligible suggestion is not a failed publication. For R5, assert presence and equality only; do not print links. R6 counts host batches, not the number of per-item server requests a protocol may require.

### First implementation slice

Start with R1, R3, R4, and R5. Add a controllable clock, explicit suspension points, a reopenable test store, and a publisher that distinguishes success, failure, deferred, and unknown completion. Run failing expectations locally against the baseline, then land each behavioral fix with its passing regression. Do not merge intentionally red tests or assertions that codify data loss as correct. R2 and the benchmark fixtures can be developed in parallel.

The first patch does not require a journal. Serialize publication per target, capture the target boundary **before** preparing input, and force a full consistent reconciliation whenever the prior prefix or exact delta coverage is unknown. Remove unconditional advancement in [manual sync](../Sources/VaultCore/Core/VaultCore+SyncAndHandoff.swift) and [push completion](../Sources/VaultCore/Core/RealtimePushCoordinator.swift). Make [local refresh](../Sources/VaultCore/Core/VaultCore+CipherOperations.swift) use the same acknowledgement path. Slower full reconciliation is acceptable as temporary containment; a false success is not.

## 2. Implementation sequence and decision gates

Every phase is a reviewable set of commits with stable default behavior, not an instruction to implement the entire redesign in one branch. The owner is a subsystem, not a particular developer. A phase is complete only when the exit checks have named evidence against its commit.

| Phase | Deliverable and owner | Dependencies | Exit condition |
| --- | --- | --- | --- |
| 0 — Characterize | Testing: permanent fixtures, invariant oracles, deterministic fault switches, baseline measurements | None | R1–R7 have recipes and baseline evidence. Each regression lands with its fix. No real vault data in fixtures. |
| 1 — Contain loss and false success | Session, sync, Send: guard removal, distinguish pending links, centralize conservative publication acknowledgement | 0 fixtures | R1, R3–R5 pass, including timeout, unknown pending state, manual/push failures and user-visible outcomes. No incompatible schema rewrite required. |
| 2 — Scope identity | Account and platform: profile editor foundation, typed local IDs, scoped repositories, retained sign-out, fenced removal and recovery | 1 | R2 passes for independent hosts and same-profile relogin. Recovery tests cover interrupted removal, account switching, pending inbox and staged jobs. |
| 3 — Commit locally | Persistence and sync: transaction API, immutable attempt claims, stable entity mapping, durable commands and conflict reconciliation | 2 | Ordinary saves complete with network paused. Restart at each commit/dispatch boundary converges or presents a recoverable conflict. No parallel online-first route remains for converted operations. |
| 4 — Publish by revision | Projection: bounded journal, checkpoints, global identity coordinator, search and snapshot consumers | 3 commit contract | R3/R4 pass across every producer. Complete rebuild equals incremental output; compaction never loses removals. No cursor writes outside the checkpoint owner. |
| 5 — Own account work | Runtime: move workflows into account services, cancellation, bounded scheduling, suspension arbitration | 2; finish after 3–4 | Two-account stress and stale-session tests pass. A measured decision records whether to keep or split the host DB. |
| 6 — Scale local work | Transfer and search: import sessions, bounded exports, search ranking and pagination | 3–4; prototypes from 0 | R6/R7, resume, duplicate handling, cancellation, exclusion reports, round trips, and rebuild tests pass. |
| 7 — Complete AutoFill | Extension and host: event receipts for all event types, admission barrier, durable pending indicators, bounded snapshot recovery | 2–5; basic removal barrier required in 2 | Cold host, locked account, disabled suggestions, interrupted import, multi-account drain, compaction and device resource gates pass. |
| 8 — Validate interop | Protocol and transport: prelogin profile editor, live configuration coverage, client compatibility matrix | 2; independent fixtures from 0 | Supported versions and operation directions have reproducible evidence; unsupported or unverified operations are labeled and gated. |
| 9 — Unify user outcomes | UI: account-scoped feature contracts, lifecycle messages, transfer progress, conflict handling, accessibility and localization | Incremental with 1–8 | Each status matches durable state after a restart, switch, or network change. Phone, tablet, Mac and real provider paths tested. |
| 10 — Qualify release | Distribution and documentation: clean build, signed app checks, resource report, support matrix, release evidence | 1–9 for enabled capabilities | No open I1–I9 violation in enabled paths. All required gates have evidence. Unverified optional features remain disabled or explicitly out of scope. |

**Critical path:** containment → local identity → transaction contract → checkpoint protocol → recovery and release evidence. Do not run competing rewrites of the account keys, outbox schema and commit API. Agree on the typed IDs and commit receipt before parallelizing consumers. Maintain one owner for schema numbering and one for global OS publishing.

**Independent work:** search prototypes, independent compatibility fixtures, device benchmark tooling, profile editor previews, and localized UI state fixtures can proceed before the new store. They must not introduce alternate mutation paths. Deliver the minimum UI for every changed behavior in the same phase, not in a later polish pass.

## 3. Cutover, interruption, and rollback

For host schema 12, apply the [admission matrix](V5_SCHEMA_12.md#2-admission-before-mutation) and [staged cutover rules](V5_SCHEMA_12.md#8-lifecycle-cutover-and-rollback) in addition to these minimum requirements. No installed conversion is authorized by either document.

This is a pre-release design. It does not require a long-lived v4 compatibility layer, dual writes, or speculative legacy readers. A pre-release label is not permission to erase installed development data.

1. **Inventory before changing formats.** Establish whether installed stores contain data that must be retained. Include local-only edits, unresolved conflicts, staged extension saves, config references, and file jobs. An unreadable source is not empty. A normal server export alone is not proof that device-only work is safe.
2. **Default for development:** use a fresh, isolated synthetic store for breaking-schema work. Do not silently open, reset, or replace an existing incompatible store. Without a separately approved preservation path or explicit disposable-store decision, stop the cutover and keep the original readable by its matching build.
3. **If preservation is required:** scope a one-time, forward-only conversion separately before changing the installed store. Use an exclusive, resumable operation with source and destination kept separate, a durable stage record, and an explicit old-to-new binding map. Do not infer profile equality from email, origin aliases, or remote ID alone. Resolve ambiguous existing identities with the user. Do not invent data already overwritten in v4.
4. **Ordering:** pause background effects and extension admission, inventory accepted work, stage profile and account references, copy authoritative entities and mappings, outstanding commands with base state, receipts and recoverable inbox/jobs, then rebuild derived artifacts. Preserve references to recoverable source material until destination verification. Update the active-store pointer only after every required reference is valid. No network delivery from the staging copy.
5. **Verification:** compare per-account entity counts and ownership, pending-work identities and states, dependencies, representative readable records, unresolved counts, and ability to reopen and resume. Inject a termination between stages. A prior false-clean projection checkpoint is not trusted; schedule a fresh rebuild.
6. **Rollback:** before activation, discard only the incomplete staging copy and reopen the unchanged source. After activation but before any new accepted input or external effect, a verified source may be reselected. Once new writes, extension events, or remote effects exist, never roll back by swapping in a stale store. Stop delivery, preserve evidence and accepted work, then repair forward. Do not install an older binary against an incompatible active store.

For incremental implementation, use test-only seams to compare pure computations or derived read results. Never shadow-dispatch a real mutation, publish the same OS store from two engines, or accept input into two competing authorities. A disabled optimization may revert to a correct full rebuild; disabling a command worker must preserve its queue. Remove temporary paths after the gate passes.

## 4. Fault model and acceptance tests

Use deterministic barriers at meaningful state boundaries, not timing sleeps. Reopen persisted state under a new runtime. Separately exercise actual process termination on disposable stores; throwing an exception is not a substitute for process death. Run randomized schedules with recorded non-sensitive seeds and shrink failures to short permanent regressions. Extend the [existing simulation suite](../Tests/VaultCoreTests/DeterministicSimulationTests.swift).

| Boundary or scenario | What must hold after recovery | Invariants |
| --- | --- | --- |
| Before local commit, after each constituent write, disk full, cancelled edit | No partial entity, blind index, command, receipt, or revision. No false “saved” feedback. | I2, I3 |
| Commit succeeded, notification or summary construction failed | Reopen finds the item and outstanding work without requiring the UI to resubmit. | I2, I3 |
| Claimed before dispatch, remote accepted before response, response before DB confirmation | Recover uncertain effects without blind duplication. Distinguish confirmed, known-not-applied, and ambiguous outcomes for items, folders, Sends and files. | I4, I8 |
| Local edit while earlier update is in flight; delete after uncertain create | A stale acknowledgement cannot replace newer content, cancel an unresolved predecessor, or orphan a dependent. | I3, I4 |
| Two clients edit, delete versus edit, server ignores conditional write, unknown remote field | Preserve supported disjoint edits, surface incompatible changes, never silently overwrite an unknown value. | I4, I7 |
| Partial pull, failed decoding, missing scope, lost push, unchanged revision with pending work | No omission deletes or false clean watermark; a clean rescan repairs state and delivery still runs. | I4, I7 |
| Snapshot files written before pointer switch; switch before receipt; publisher accepts then process dies | Reader sees a valid generation or recoverable unavailability. Replay or replacement restores the complete eligible set without skipping a revision. | I5, I9 |
| Concurrent requests for different target subsets, forced rebuild during incremental work, long-disabled sink | All requested targets survive coalescing. Pruning retains a rebuild obligation. Re-enabling repairs without new edits. | I5 |
| A and B cold-start simultaneously; one account signs out during publication | Final global inventory is the union of eligible accounts only. Neither a late callback nor cold hydration restores a removed binding. | I1, I5, I6 |
| Extension append racing removal, import commit before file acknowledgement, duplicate delivery, inaccessible inbox | New unreviewed input blocks discard. Each accepted event has either a surviving source or a durable outcome; cleanup only acknowledges captured IDs. | I1–I3, I6 |
| Timeout while offline, sign-out with only inbox data, changed account key, inaccessible job artifact | No automatic loss. Defer uncertain state, show recovery requirements, do not claim that incompatible protected data is readable. | I2, I6 |
| Repeated profile changes, failed Keychain stage, multi-scene background expiration, rapid account switches | One active config version, no stale task applying across bindings; suspension completes once and later resume is consistent. | I1, I6 |
| Import cancellation after N batches, export interrupted, transfer finalization uncertain | No duplicate committed rows or false completed output; explicitly list incomplete work. Cleanup never removes a referenced input. | I2–I4, I8 |
| Projection files deleted on a disposable store, search database recreated | Rebuilt summaries, membership, deletions and suggestion inventory match the authoritative view; commands and inbox contents are unchanged. | I5, I9 |

**Oracles:** compare a reference working set, durable delivery intents, a simulated remote inventory and independent sink inventories. Assert prefix coverage, not just monotonic counters. Check liveness under stated assumptions: stable authorization, compatible keys, available device storage, eligible foreground time, eventually reachable server and accepting sink. Otherwise the expected result is durable, understandable pending work, not forced convergence.

## 5. Performance and resource gates

These are **proposed acceptance budgets**, not measured release guarantees. Pin build mode, OS, hardware, dataset seed, supported device class, and workload. Separate cold and warm runs, query and render time, host and extension, median and tail behavior. Report at least 100 measured warm queries per class after warm-up and repeat on a physical iPhone and Mac. Never compare debug simulator wall time with a physical Release budget.

### R7 reference workload

Use 20,000 distinct logins, one synthetic username and domain per row, short notes and a folder. Every tenth name contains `银行卡`; one other record has `生产线` in its notes. Search the first 50 results. Record total hits and ordered IDs, not only durations. The isolated baseline used 11 warm samples per query on one Mac, with no UI debounce or render time. It is a characterization, not a P95 measurement.

| Query | Hits | Baseline Release median |
| --- | ---: | ---: |
| `生产` | 1 | 6.42 ms |
| `生产线` | 1 | 0.21 ms |
| `银行` | 2,000 | 23.25 ms |
| `银行卡` | 2,000 | 2.34 ms |

### Target workloads

| Workload | Proposed gate and decision |
| --- | --- |
| 100, 1k, 10k, 20k records | Measure cold launch, unlock to usable list, first page, full and incremental sync, import, index size and rebuild, extension discovery/fill. Use 100k as a separate stress tier; report degradation, not universal support. |
| Warm search, 20k, first 50 | P95 below 10 ms for the R7 queries on the reference Mac and supported reference iPhone. Include mixed words, single character, common and missing terms as separate distributions. No full-hit-set Swift materialization. |
| Offline or stalled transport | A save completes while the transport is held indefinitely. Measure receipt latency separately from projections and network. A regression over 20% in local P95 versus a pinned accepted baseline requires investigation. |
| Import 200 and 10k | R6 publication budget at 200. At 10k, publication work scales with bounded batches, not rows. Report peak resident memory, retry counts, and time to cancel. |
| Account interference | Run B interactive reads and unlocks while A actually imports, syncs, and rebuilds. Compare each B P95 to B alone. Investigate a repeatable increase above the greater of 20% or 10 ms. Record writer wait, compute wait, and index work before proposing sharding. |
| AutoFill | Measure cold and warm discovery, assertion, save, and compaction overlap on signed devices at 20k plus a valid maximum delta chain. Target below 25 MB peak footprint for normal discovery/fill; measure KDF-heavy paths separately. A 64 MiB algorithm cap is not an extension memory guarantee. No termination or silent loss in supported flows. |
| Resource pressure | Exercise low disk, memory pressure, thermal throttling, background expiration, and interrupted cleanup. Preserve accepted work and bound retries. No new logs containing sensitive input. |

For the delta test, meet all applicable byte, change-count and ratio limits rather than assuming a given number of segments is always valid. If a target is missed, record device-specific evidence and either improve the implementation, narrow supported scope, or approve a revised budget explicitly. Never relabel a failing benchmark as passed.

## 6. Interoperability and platform qualification

Use synthetic throwaway data only. Record server and independent client versions, platform, feature, direction, supported restrictions, fixture origin, result, and date. For bidirectional claims, test both OpenVault → independent client and independent client → OpenVault, plus a round trip with an unrelated edit. Verify semantic preservation, not just successful parsing. An internal round trip is not independent evidence.

| Capability | Required evidence before claiming support |
| --- | --- |
| Login, notes, cards, identity, SSH items, history, custom fields, URI matching | Representative read/create/update/round trips, optional and unknown field preservation, deletion and restore |
| Organizations, collections, per-item keys | Independent personal and organization fixtures, authorized changes, denied changes, membership change during queued work |
| Passkeys and PRF | Distinguish primitive vectors, Apple provider input/output wiring, actual registration/assertion, and cross-client portability. Report each separately. |
| Attachments, Sends, archive and lifecycle endpoints | Real-server capability and response semantics; partial transfers and server-confirmed link state |
| Import/export | Explicit read/write format matrix. Include supported Bitwarden formats, Apple/browser CSV, 1PUX and credential exchange according to actual direction. Do not list KDBX without an implemented, tested path. |
| Self-hosted profiles | Fresh profile before first login, relogin, device login, two-factor, reconnect, push, icons, and transfers with the supported endpoint, CA, header, and client certificate combinations. A default loopback run does not cover these. |
| macOS | Signed extension, real credential suggestions, biometric flows, menu-bar lifecycle, sleep/lock, window restore, optional SSH integration, and supported distribution modes |
| iPhone / iPad | Signed provider, real QuickType and passkeys, privacy transitions, offline launch, multi-scene iPad, denied background execution, device lock, and supported OS versions |

Capability rows start **unverified for v5**. Distinguish `unsupported`, `implemented`, `internally tested`, `live verified`, and `independently interoperable`. No release checklist may promote a whole family because one operation passed. Mark unavailable combinations explicitly. Scope compatibility by tested release rather than guessing a minimum server version.

## 7. Release evidence and commands

Run from a clean checkout with the required local Xcode and signing configuration. These are existing entry points, not evidence that new v5 tests, benchmarks, or live matrices already exist:

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test
./Scripts/verify-security-boundaries.sh
swift test -c release --filter Phase2SQLCipherFTS5Tests
./Scripts/test-integration.sh
./Scripts/test-ui-regression.sh
```

The integration runner needs an authorized disposable server environment; the UI runner needs matching simulators. Do not use personal accounts or production vaults. Add dedicated v5 recovery and benchmark targets during implementation; the existing search filter alone does not run R7. Follow the [build and signing instructions](../README.md) for authorized signed builds. Check actual entitlements and linked products for both platforms, not only repository text. Distribution or external submission is a distinct approval and evidence step.

| Gate | Evidence required for a release candidate |
| --- | --- |
| G1 — Build and boundaries | Clean revision, dependencies, host and extension builds, static checks, Swift suite results and explicit skips |
| G2 — Durability | R1–R6, fault matrix, restart and process-death runs, recovery and store activation drill |
| G3 — Compatibility | Dated server/client capability matrix, directions, limitations and independent fixtures |
| G4 — Scale | R7, platform budgets, device resource measurements, multi-account isolation decision |
| G5 — Product | English and Simplified Chinese UI, accessibility, desktop, phone, tablet, signed AutoFill, real lifecycle and offline workflows |
| G6 — Distribution | Correctly signed artifacts for intended channels, embedded provider checks, channel-specific archive and notarization results where applicable, documented recovery procedure |

For each gate record: **commit, date, environment, dataset or fixture version, exact invocation, expected result, actual result, pass/fail/skipped/blocked, limitations, and next owner**. Use sanitized counts and timings only. A skipped mandatory gate blocks that release scope. An optional failed capability can be excluded only if unavailable to users and removed from support claims. Static checks are not App Store approval.

**Definition of done:** every enabled flow has an identified authority, commit point, cancellation behavior, recovery path, truthful UI outcome, and passing evidence. Update the [current architecture overview](ARCHITECTURE.md) and public support claims only as those changes ship. Keep this proposal as a decision record; date any accepted deviations and explain the evidence behind them.
