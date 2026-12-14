# OpenVault v5: business semantics and recovery closure

**Proposed, 2026-12-15 · Baseline `0fe8668` · Packages R–Y · Regressions R16–R22.** This is an implementation plan, not an implementation or a release decision. The [review observations](V5_EVIDENCE.md#business-semantics-review--2026-12-15) are reproducible scenarios, not permanent passing tests. Keep [I1–I10](ARCHITECTURE_V5.md#1-product-contract), [R1–R7 and G1–G6](V5_DELIVERY.md), [R8–R10](V5_CONVERGENCE.md) and [R11–R15](V5_CONSISTENCY.md) in force.

## 1. Decision and acceptance criteria

Keep the five libraries, one authoritative SQLCipher writer, permanent local keys, account runtimes, serial per-account command delivery, separate upload journal, disposable encrypted search and isolated AutoFill provider. Do not add an event store, shard accounts, widen dispatch concurrency or authorize installation changes. The missing distinction is between **what the user accepted**, **what a particular request can establish** and **what is still owed after it completes**.

An accepted decision must either survive, be superseded by an equivalent later decision, be explicitly discarded after review, or have a matching confirmation. When input stops and sufficient authority, evidence, execution time, storage and connectivity return, every chain must converge or offer a meaningful, bounded review path. A permanent inability to verify is not permission to repeat an effect. An empty queue alone is not convergence.

| ID | Priority | Required exit test | Contract |
| --- | --- | --- | --- |
| R16 | P0 | A protected offline text Send edited without changing protection retains that requirement through folding, restart, dispatch and confirmation. No premature share action. | S · I2, I3, I4, I8 |
| R17 | P1 | With no remote competition, offline edit followed by trash or archive delivers both in order and ends with the edited, hidden item on both sides. A real remote conflict still blocks. | S · I2, I4, I7 |
| R18 | P1 | Pending A does not hide remote deletion of B. After a shortcut, reopen and offline read, B cannot appear published. If application failed, no clean shortcut or success. | T · I3, I5, I7, I8 |
| R19 | P1 | Every offered decision has its advertised result after a second sync and reopen. Keeping a folder copy yields a distinct identity; using the server removes the rejected working value. | U · I1, I2, I4, I6, I8 |
| R20 | P1 | Retry cannot restore green before fresh verification. A late older result cannot clear a newer failure, stop another request's indicator or announce completion. | V · I6, I8 |
| R21 | P2 | Repeated clean but inconclusive probes back off across restart and eventually stop automatically. No duplicate creation, starvation or lost verification path. | W · I4, I6, I8 |
| R22 | P2 | Import 1,000 rows at 64, 65 and 250 per batch. At most one import-induced full search pass per uninterrupted run, with exact final results and recoverable intermediate reads. | X · I3, I5, I9, I10 |

**First slice:** freeze the failing R16 example in a real host test. Until equivalence is proven, reject an unsafe fold before acceptance or retain the intent and hold publication for review. Do not send a weaker intermediate creation with a plan to repair it later. This is a proposed containment gate, not a claim that the baseline has it.

## 2. Work packages and ownership

| Package | Owner and implementation boundary | Dependencies and merge gate |
| --- | --- | --- |
| R | Testing + storage: independent oracle, clocks, barriers, red fixtures and persistence decision | First. Agree on version, coverage, resolution and progress contracts; pair each failing assertion with its fix. |
| S | Domain + storage: field semantics, command planning and head-relative conflict checks | R. Land R16 containment first, then equivalence and R17. No alternate fast-save reducer. |
| T | Pull + Send storage: per-entity reconciliation and actual application receipt | R. Develop against S fixtures; integrate after checking S's frozen inputs. Pass R8, R15, R18. |
| U | Core API + domain + UI: typed review offers and transactional resolutions | Prototype with R; integrate S and T before enabling actions. Pass R19 with successors. |
| V | Supervisor + UI: account-bound request state, sample freshness and presentation | R. Develop independently; consume T/U/W outcomes before final R20 matrix. |
| W | Scheduler + storage: persistent read-verification schedule, progress and review | R. Use T's coverage and U's review reasons. Require process-restart tests and R10. |
| X | Import + search: bounded coordination across batches | R. Independent of command changes; preserve R6, R7 and R13. |
| Y | Integration + qualification: combined fault, workload, host/provider and UI evidence | All producers integrated on one candidate; document deviations and open gates. |

After R, S/T/V/W/X can proceed in parallel using small doubles. One writer owner integrates shared SQL, schema decisions and commit receipts. U owns the action vocabulary; V owns presentation, not action eligibility. Package letters identify work, not additional Swift packages. Keep changes buildable and separate policy changes from file moves.

## 3. R — Model and durable facts

Use a proposed `V5Semantics` test prefix. Extend the [host fixtures](../Tests/VaultCoreTests/VaultCoreTestSupport.swift), [sync transport](../Tests/VaultSyncTests/SyncTestFixtures.swift), [command tests](../Tests/VaultStorageTests/V5ConsistencyCommandTests.swift), [search oracle](../Tests/VaultCoreTests/V5ConsistencySearchCoverageTests.swift) and [status doubles](../Tests/VaultViewModelsTests/V5ConsistencyStatusTests.swift). No temporary probe is a production dependency.

| Fact | Authority and lifetime | Prohibited inference |
| --- | --- | --- |
| Accepted intent | Ordered local decision, scoped by account, kind and permanent key; durable until settled | A missing wire field always means clear, or always means keep |
| Confirmed base | Last verified revision plus the encrypted ancestor and lifecycle facts required for comparison | Local edit time or the newest working row is the server ancestor |
| Dispatch state | Expected state immediately before the head, its requested effect and dependencies | Effects of later decisions already happened remotely |
| Working state | Accepted local row or tombstone, including later pending decisions | Local visibility proves remote visibility |
| Command and attempt | Immutable request input at claim, attempt ID, original permit and retry floor | An issue-free row is unattempted; an uncertain effect is a draft |
| Application receipt | Scope, observed version, locally applied result, retained obligations and reasons | A decoded response, HTTP success or matching row count certifies application |
| Review decision | Explicit action bound to the reviewed local chain and remote evidence | Clearing an issue proves resolution |

The reference model applies ordered user decisions to a separate confirmed inventory. Maintain an independent simulated server and external-sink inventories. Compare both the visible working state and what can be recovered after every accepted step. Do not reuse production normalization, merge, index ordering or UI reduction as the sole oracle. Enumerate short sequences through length four for legal same-entity actions; add seeded longer histories, interleaved siblings, identical raw IDs across accounts and kinds, and minimized failing traces. Record only counts, seeds, barriers, action names and outcomes.

Inject pauses before claim, after dispatch marking, after remote application, before receipt, across local and derived commits, between review and confirmation, and between request completion and sampling. Vary success, cancellation, pre-connect failure, server delay, rejection, lost reply, true divergence, revoked rights, lock, route replacement, rollback and restart. Use virtual time, awaited teardown and actual macOS child-process exit at durable boundaries. Wall-clock sleeps are not ordering evidence.

### Storage decision before implementation

Start with [host schema 11](../Sources/VaultCore/Storage/SchemaMigrations.swift) and search schema 5. No DDL, migration or compatibility layer is approved by this plan. Prove each representation by round-trip, rollback, process exit, pruning and account removal before relying on it.

- S: use ordered rows, operation-specific encrypted payloads, relational parent and verified base where lossless. Keep explicit removal distinct from an omitted field. If the original lifecycle, field operation or intended protection cannot be reconstructed, keep separate decisions or require review rather than guessing. Do not persist plaintext or copy server-only metadata into a request.
- T/U: prefer atomic application and existing rescan and completeness flags. If a deferred obligation cannot be recovered with those flags, require a storage decision before enabling deferral. Rebuild review offers from durable facts; an expired UI ticket has no authority.
- V: request IDs and observation sequences are runtime-scoped. Reopen as unverified and read durable work; do not persist a green badge.
- W: `command_attempt` tracks effect attempts, not read-probe counts. Do not overload `attempt_count`, advance an effect deadline on a read, or rely on a sleeping task. If an independent durable budget is not representable, propose a bounded per-command verification record owned by the host writer: command FK, evidence generation, no-progress count, next eligible check and review reason. Create/update it with the uncertain transition or probe receipt, retire it with the command and never reset it on an unrelated write. Document activation, crash and cleanup behavior before allocating a schema version.
- X: the existing search obligation survives process death. An in-memory import scope may suppress redundant work, never the durable journal. No new search schema is needed for scheduling alone.

## 4. S — Preserve intent across edits and lifecycle changes

Start at [Send acceptance](../Sources/VaultCore/Core/VaultCore+Sends.swift), [Send storage](../Sources/VaultCore/Storage/SendStore.swift), [suffix reduction](../Sources/VaultCore/Storage/OutboxSuffix.swift), [known non-effect retirement](../Sources/VaultCore/Storage/OutboxStore.swift) and [conflict checks](../Sources/VaultCore/Sync/SyncEngine+Pull.swift). Apply one policy to ordinary drafts, replacements after definite non-delivery, tails behind frozen heads and recovered drafts. Keep protocol DTOs independent from the domain decision.

### R16: field operations before request construction

Represent each editable field as keep, replace or explicit clear where supported. Reject unsupported transitions. Resolve keep against the immediately preceding accepted intent, not just the last published state. A new creation has no remote value to inherit. A published update may use protocol omission only when the predecessor is confirmed and omission is known to preserve the value. An unchanged server protection indicator is not the material for setting a new value.

| Accepted sequence | Required semantic result |
| --- | --- |
| Protected draft → content-only edit | Latest content and original protection in the first publishable creation |
| Replace → keep, including two unposted updates | Keep the pending replacement, not the older remote value |
| Replace → explicit clear → keep | Clear only through supported semantics; do not restore an earlier replacement |
| Clear → replace → keep | Final replacement wins; an older removal receipt cannot erase it |
| Possible creation → edit or revoke | Verify the immutable head first. Preserve the successor; never synthesize a second creation. |
| Unknown encoding, missing prerequisite or ambiguous predecessor | Retain encrypted input, withhold the affected action and offer review |

For every reduction, require the same final fields, lifecycle, externally observable protection, ordering, dependencies, receipt targets and retry floor as the unreduced decisions. If equivalence fails, do not fold. Compare the optimistic view, durable queue, reopened state, outgoing semantic effect and fresh server read in tests without printing secret material. Verify both creation and published updates, including no change, explicit removal and replacement. For an unverified protection change distinguish the last confirmed publication from the requested one; never advertise the requested protection or enable sharing on that basis alone. File bytes remain under the upload journal.

### R17: compare the head, not the future

1. Capture the confirmed lifecycle, parent, ownership and version needed by the head in the acceptance transaction. Keep working state as the result of all accepted decisions. A sequence of edits may retain the earliest valid ancestor but cannot cross a lifecycle, dependency, receipt or rights boundary.
2. On full pull and [single-item refresh](../Sources/VaultCore/Sync/SyncEngine.swift), compare the remote target with the expected pre-head facts. A later local trash, archive, move or tombstone is not a competing server edit. Never ignore actual remote lifecycle or permission changes merely because a successor exists.
3. Rebase only the first eligible successor from a matching receipt. For a void or incomplete reply, require a fresh observation before a version-dependent write. A merge must preserve the unattempted suffix and working body; if equivalence is not proven, review the affected input without discarding it.
4. Test edit → trash/archive, hidden → restore/unarchive → edit, edit → move → delete, pre-dispatch cancellation, in-flight reversal and lost receipt. Positive controls must drain without manual review after healing; negative controls must not overwrite an independent edit or revoked membership. Reopen before and after each receipt and assert exact remote values, not just an empty queue.

## 5. T — Apply inventories before acknowledging coverage

R18 requires separate decisions for **enumerated**, **decoded**, **applied** and **eligible to dispatch**. The [pull engine](../Sources/VaultCore/Sync/SyncEngine+Pull.swift) prepares a typed scope plan. The [writer](../Sources/VaultCore/Storage/SyncCommitStore.swift) returns the application result in the same transaction as the data and watermark. [Delivery evidence](../Sources/VaultCore/Sync/DeliveryEvidence.swift) remains a separate, shorter-lived grant. A local coverage failure never broadens that grant.

- Reuse one Send merge policy for full sync and explicit list refresh. Localize IDs, verify echoes only from trustworthy unique matches, preserve protected chains and merge independent remote entries. Remove omitted confirmed siblings only on a complete authoritative listing. Missing, malformed, paged and ambiguous evidence cannot authorize deletion. Do not steal a live creation. Preserve a conflicting remote version for comparison without rebasing a pending edit onto it by accident.
- Recheck the captured lease, route, key context, bindings and Send generation against the live writer. If a concurrent edit invalidates the plan, recompute from a current snapshot when safe; otherwise defer the affected scope. A generation mismatch returning the current cache is not an application receipt.
- An applied scope accounts for every entry and omission, including explicit durable pending overlays or review decisions. Unapplied or uncertain inventory keeps the shortcut invalid, marks stale completeness where needed, reports partial or refresh-required and schedules bounded repair even if the last command drains. Preserve the original pre-pull revision rule. Do not invent independent server watermarks. A direct list read alone cannot certify other scopes.
- Test pending A with B independently created, modified, deleted and unchanged, with and without a generation race. Exercise automatic, manual, push, list, reconnect and offline reopen. Verify no resurrection, no false published state, no skipped required pull and no unrelated lost edit. Crash before and after the application transaction; recovery must see either an outstanding obligation or the entire covered result. Preserve R15 progress for independently evidenced work.

## 6. U — Offer only resolutions that can finish

Replace a universal action pair with typed offers from [Core](../Sources/VaultCore/Core/VaultCore+SyncAndHandoff.swift) through VaultCoreAPI to the [status screen](../Sources/VaultUI/SharedUI/SyncStatusScreen.swift). Each offer binds account, initiating context, entity, exact head and reviewed successor versions, issue, applicable remote version and expiry. Regenerate on change. The UI presents consequences; it cannot grant authority or manufacture an action.

| Target | Permitted decisions, subject to fresh evidence |
| --- | --- |
| Item edit | Adopt remote; save an independent local copy where permitted; merge only verified non-overlapping fields |
| Folder rename | Adopt remote name; create a distinct personal folder with the local name. Do not move children implicitly. Offer a reviewed rename only when a fresh base and rights permit it. |
| Delete or lifecycle | Adopt actual remote state or explicitly reconfirm the transition on the observed version. Do not decode a tombstone as an editable item. |
| Send | Adopt the verified publication or review a specific proposed change. Never label retry as copy or create another share implicitly. |
| Uncertain creation, key change or file job | Read-only verification, supported recovery or explicit local discard with consequences. Local discard does not prove remote revocation. |

Fetch evidence outside the writer. Revalidate the offer, permissions, parent dependencies and chain inside one transaction. Apply the remote base, preserve or separately review successors, settle only the reviewed head, update indexes, receipts and obligations together. A copy uses a fresh local identity and independent create; a reviewed replacement uses a fresh command with the verified ancestor. If the remote state cannot be obtained, leave the decision pending or unavailable, never return success with stale local data. Do not claim a server-side CAS where none exists.

**R19 exit:** run both folder decisions against actual external revision advancement. Inspect the immediate working value, durable work and wake plan, then sync twice, reopen and read both inventories. The original conflict must not recur on unchanged evidence. Repeat with a newer local edit during review, lost response, missing target, blocked dependency, stale ticket, double tap and another window. A genuine subsequent remote change may require a new review with a new reason.

## 7. V — Order requests as well as observations

Give the [account supervisor](../Sources/VaultCore/Sync/AccountSyncSupervisor.swift) and host completion path one account-bound operation identity. Coalesced callers share an execution; queued follow-ups get a newer sequence. Distinguish caller cancellation from termination of the shared operation. Publish redacted started, terminal and superseded facts, including failures. Newly attached scenes read current state before relying on events. Never let an old runtime publish into a replacement.

The [view model](../Sources/VaultUI/ViewModels/SyncStatusViewModel.swift) tracks the latest requested sequence, active operations and sample sequence separately. The [report reducer](../Sources/VaultCoreAPI/SyncStatusReport.swift) receives request phase explicitly. On start, invalidate current success synchronously before suspension. Keep historical timestamps visibly historical. Settle only the matching operation. Ignore stale results for the current headline, error, timestamps, handoff and announcements; retiring an older operation cannot clear a newer busy indicator. If an older operation can still change state, require a fresh sample after it settles.

A current green result requires no outstanding relevant request or follow-up, a current clean completion, verified host and independent sources, no rescan, confirmed delivery and current projections. Failure, unknown or cancellation without verification cannot resurrect earlier green. A read-only status retry must not replay a mutation. Clear state on lock and account switch. Keep aggregation linear in pending work.

**R20 exit:** success → failure → paused retry; A starts → B fails → A succeeds late; reverse the completion order; cancel one shared caller; deliver push while sampling; lock and reopen in another scene. Exercise the public view model and real serialized supervisor separately. Check headline, progress, error, times, Settings, handoff, EN/zh-Hans labels and accessibility announcements at each barrier. Assert that the next genuinely successful sample restores success.

## 8. W — Bound verification without replay

[Wake planning](../Sources/VaultCore/Storage/CommandAttemptStore.swift) owns durable eligibility. [Local delivery](../Sources/VaultCore/Core/LocalDelivery.swift) owns at most one cancellable timer per runtime. Use the earliest eligible deadline across independent work, including coverage repairs without a queued mutation. Recheck in the writer. Keep the existing transport retry and server floor; read verification is not an effect attempt.

| Per-obligation outcome | Next decision |
| --- | --- |
| Confirmed, explicitly resolved or superseded | Retire the matching obligation, wake eligible successors |
| Relevant new evidence | Re-evaluate that chain once; reset only if it materially advances verification |
| Transport failure, throttling, invalid authority | Apply the existing classified delay or stop; never shorten the server floor |
| Successful read, same unresolved evidence | Persist no-progress backoff; unrelated success or account revision churn does not reset it |
| Exhausted automatic checks | Park for review with a specific reason and read-only check action; no automatic mutation replay |

**Proposed initial policy:** after the first due inconclusive check, wait 2, 4, 8, 16, 32, 64 and 128 seconds before checks two through eight, then park on the eighth inconclusive result. Use existing nonnegative bounded jitter and any longer server delay. Persist absolute eligibility and use monotonic sleeps, rechecking after clock changes. Coalesce probes by account and scope. Restart, foregrounding, window creation and unrelated pushes cannot mint a new budget. An explicitly requested read may check sooner than local no-progress backoff, never earlier than a server floor; it does not reset the budget by itself. A trustworthy matching observation during another pull can still settle parked work.

**R21 exit:** zero-jitter virtual clock, no matching echo for 24 hours, five restarts and repeated unrelated changes. At most eight automatic verification rounds per unchanged obligation, zero repeated POSTs and no hot timer after parking. Count network calls separately from rounds and manual pulls. Verify no starvation of due siblings, recovery on a late unique match, continued review on ambiguous matches and independent 429, cancellation and clock-jump controls. Bound checks and preserve review across process exit, not merely across actor calls.

## 9. X — Separate batch commit from search scheduling

Keep the [250-row and byte-limited import](../Sources/VaultCore/Transfer/TransferImportSession.swift) and [64-ID journal](../Sources/VaultCore/Storage/ProjectionCursorStore.swift). Do not tune either limit just to hide repeated scans. Add an account- and lease-bound bulk scope around the [import runner](../Sources/VaultCore/Core/VaultCore+Transfers.swift). Make [batch completion](../Sources/VaultCore/Core/VaultCore+CipherOperations.swift) record durable changes immediately but coalesce search wake-ups across the job.

1. Each batch still commits accepted rows, blind indexes, required revisions, receipts and search IDs or marker atomically. Publish invalidation immediately. Do not delay unrelated external obligations, access withdrawal or another account's worker.
2. During bulk work, bound incremental effort and avoid starting a full pass for every batch from either a notification or an interactive read. Keep direct browsing bounded, nonempty queries deferred and old cursors invalid. Never label a stale page ready. Explicit blocking readers wait outside the writer or receive a documented retryable result; do not deadlock the importer.
3. On successful exit, failure or cancellation, release only the matching scope and wake the single worker for the highest committed requirement. Lock or process death leaves a durable obligation for the next authorized runtime. A later write must survive pruning. Reuse the [certified planner](../Sources/VaultCore/Storage/SearchCoveragePlan.swift); no import-only certification path.
4. Measure completed and aborted full passes, rows visited, delta counts, memory, writer wait, cancellation, time to first usable page and time to certified readiness. Count work, not only successful passes. Keep single edits on the fast path and preserve R6 publication bounds.

**R22 exit:** warm clean base, synthetic 1k, 10k and 20k imports, batches of 64, 65 and 250 plus byte-limited splits. In the uninterrupted uncontended case allow at most one import-induced full pass and one full inventory traversal for search reconciliation, not one per batch. Report membership verification separately. Compare exact ordered IDs, fields, pending flags, counts and pagination against a fresh build. Repeat with interrupted/resumed batches, an active reader, concurrent edit, account switch and second-account queries; report necessary invalidated passes separately. The original 1k probe counted passes, not latency or decryptions.

**Separate performance track:** profile the common two-character ASCII scan against the [recorded 13.51 ms P95](V5_EVIDENCE.md#resource-measurements). Compare candidate pruning and bounded ranking against the independent oracle before changing index format. Preserve the existing 10 ms target, first-50 materialization, Unicode semantics and device checks. R22 does not close R7 or G4.

## 10. Y — Integration, containment and release

On the integrated implementation candidate, record commit, environment, exact commands, selected tests, skips, seed, expected and observed state, request counts and remaining blockers in the [evidence log](V5_EVIDENCE.md). Use synthetic inputs only, never real vaults, raw payloads, links, secrets or account identifiers. Check that each new regression fails for the stated reason on the baseline and passes with its controls on the candidate. The first filter below is **prospective** until R lands; zero selected tests is not a pass.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
unset OPENVAULT_SCALE OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION
swift test --disable-automatic-resolution --filter V5Semantics
swift test --disable-automatic-resolution --filter 'V5Consistency|V5Convergence|V5CommandAttemptTests|DeterministicSimulationTests|ServerRelocationTests|SearchRecoveryTests'
swift test --disable-automatic-resolution
./Scripts/verify-security-boundaries.sh
```

Require three consecutive standard runs on unchanged code, the [interruption matrix](V5_DELIVERY.md#4-fault-model-and-acceptance-tests), isolated Release measurements using [the recorded workload commands](V5_EVIDENCE.md#reproduction-and-scope) plus W/X workloads, unsigned host/provider builds and UI regression. Distinguish opt-in skips from executed passes. Verify real service semantics only in authorized disposable fixtures. Preserve the [version matrix](V5_INTEROP.md), including negative results. Simulator checks do not establish independent-client, signed-device or distribution evidence.

**Combined acceptance:** one account imports while another remains interactive. Queue a protected draft edit and a lifecycle chain, change an independent remote sibling, interrupt a receipt, overlap a manual retry with a background observation, restart and exercise the offered resolution. Compare working, confirmed, pending, projection and UI states at every boundary. No operation may be synthesized twice; no missing observation may imply success. Count verification rounds and search passes independently.

**Stop and rollback:** block affected publication on lost intent, weaker protection, ambiguous replay, false coverage, false success, stale-context writes or an advertised decision with no valid exit. Keep encrypted inputs, force conservative refresh, disable unsafe folding or automatic probes, and fall back to bounded browse plus certified search repair. Do not restore an older authority after writes or external effects. Follow the [cutover rules](V5_DELIVERY.md#3-cutover-interruption-and-rollback). No automatic conversion, destructive reset, downgrade, parallel dispatch against a second store or external submission.

**Decision:** R–X development completion requires passing R16–R22 and prior functional regressions for enabled paths, with no unresolved invariant failure. Y records performance misses and outstanding qualification independently. A missed mandatory budget or missing [G1–G6 evidence](V5_DELIVERY.md#7-release-evidence-and-commands) keeps release blocked. A plan, a green suite or an unsigned build is not release approval.
