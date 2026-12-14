# OpenVault v5: final consistency hardening

**Decision record, 2026-12-15 · Review baseline `b1d7f3d` · Host schema 11, search schema 5.** K–Q continue [A–J](V5_CONVERGENCE.md). This document preserves the acceptance plan. See [implementation results](V5_EVIDENCE.md#consistency-hardening--2026-12-15) for executed tests, deviations and release blockers. The [v5 invariants](ARCHITECTURE_V5.md#1-product-contract), [R1–R7 and release gates](V5_DELIVERY.md) and R8–R10 remain in force. [Review evidence](V5_EVIDENCE.md#post-convergence-review--2026-12-15) separates temporary observations from permanent tests.

**Follow-up:** The [post-hardening observations](V5_EVIDENCE.md#business-semantics-review--2026-12-15) and [second review](V5_EVIDENCE.md#second-edition-review--2026-12-15) motivate the [second-edition R–Y plan](V5_BUSINESS_SEMANTICS.md). R16–R24 extend K–Q with composed decisions, recovery, freshness and bounded work.

## 1. Decisions and acceptance criteria

Keep Swift, the single host SQLCipher writer, permanent local keys, per-account runtimes, encrypted disposable search, isolated provider, and serial delivery within each account. Do not introduce another authoritative store, general event sourcing, a package per service, or a wider dispatch pool. The failures occur even with one network write at a time because local acceptance remains available during I/O.

Three decisions govern every package:

1. **Preserve causality.** A request that may leave the device is not an editable draft. A later intent must survive every possible outcome of its predecessor.
2. **Prove coverage.** The writer identifies which changes a projection must cover. A caller's list of refreshed IDs and a consecutive revision number are not proof.
3. **Represent uncertainty.** Missing evidence neither authorizes an effect nor confirms success. A failure blocks only the operations that actually depend on that evidence, unless account authority itself is uncertain.

| Regression | Priority | Smallest passing trace | Owner and contract |
| --- | --- | --- | --- |
| R11 | P0 | Accept A, dispatch A, accept B, acknowledge A. B is recoverable and eligible after any applicable delay, not in flight under A. Deliver B, reopen, verify remote B and no orphan attempt. | L · I2, I3, I4, I6 |
| R12 | P0 | Dispatch trash, accept restore, observe remote trash, then pull. Restore remains actionable until confirmed; final local and remote states are active. A never-dispatched pair still cancels safely. | L · I2, I4, I8 |
| R13 | P0 | From five indexed active items, delete A without notification and deliver an old patch for B. Never certify five as current; after repair return the exact four remaining IDs. | M · I3, I5, I6, I9 |
| R14 | P1 | After a clean pull, fail each required observation independently. No green badge, completion announcement or successful handoff claim. A later complete sample restores the appropriate status. | N · I6, I8 |
| R15 | P1 | Omit Sends on three pulls with an otherwise verified personal edit. Confirm that edit exactly once in the deterministic fixture, keep dependent Send work pending, retain partial status and rescan, then recover on a complete pull. | O · I1, I4, I7, I8 |

The contract is conditional progress, not exactly-once execution by an arbitrary server. Once input stops changing and authorization, storage, execution time, transport and sufficient remote evidence return, each accepted intent must converge or reach a visible, actionable review state. No command may remain indefinitely in flight without a live owner. Rejection, explicit discard, conflict, uncertainty and confirmation are distinct outcomes.

## 2. Implementation sequence and ownership

| Package | Entry and work | Merge condition |
| --- | --- | --- |
| K · Test infrastructure | Start now. Build deterministic barriers, independent model and failing traces for R11–R15. | Each regression fails for the specified reason on the baseline. Land fixtures independently; land failing assertions with their fix, never disabled. |
| L · Storage and delivery | K command traces. L1 freeze claimed heads and preserve suffixes; L2 settle receipts and recovery; L3 audit every operation family. | R11/R12 and R10, cross-account isolation, crash matrix, and all mutation paths use the same rules. |
| M · Storage and search | K index trace. M1 reject unproven patches; M2 introduce bounded coverage plans and verified fast path. | R13, exact fresh-index oracle, restart, compaction, lost notifications and resource checks. |
| N · API and UI | K status fixtures. N1 unknown-state handling; N2 coherent samples and localized actions. | R14 and two-scene tests. Consume L/O reasons through the API, not storage inspection. |
| O · Protocol and scheduler | Specify scope fixtures alongside K. Enable after L has a single claim path. | R15, denial controls and restart across every trigger; R8 must still pass. |
| P · Core and composition | Extract policies as their tests turn green. Finish after L–O interfaces stabilize. | Old decision paths removed, typed account-bound capabilities and small doubles cover converted features. |
| Q · Qualification | Prepare independent fixtures early; rerun on the integrated candidate. | All enabled flows satisfy I1–I10 and [G1–G6](V5_DELIVERY.md#7-release-evidence-and-commands), or explicitly remain blocked. |

L, M and N can proceed in parallel after the K traces and shared contracts are agreed. One storage owner integrates transaction hooks, schema numbering and recovery. L supplies the immutable commit receipt; M defines the change information recorded by that same transaction. N can use fixtures before the real producers exist. O owns the only operation-to-evidence matrix. P must not hide behavioral changes inside bulk moves. Keep each integration buildable and record the exact tested revision and deviations.

**First implementation slice:** reproduce R11 and R12 through the real dispatch loop, then fix both with the same frozen-head rule. In parallel, stop M from advancing unproven coverage and N from interpreting errors as empty results. Do not postpone containment until a migration, UI redesign or performance optimization is ready.

## 3. K — Test the sequence, not just the callback

Extend [sync fixtures](../Tests/VaultSyncTests/SyncTestFixtures.swift), [deterministic simulation](../Tests/VaultCoreTests/DeterministicSimulationTests.swift), [search recovery](../Tests/VaultCoreTests/SearchRecoveryTests.swift) and [status doubles](../Tests/VaultViewModelsTests/V5ConvergenceSyncAndCapabilityTests.swift). The permanent regression suites use the `V5Consistency` prefix.

The reference model records an ordered list of synthetic user decisions, a separate fake server inventory, issued requests and confirmed observations. Derive expected visible state by applying accepted decisions to the confirmed base. Do not reuse the production coalescer, diff, search hashes or status reducer as the oracle. Compare values within tests; retain only counts, seed, barrier, minimized action sequence and outcome in logs.

Control the exact boundaries: before claim, after claim, after durable dispatch marking, after remote application with reply withheld, before and after local receipt, before index installation, before cursor advancement, and between status reads. At each relevant barrier inject another edit, reversal, cancellation, offline transition, expired lease, configuration replacement, lock/unlock, restart or storage failure. Use a fixed clock, explicit transport continuations and awaited teardown. A timeout bounds a stuck test; sleep is not a correctness oracle. Use actual macOS child-process exit and reopen for durable boundaries, not only thrown errors.

Assert after **each step** that the latest accepted input is recoverable, command ownership is unique, no old callback changes a successor, and no target reports more than it covers. After healing, assert exact inventory, retained reasons, visible state and request counts. Include controls where no fault is injected and where evidence remains insufficient. Shrink generated failures and keep the smallest counterexample as a permanent test.

## 4. L — Immutable claimed commands and ordered successors

Start at [outbox normalization and acknowledgement](../Sources/VaultCore/Storage/OutboxStore.swift), [attempt admission](../Sources/VaultCore/Storage/CommandAttemptStore.swift), [Send mutations](../Sources/VaultCore/Storage/SendStore.swift) and [operation handlers](../Sources/VaultCore/Sync/SyncEngine+Outbox.swift). The existing [superseded-update test](../Tests/VaultSyncTests/Phase2IncrementalSyncAndOutboxTests.swift) exercises storage CAS, not the full attempted-request lifecycle. Keep that coverage but change the active-claim expectation.

### One owner per fact

| Fact | Proposed representation | Rule |
| --- | --- | --- |
| Working state | Current encrypted local row, visibility or pending tombstone | Updated by acceptance; a receipt never replaces a later decision. |
| Confirmed base | Last verified server revision, mapping and required encrypted ancestor on the chain | Advance only from matching evidence. A newer working value is not a common ancestor. |
| Command | Ordered outbox ID scoped by account, kind and permanent local key | Freeze operation, payload, relational references and preconditions at claim. Never retarget a receipt. |
| Attempt | Unique attempt ID bound to the exact command and initiating context | One active attempt per chain. A retry is a new attempt, not a new user intent. |
| Receipt | Matching confirmation and its durable consequences | Commit mapping, base, successor readiness, issue, index invalidations and attempt settlement atomically. Do not retain an unbounded history. |

**Acceptance transaction.** Read the chain and attempt state in the same writer turn as the working mutation. Partition into a protected prefix and a never-attempted suffix. Freeze every claimed, uncertain, blocked, referenced or otherwise non-rewritable entry. An issue of `nil` does not prove that a row was never attempted. Append new input behind the prefix; coalesce only within a suffix whose operations are semantically equivalent after reduction. Never cross a receipt, dependency, authorization or lifecycle boundary. Check folder deletion, relational `folder_id` cleanup and bulk SQL, not just explicit editor calls.

| Trace | Allowed normalization |
| --- | --- |
| Unsent edits A then B | Keep B and the earliest valid ancestor, provided no receipt or dependency refers to A. |
| Claimed A then B then C | Keep A byte-for-byte and one unattempted successor C if safe. Never move A's attempt to C. |
| Claimed A then delete | Keep A and an ordered tombstone. A late acknowledgement may bind the target but cannot restore the working item. |
| Trash then restore, or archive then unarchive | Cancel only if both are unattempted, no intervening dependency exists and the final state equals the known starting state. Otherwise preserve order. |
| Create then delete | Elide only a provably unsent creation with no surviving dependents. A possible creation must be reconciled before remote cleanup. |
| Folder, text Send, password removal, collection and file effects | Use operation-specific equivalence, never assume commutativity. Keep the upload journal as the sole file authority. Require a confirmed parent before dispatch. |

**Claim and completion.** Keep the [writer permit](../Sources/VaultCore/Storage/SyncWritePermit.swift) and R10 deadline checks. The database, not the planner, decides eligibility. Validate chain head, exact input, context, prerequisites and scope evidence. Record possible dispatch before I/O. A dispatch handler returns a typed result, not just an affected ID. The writer must account for every claim, including cancellation, thrown storage errors and successful but superseded results.

| Outcome | Atomic transition and subsequent work |
| --- | --- |
| Matching success, no successor | Settle only the claimed head and its attempt; retain required receipts and confirmed state. |
| Matching success, newer intent | Retire the head; rebase the first unattempted successor against the verified reply without overwriting its body. If revision or ancestor is missing, require a fresh read before dispatch. Re-read the queue and wake eligible work. |
| Known not applied | Release the active attempt into scheduled retry with backoff and server floor. Never let a later edit bypass that floor. |
| Possible effect or lost acknowledgement | Retain the exact request and uncertainty. Verify by operation-specific evidence; never issue a blind second creation. Insufficient evidence leads to review. |
| Rejection or conflicting remote version | Retain input and conflicting evidence, block only its dependency chain and offer version-checked resolution. |
| Late, duplicate or retired callback | No business write. An authorized successor runtime recovers orphan attempts without stealing a live one. A crash after commit must not cause replay. |

**Storage exit test.** Reject any pending row whose current input differs from an active claim. Assert that a completed attempt cannot remain `inFlight` on a retained successor; queue idle requires no eligible head and no unowned active attempt. Test the reverse operation both before and after remote application, with and without a lost reply. Test rebase and delete across real reopen, same raw ID in other accounts/kinds, import receipts and provider inbox receipts. Never hold the writer across I/O.

## 5. M — Search coverage must name what changed

[Local refresh](../Sources/VaultCore/Core/VaultCore+SummaryAndSearch.swift) currently supplies IDs separately from the revision read at execution. [AccountEngine](../Sources/VaultCore/Core/AccountEngine.swift) must not infer completeness from adjacency. An old notification for B can otherwise claim a revision that actually deleted A.

**M1 containment:** if a patch lacks coverage evidence, invalidate readiness and request the existing single-worker reconciliation. Do not mark its generation current. Direct browse remains bounded; nonempty queries remain deferred rather than returning stale or unfiltered data. A user should not need to delete the index manually.

**M2 fast path:** reuse the bounded journal pattern in [ProjectionCursorStore](../Sources/VaultCore/Storage/ProjectionCursorStore.swift). Use a separate search journal namespace and applied cursor, not the `search_source_required` value or an AutoFill cursor. Keep the source revision, search-required revision, applied prefix, index pagination revision and materialization generation distinct. A recent-use-only transaction may create a legitimate gap in global revision numbers.

1. Every search-relevant host transaction records all affected local IDs, including deletions and pending-issue changes, together with the required high-water mark. Union nested writes and restore bookkeeping on savepoint rollback. Use a structural marker for unknown fan-out, folder/ACL changes or more than 64 distinct IDs. A newer change to the same ID must survive pruning an older prefix.
2. Under one writer snapshot obtain a plan for `(account, context, materialization, applied low, required high]`: complete changed set or rebuild. A notification only wakes the worker. If the journal is absent, compacted beyond proof or inconsistent with the index stamp, rebuild. Do not assume a missing row means an empty delta.
3. Read bounded source batches, validate revision during preparation and discard an invalidated plan. Update summaries, FTS and CJK postings in [the derived store](../Sources/VaultCore/Storage/SearchIndexStore.swift). Partial writes cannot certify coverage. Persist the captured high and materialization identity only after validating the covered plan. Rebuilds require exact membership checks, not only equal counts.
4. After the derived commit, conditionally advance the host cursor and prune only the captured covered prefix. Recheck context, low, generation and current source before advertising ready. A later write remains pending. Crash between stores, wrong file generation or a missing index forces reconciliation; a high host cursor alone never authorizes reads.

R13 controls: no delayed patch, delayed unrelated patch, missing deletion plus a same-count insertion, reversed callbacks, repeated edits to A, source changes during backfill, rollback, compacted marker at 64/65, cursor reuse, index replacement and restart at both commits. Compare exact ordered IDs, counts, pending flags, folder names and pagination against a fresh build. Preserve the [direct browse and search recovery](../Sources/VaultCore/Core/SearchRecovery.swift) contract and measure one-item edits separately from rebuilds.

## 6. N — Unknown is not success

[SyncStatusViewModel](../Sources/VaultUI/ViewModels/SyncStatusViewModel.swift) must not reduce a failed read to an empty array or a missing health response to `false`. Centralize the decision in [SyncStatusReport](../Sources/VaultCoreAPI/SyncStatusReport.swift). The [status screen](../Sources/VaultUI/SharedUI/SyncStatusScreen.swift), Settings, handoff feedback and accessibility announcements must consume the same decision.

- Give each configured source an explicit observation: not requested, loading, known value, or unavailable with a redacted reason. Only the composition root may designate a capability as not applicable. A missing service at runtime is not proof of success.
- Capture account, lease/generation, request sequence and sample revision. Read outbox, jobs, rescan and projection facts in one short consistent host read. Sample independent inbox and search sources separately, then recheck context and freshness. Discard older completions; retry a bounded number of times on change. Never combine old account data with a new result.
- Show fully synchronized only for a clean pull with no rescan, confirmed delivery, known empty unresolved work and current required local targets. Last known values may remain visibly stale; they cannot certify the new sample. Separate last attempted, last successful pull and last fully verified status. A partial pull is not a successful full refresh.
- An unavailable source offers a targeted read retry, not a mutation replay. Keep confirmed counts and known failures visible alongside unknowns. Clear sensitive state on lock and account switch. Keep aggregation linear in pending commands.

R14 matrix: independently fail pending commands, file jobs, snapshot, suggestions, search and inbox after clean, partial and not-yet-run pulls. Exercise first load, previous green, previous backlog, late success after failure, overlapping windows and recovery. Assert both the report and rendered EN/zh-Hans labels, VoiceOver, keyboard action and handoff message. No optimistic success while a required read is outstanding.

## 7. O — Authorize operations by dependency

Keep [scope observations](../Sources/VaultPrimitives/Protocol/SyncModels.swift) separate from [pull reporting](../Sources/VaultCore/Sync/SyncEngine+Pull.swift) and [dispatch](../Sources/VaultCore/Sync/SyncEngine.swift). Replace the all-or-nothing `partialPull` gate with one deny-by-default policy shared by automatic, manual, reconnect, push, foreground, import and fast-save paths. Do not merely remove the guard.

| Operation | Minimum positive evidence beyond current account authority | Missing evidence |
| --- | --- | --- |
| Personal update | Matching item, verified personal ownership, edit permission, safe field representation, usable base/revision, resolved affected folder | Fetch item or relevant inventory; no write on ambiguity |
| Personal folder create | Valid unsent create, permitted personal namespace and no unresolved parent or prior effect | Wait for prerequisite or review |
| Organization mutation | Item, confirmed active membership, applicable keys, collections and operation-specific rights | Withdraw restricted access as required; block affected chain |
| Delete, restore or visibility | Confirmed target, allowed transition, current lifecycle and conflict checks | Reconcile first; a missing record alone does not authorize a destructive operation |
| Attachment or file Send | Confirmed owner where applicable, verified reservation, rights, key context, staged bytes and operation-specific receipt | Remain staged or under review; metadata does not prove upload |
| Text Send edit or revocation | Verified identity, publication state, current permissions and applicable version | Defer Send work, not independent personal edits |
| Lost creation or omission deletion | Complete matching enumeration, supported representation, no ambiguity; creation needs a unique qualifying match | Never infer deletion or confirmation; retain rescan |

Treat invalid session, mismatched subject/route, unresolved account-key compatibility or inability to persist outcomes as global stops. A valid response with missing Sends is not a global identity failure. A known revocation takes precedence over cached success. Read-only verification may obtain missing evidence but must not itself replay mutations.

Bind each decision to the captured context, operation/command, required scopes, source versions and relevant access generation. Recheck mutable facts in the same claim transaction. Evidence expires on conflicting changes, restart or route replacement. Persist rescan obligations and reasons, not bearer material or raw responses. Initially keep the conservative global watermark invalid until all required scopes are complete. Add independent watermarks only with separately proven server semantics. Distinguish deliberately unrequested, unsupported and temporarily missing scopes; bound repeated probes, respect server delays and surface persistent incompatibility without a hot loop.

R15 negative controls: missing item, ambiguous folder, denied membership, unsupported replacement field, changed route between plan and claim, expired session, early retry and unknown POST. Verify zero forbidden effects, exact allowed requests, no omission delete and durable partial status after restart. Recovery must not depend on a new push.

## 8. P–Q — Integration, rollout and release

**P ownership.** One repository owns acceptance, claim, receipt and invalidation transactions. One pure reducer owns suffix normalization; handlers translate wire results rather than rewriting the queue. One search planner certifies prefixes. One status reducer classifies evidence. One operation policy decides prerequisites. Bind feature capabilities to the originating account at composition; use typed local and remote targets at critical boundaries. Keep protocol DTOs independent. Remove superseded branches and redundant adapters only after caller and test migration. File counts are not an exit criterion.

**Persistence decision.** Begin with existing ordered `outbox` rows, `command_attempt`, `entity_binding`, `projection_change` and `projection_cursor`. The attempt foreign key cascades on command deletion, so deleting a protected row is not a cancellation mechanism. Do not mutate referenced receipt targets. Validate journal namespaces against all readers and pruning paths. If an invariant cannot be represented, require a separate storage decision covering ownership, transaction, restart, pruning and activation before allocating a schema version. Do not silently reinterpret a pre-fix orphan as unsent. Use fresh synthetic stores; no automatic conversion, reset or downgrade of an installed vault.

**Rollback.** Stop affected dispatch, retain protected inputs, require reconciliation and use conservative status. Disable the search fast path in favor of rebuild; restore whole-account deferral if scope approval is unsafe. Never restore mutable claimed rows or green-by-default status. Compare pure plans offline only. After new acceptance or an external effect, repair forward from the active authority; never replay against a second store. Follow the [cutover rules](V5_DELIVERY.md#3-cutover-interruption-and-rollback).

**Q verification.** These baseline commands exist now. Run on an isolated development checkout with local dependencies available. Record selected cases; a zero-match result is not a pass.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
unset OPENVAULT_INTEGRATION_URL OPENVAULT_TEST_RELOCATION OPENVAULT_SCALE
swift test --disable-automatic-resolution --filter 'V5Convergence|V5CommandAttemptTests|Phase2IncrementalSyncAndOutboxTests|SearchRecoveryTests|DeterministicSimulationTests'
swift test --disable-automatic-resolution
./Scripts/verify-security-boundaries.sh
```

After K lands, run `swift test --disable-automatic-resolution --filter V5Consistency` and verify R11–R15 are actually selected. Require three consecutive standard runs on the integrated candidate plus the [fault matrix](V5_DELIVERY.md#4-fault-model-and-acceptance-tests), [scale and transfer commands](V5_EVIDENCE.md#convergence-reproduction), unsigned host/provider builds and UI regression. Measure performance separately from concurrent builds. Compare writer wait, local acceptance P95, queue drain, search repair frequency, memory and two-account interference against the [existing budgets](V5_DELIVERY.md#5-performance-and-resource-gates). Do not relax thresholds to clear a run.

Use only approved disposable fixtures for [live interoperability](V5_INTEROP.md). Retain negative results, including the two older-server failures. Independent client, signed device, lifecycle, accessibility and distribution evidence remain separate requirements. Record commit, date, environment, fixture, command, expected/actual result, skips, failures, scope and owner in the evidence log. No real secrets, user data, raw identifiers or payloads. No external submission without authorization.

**Stop conditions:** any lost accepted successor, duplicate ambiguous effect, stale write, false covered prefix, false success, unauthorized dispatch or unexplained non-progress blocks the affected rollout. K–P development completion requires passing R1–R15 for the enabled behavior and no unresolved invariant violation. It does not confer release qualification; any missing mandatory G1–G6 evidence remains blocking.
