# OpenVault v5: business semantics and recovery closure — second edition

**Proposed, 2026-12-15 · Packages R–Y · Regressions R16–R24 · Invariants I1–I15.** This edition supersedes the plan at `476d5fc`, not the v5 architecture. It is not an implementation or release decision. [R16–R22 observations at `0fe8668`](V5_EVIDENCE.md#business-semantics-review--2026-12-15) and [R23–R24 observations at `476d5fc`](V5_EVIDENCE.md#second-edition-review--2026-12-15) are experiments, not permanent passing tests. Keep the [v5 contract](ARCHITECTURE_V5.md#non-negotiable-invariants), [R1–R7 and G1–G6](V5_DELIVERY.md), [R8–R10](V5_CONVERGENCE.md) and [R11–R15](V5_CONSISTENCY.md) in force.

**What changes:** S must prove field-level equivalence and capture pre-head facts. T must establish freshness before skipping a read and application before advancing coverage. U must name the exact decisions a resolution consumes. V must distinguish callers, executions and observations. W must recover both command checks and scope repairs. X must bound work actually started. R owns the storage and evidence gates; Y verifies the combined result.

## 1. Decision and acceptance criteria

Keep the five libraries, one authoritative SQLCipher writer, permanent local keys, account runtimes, serial per-account command delivery, separate upload journal, disposable encrypted search and isolated AutoFill provider. Do not add an event store, shard accounts, widen dispatch concurrency or authorize installation changes. The missing distinction is between **what the user accepted**, **what a particular request can establish** and **what is still owed after it completes**.

An accepted decision must either survive, be superseded by an equivalent later decision, be explicitly discarded after review, or have a matching confirmation. When input stops and sufficient authority, evidence, execution time, storage and connectivity return, every chain must converge or offer a meaningful, bounded review path. A permanent inability to verify is not permission to repeat an effect. An empty queue alone is not convergence.

| ID | Priority | Required exit test | Contract |
| --- | --- | --- | --- |
| R16 | P0 | Keep a protected offline text Send protected through edits, folding, restart and confirmation. No weaker intermediate publication or premature sharing. | S · I2, I3, I4, I8, I11 |
| R17 | P1 | Without remote competition, edit then trash/archive delivers in order and ends edited and hidden on both sides. True divergence still blocks. | S · I2, I4, I7, I11 |
| R18 | P1 | Pending A does not hide deletion of B in a received inventory. After polling, reopen and offline read, B cannot appear published. Failed application prevents certification. | T · I3, I5, I7, I8, I12 |
| R19 | P1 | Every decision has its advertised result after a second sync and reopen. Copy yields a distinct identity; adoption removes the rejected value without losing successors. | U · I1, I2, I4, I6, I8, I13 |
| R20 | P1 | Retry cannot restore green early. A late result cannot clear a newer failure, stop another request's indicator or announce completion. | V · I6, I8, I12 |
| R21 | P2 | Inconclusive command checks back off across restart and park. Scope repairs survive an empty queue without hot retries or starvation. | W · I4, I6, I8, I14 |
| R22 | P2 | Import in batches of 64, 65 or 250. Bound scans and aborted work, not just completed passes. Verify exact final results and recoverable intermediate reads. | X · I3, I5, I9, I10, I15 |
| R23 | P1 | With an unchanged account marker, no local work and a missed push, an unproven scope is still checked; a remote-only deletion cannot remain certified. | T · I5, I7, I10, I12 |
| R24 | P1 | A single-item event cannot certify a previously unverified account, advance its full-pull time or erase a broader failure. | V · I6, I8, I12 |

**First slice:** freeze the failing R16 example in a real host test. Until equivalence is proven, reject an unsafe fold before acceptance or retain the intent and hold publication for review. Do not send a weaker intermediate creation with a plan to repair it later. This is a proposed containment gate, not a claim that the baseline has it.

## 2. Work packages and ownership

| Package | Owner and implementation boundary | Dependencies and merge gate |
| --- | --- | --- |
| R | Testing + storage: I11–I15, independent oracle, evidence and persistence decisions | R0: capture R16–R24 and freeze cross-package contracts. Storage gate: demonstrate durable representations or block the affected path. |
| S | Domain + storage: field composition, protection and pre-head facts | Start R16 containment with R0. Enable folding only after the storage gate, R16 and R17. No alternate fast-save reducer. |
| T | Pull + Send storage: freshness policy, per-entity application receipts | Develop against R0 fixtures; integrate S's frozen inputs. Pass R8, R15, R18 and R23. |
| U | Core API + UI: scoped decisions, successor ownership and typed results | Define offers with R0. Enable after S and T; require R19 with successors and crash recovery. |
| V | Supervisor + UI: execution ownership, coverage types, snapshot and event ordering | Prototype with R0. Integrate T/U/W before the final R20 and R24 matrix. |
| W | Scheduler + storage: command checks and independent scope repairs | Use T's receipts and U's reasons. Gate on durable budgets, restart, R10 and R21. |
| X | Import + search: bounded coordination and source work | Independent after R0. Pass R22 on clean and populated stores; preserve R6, R7 and R13. |
| Y | Integration + qualification: combined fault, workload, host/provider and UI evidence | All producers integrated on one candidate; document deviations and open gates. |

R0 is the shared contract milestone within package R, not a regression number. After R0, S/T/V/W/X can proceed in parallel using small doubles. The P0 containment does not wait for unrelated schema or UI work. No durable producer ships before its storage gate. One writer owner integrates shared SQL, schema decisions and commit receipts. U owns the action vocabulary; V owns presentation, not action eligibility. Package letters identify work, not additional Swift packages. Keep changes buildable and separate policy changes from file moves.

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

### Evidence contract

Evidence is a typed answer to one question, not a universal success flag. Every producer specifies **subject** (account, scope, kind, permanent key), **context** (profile, subject binding, route version and runtime generation), **version** (input, ancestor or covered prefix), **authority** (who observed or committed it), **coverage** (what was established), **freshness** (time or version limit), **invalidation** and **recovery**. Omit inapplicable dimensions explicitly. Use small domain types, not one nullable bag. Persist recoverable facts, not a reusable permit. Revalidate current authority at each effect and commit.

| Producer | What it can certify | Invalidation and next step |
| --- | --- | --- |
| S / writer | Equivalence of a specific editable tail on a specific base | Claim, edit, parent or rights change: discard plan and reread |
| T / pull writer | Application of named scopes at captured source versions | Expiry, missed continuity, generation mismatch or partial commit: invalidate affected proof and schedule repair |
| U / resolution writer | Exact reviewed input consumed and any new work created | Changed chain, expired offer or new remote evidence: issue a new offer |
| V / account runtime | Execution phase and the coverage actually returned | Replacement, sequence gap or late event: reload current snapshot |
| W / scheduler writer | Eligibility and progress of one outstanding obligation | Stale check token: ignore result and reload budget |
| X / index worker and writer | One certified source prefix on one materialization | Newer change, missing journal or replaced index: replan from the writer |

Never widen scope by combining unrelated successes. A receipt may contribute to a larger claim only when every required dependency has compatible, current evidence. A newer narrow observation invalidates contradictory older facts, not an unrelated failure. Reopen without valid proof means unknown, not absent.

### Mandatory storage gate

**Decision recorded:** the [storage decision](V5_STORAGE_DECISION.md) selects host 12 for implementation and retains search 5. The [isolated candidate results](V5_EVIDENCE.md#storage-decision--2026-12-15) answer the representation question below. The [follow-up review](V5_STORAGE_DECISION.md#review-of-the-decision-at-888a0ee) retains the version decision but rejects direct adoption of the candidate DDL. The [host schema 12 plan](V5_SCHEMA_12.md#1-delivery-sequence) maps the producer contracts to H0–H7. The running formats remain 11/5. Production writer integration, activation and the per-producer acceptance tests remain required.

[Host schema 11](../Sources/VaultCore/Storage/SchemaMigrations.swift) and search schema 5 are the starting point, not constraints on correctness. R must produce a checked representation decision for each row below before its producer can ship. Keeping the same SQL columns while changing the meaning of durable payloads still requires a format and activation decision.

| Durable fact | Baseline capability and gap | Required decision and lifetime |
| --- | --- | --- |
| Intent envelope (S/U) | Ordered rows, parent, revision and encrypted ancestor exist. The [current ancestor encoder](../Sources/VaultCore/Core/VaultCore+SyncAndHandoff.swift) does not encode both lifecycle axes. | Bind field operations and required pre-head facts to an immutable command version. Keep until confirmed or explicitly consumed. A tombstone cannot depend on the removed working row. |
| Scope coverage (T) | `sync_state` has one account marker and full-pull time. `send_cache_state` has generation and completeness, not per-scope freshness provenance. | Store the covered version, basis, completeness, validity and outstanding reason per required scope, or prove an equivalent conservative strategy that never reuses unknown evidence. Retain repair debt across an empty queue. |
| Verification obligation (W) | `command_attempt` records effect history and a deadline, and cascades on command deletion. It cannot by itself represent independent scope debt or a verification budget. | Two ownership keys: command version or account + scope. Store the check generation, progress state, reserved round, eligibility, server floor and review reason. Retire only with matching resolution, coverage or authorized removal. |
| Resolution result (U) | A runtime ticket alone cannot distinguish a lost local response from an uncommitted decision. | Make consumption and creation atomic. Prove idempotence using durable command/receipt identities or add a bounded decision receipt. Rebuild offers after restart; never reuse expired authority. |
| Runtime observations (V/X) | Request membership and bulk suppression are not authoritative inputs. | Reopen unverified, recover durable obligations and index journals, and discard view sequences and bulk holds. Never persist a green badge. |

For each representation, prove round-trip fidelity, atomic updates, rollback, process exit, bounded pruning, lock/unlock, sign-out and reauthentication, route replacement, relocation and removal. No plaintext, unbounded history, shadow writer or repurposed retry counters. Keep historical intent on loss of authority; rebind only after verified continuity. A scope repair alone must not trap a settled account on the device; removal must still protect unique input and retire obsolete schedules. Old callbacks cannot recreate removed obligations.

**Decision rule:** if a representation cannot pass these tests, block the affected feature and require a separate host storage decision specifying keys, constraints, indexes, writer ownership, activation, crash recovery, pruning and rollback before allocating a schema version. No schema number, DDL, installed-store conversion, reset or legacy fallback is approved here. Lost prior intent is not reconstructible by assumption; require review. Scheduling alone does not justify a search schema change.

## 4. S — Preserve intent across edits and lifecycle changes

Start at [Send acceptance](../Sources/VaultCore/Core/VaultCore+Sends.swift), [Send storage](../Sources/VaultCore/Storage/SendStore.swift), [suffix reduction](../Sources/VaultCore/Storage/OutboxSuffix.swift), [known non-effect retirement](../Sources/VaultCore/Storage/OutboxStore.swift) and [conflict checks](../Sources/VaultCore/Sync/SyncEngine+Pull.swift). Apply one policy to ordinary drafts, replacements after definite non-delivery, tails behind frozen heads and recovered drafts. Keep protocol DTOs independent from the domain decision.

### R16: field operations before request construction

Represent each editable field as keep, replace or explicit clear where supported. Reject unsupported transitions. Resolve keep against the immediately preceding accepted intent, not just the last published state. A new creation has no remote value to inherit. A published update may use protocol omission only when the predecessor is confirmed and omission is known to preserve the value. An unchanged server protection indicator is not the material for setting a new value.

For one field in an editable interval, compose from left to right. Keep means inherit from this exact predecessor; it does not reread a changing server value. Distinguish an explicit clear from a missing or unsupported field. Unknown input is not a fourth editable operation: stop reduction and retain evidence.

| Earlier operation | Later Keep | Later Replace B | Later Clear |
| --- | --- | --- | --- |
| Keep | Keep | Replace B | Clear |
| Replace A | Replace A | Replace B | Clear |
| Clear | Clear | Replace B | Clear |

All nine cells require `apply(base, compose(a, b)) == apply(apply(base, a), b)` for every supported starting value, including absence. Test associativity only inside a legal fold interval. A claimed, uncertain, reviewed, receipt-linked or dependency-bearing command ends that interval. Equal final values do not permit a different externally visible transition. When neither folding nor separate delivery is safe, hold the affected publication rather than weaken the first effect.

| Accepted sequence | Required semantic result |
| --- | --- |
| Protected draft → content-only edit | Latest content and original protection in the first publishable creation |
| Replace → keep, including two unposted updates | Keep the pending replacement, not the older remote value |
| Replace → explicit clear → keep | Clear only through supported semantics; do not restore an earlier replacement |
| Clear → replace → keep | Final replacement wins; an older removal receipt cannot erase it |
| Possible creation → edit or revoke | Verify the immutable head first. Preserve the successor; never synthesize a second creation. |
| Unknown encoding, missing prerequisite or ambiguous predecessor | Retain encrypted input, withhold the affected action and offer review |

For every reduction, require the same final fields, lifecycle, externally observable protection, ordering, dependencies, receipt targets and retry floor as the unreduced decisions. If equivalence fails, do not fold. Compare the optimistic view, durable queue, reopened state, outgoing semantic effect and fresh server read in tests without printing secret material. Verify both creation and published updates, including no change, explicit removal and replacement. For an unverified protection change distinguish the last confirmed publication from the requested one; never advertise the requested protection or enable sharing on that basis alone. File bytes remain under the upload journal.

### Publication policy

Core computes the effective share capability at read and action time. Separate the last confirmed publication from the working preview. Apply the strictest outstanding row across the chain, including failed changes. A cached URL or a prior successful receipt is not an independent grant.

| Situation | New share/copy actions and display |
| --- | --- |
| Unpublished draft, uncertain creation, unverified file or stale publication evidence | Disabled. Show draft, verifying or unknown; never describe it as published. |
| Confirmed, eligible publication with content-only edits pending | May share the previously confirmed version only with an explicit label that recipients may see the old content. If the versions cannot be distinguished, disable. |
| Pending change to protection, expiry, access limit, visibility or comparable access policy | Disabled until that change is confirmed or explicitly discarded and current publication is verified. Keep the last confirmed facts separate. |
| Disable or revoke requested, failed or uncertain | Disabled. State that the prior remote publication may still be active; local discard is not remote revocation. |
| Confirmed current publication with no restrictive change | Allow only under the confirmed current policy. Expired, disabled, revoked or otherwise ineligible publications stay unavailable. |

This tightens the [R5 pending-update fixture](../Tests/VaultCoreTests/R5SendPublicationAndRecoveryTests.swift), which currently expects the old link even after a local disable. Split it into content-only and access-changing controls. Preserve R5's confirmed identity and no-premature-revocation assertions; do not infer eligibility from `updatePending` alone. Test editor, detail, list, copy, share sheet and action revalidation after a newer edit. Compare synthetic semantic intent and matching receipt; a server presence indicator alone does not prove a specific replacement took effect.

### R17: compare the head, not the future

1. Capture an operation-specific precondition in the acceptance transaction: account, kind, permanent key, predecessor version, confirmed remote revision, deletion and archive axes, parent, ownership and encrypted ancestor as required. Distinguish known absence, unknown and not applicable. For a successor whose predecessor is not confirmed, record the dependency and expected transition, not a speculative server revision. Working state is the result of all accepted decisions. Edits may retain the earliest valid ancestor but cannot cross a lifecycle, dependency, receipt or rights boundary.
2. On full pull and [single-item refresh](../Sources/VaultCore/Sync/SyncEngine.swift), compare the remote target with the expected pre-head facts. A later local trash, archive, move or tombstone is not a competing server edit. Never ignore actual remote lifecycle or permission changes merely because a successor exists.
3. Rebase only the first eligible successor from a matching receipt. For a void or incomplete reply, require a fresh observation before a version-dependent write. A merge must preserve the unattempted suffix and working body; if equivalence is not proven, review the affected input without discarding it.
4. Test edit → trash/archive, hidden → restore/unarchive → edit, edit → move → delete, pre-dispatch cancellation, in-flight reversal and lost receipt. Positive controls must drain without manual review after healing; negative controls must not overwrite an independent edit or revoked membership. Reopen before and after each receipt and assert exact remote values, not just an empty queue.

The historical precondition describes what was true, not what is allowed now. Recheck current rights, binding and parent at claim. A fresh snapshot may establish a missing base only with matching evidence; never derive it from today's working row. Exercise both lifecycle axes independently and together, including reopen after deleting the working row. An unavailable precondition must not become a permissive default.

## 5. T — Verify freshness and actual application

### R23: shortcut eligibility before reading

A matching account revision is evidence only for scopes covered by the tested server contract. Maintain a capability matrix by server family, tested version, endpoint and operation in the [scope freshness qualification record](V5_INTEROP.md#scope-freshness-qualification). Unknown or changed capabilities default to explicit enumeration. No broad revision authority is inferred from one successful round trip.

| Basis | When a read may be skipped | Required fallback |
| --- | --- | --- |
| Verified revision | A previously committed complete base exists, the applicable marker matches and all tested changes for this scope advance it | On discontinuity, changed profile, unknown version or missing marker, enumerate |
| Bounded freshness | A documented per-scope age limit has been approved, the last applied observation is within it and no invalidation exists | Label cached facts as of the prior observation. Expiry, clock ambiguity or an untrusted restart requires revalidation. No implicit default TTL. |
| Explicit enumeration | Never on account revision alone | Read the relevant authoritative inventory or a full response covering it; otherwise retain repair debt |

| Scope | Initial rule until qualification |
| --- | --- |
| Items and folders | Require enumeration unless create, edit, move, lifecycle and deletion coverage are proven for the specific scope. |
| Sends | Enumerate independently or through complete sync. Verify create, edit, protection changes, expiry and removal separately. Local expiry can restrict sharing but cannot prove remote removal. |
| Memberships, collections and policies | Require current applicable evidence for restricted operations. Neither unchanged personal items nor a cached age allowance proves present rights. |
| Attachments and file Sends | Distinguish metadata from confirmed binary state. Never substitute a scope marker for an upload receipt. |
| Other configured scopes | Document a basis and supported shape or leave the scope unverified. A genuinely unconfigured capability is not a runtime read failure. |

Before the [early return](../Sources/VaultCore/Sync/SyncEngine+Pull.swift), derive the required scope set from the operation and configured account. Every required scope must have an applicable current basis, no contradictory hint and no outstanding repair. Otherwise refresh missing scopes; an independent verified scope need not be reread. Maintain R10 deadlines and do not suppress due delivery. Forced full refresh bypasses local freshness optimizations, not server delays. An unexpired cached observation cannot advance the last full-pull time. Invalidate on relevant push, continuity loss, changed route or identity, capability change, incomplete application or conflicting local generation. Never advance a marker based on the time a request finished.

**R23 exit:** include zero pending work, a missed push, an unchanged marker and a remote-only mutation in each required scope. Compare ordinary and forced pulls, reopen and offline presentation. Test an unproven server, an approved age boundary immediately before/at/after expiry, and a verified unchanged control that actually skips the covered read. A marker contract contradicted by a later observation must be withdrawn for that scope, not silently renewed. Record a mock-only result separately from a pinned live capability.

### R18: application after reading

R18 requires separate decisions for **enumerated**, **decoded**, **applied** and **eligible to dispatch**. The [pull engine](../Sources/VaultCore/Sync/SyncEngine+Pull.swift) prepares a typed scope plan. The [writer](../Sources/VaultCore/Storage/SyncCommitStore.swift) returns the application result in the same transaction as the data and watermark. [Delivery evidence](../Sources/VaultCore/Sync/DeliveryEvidence.swift) remains a separate, shorter-lived grant. A local coverage failure never broadens that grant.

| Scope result | Coverage consequence |
| --- | --- |
| Applied | Certify only the committed inventory at its captured version. |
| Applied with pending overlay | Certify inventory application only if every change and omission is accounted for and all unresolved differences are durable. Delivery may still be pending. |
| Deferred for local change / stale generation | Replan or retain repair debt. A current cache return is not a receipt. |
| Deferred for missing evidence / incomplete inventory | Retain safe positive changes only. No omission delete, clean shortcut or success for that scope. |
| Commit failed | Roll back attempted application and watermark together. Preserve the pre-read rescan obligation; do not dispatch on a failed commit. |
| Not requested | Establish nothing new. Reuse an older proof only if independently valid under R23. |

Compute the global result from the committed scope receipts, not decode warnings alone. Keep confirmed remote facts, accepted changes and the optimistic presentation separate. In particular, [local fields paired with a server revision](../Sources/VaultCore/Storage/SendStore.swift) are not a remote ancestor. Test a remote edit of pending A as well as deletion of independent B. A's conflicting version must remain distinguishable after cache eviction and restart.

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

Fetch evidence outside the writer. Revalidate the offer, permissions, parent dependencies and chain inside one transaction. Apply the remote base, preserve or separately review successors, settle only the explicitly reviewed scope (the head by default), update indexes, receipts and obligations together. A copy uses a fresh local identity and independent create; a reviewed replacement uses a fresh command with the verified ancestor. If the remote state cannot be obtained, leave the decision pending or unavailable, never return success with stale local data. Do not claim a server-side CAS where none exists.

### Decision scope and successor ownership

An offer names the exact ordered command versions consumed, the last included version, the source identity and any new identity. Never substitute the current display row for the reviewed state. Revalidate before commit; a changed chain invalidates the offer, including newly appended work. A retry of an already committed decision returns its prior result or a verified already-consumed result, never a second copy.

| Scope | What is consumed | What remains |
| --- | --- | --- |
| Head only (default) | Exactly the reviewed head. A copy contains only that decision applied to its verified base. | All successors stay on the original identity. Rebase only on proven equivalence, otherwise review separately. |
| Reviewed prefix | The explicitly displayed contiguous prefix through a named version | The tail remains on the original identity. No implicit child, receipt, file or organization reassignment. |
| Entire reviewed chain | Every version shown in the approved snapshot, with explicit consequences | No unseen decision is included. If the snapshot changes, require a fresh offer. |

Offer a wider scope only if its state is reconstructible, permissions permit it and no active attempt or unresolved possible effect would be erased. For conflict A → later edit B → archive C, a head-only copy contains A; B and C remain on the original. A copy of the complete reviewed state must include the reviewed effects of B and C or be unavailable. Do not copy a tombstone or imply that a new folder owns the original children.

### Result contract

| Result | Meaning and next action |
| --- | --- |
| Adopted remote | The verified base is installed and the rejected decision retired. Report remaining overlays separately. |
| Local copy queued | The fresh working identity and create are durable. Do not claim remote publication. |
| Replacement queued | The prior decision is superseded by a reviewed command on a verified base. Preserve applicable retry floors. |
| Review required | No stale decision is applied. Return either an updated offer or a specific reason and next check. |
| Remote effect uncertain | Preserve the exact input and schedule verification, not replay. |
| Converged | Matching confirmation and application exist for the reviewed scope with no remaining related debt. This is not an account-wide success. |

Return the scope, affected identities, pending reasons and receipt identity in a redacted result. Distinguish local acceptance, remote confirmation and derived refresh. A disappeared row is not sufficient proof of any one outcome. Test a crash after committing a copy but before returning its result, then retry the same decision after reopening. Assert one new identity and at most one creation effect in the controlled fixture.

**R19 exit:** run both folder decisions against actual external revision advancement. Inspect the immediate working value, durable work and wake plan, then sync twice, reopen and read both inventories. The original conflict must not recur on unchanged evidence. Repeat with a newer local edit during review, lost response, missing target, blocked dependency, stale ticket, double tap and another window. A genuine subsequent remote change may require a new review with a new reason.

## 7. V — Order requests as well as observations

### R20: one terminal record per execution

| Identity | Owner | Ordering and lifetime |
| --- | --- | --- |
| Request ID | Calling entry point | One user, scheduled or push request. A caller can detach without cancelling other waiters. |
| Execution ID | [Account supervisor](../Sources/VaultCore/Sync/AccountSyncSupervisor.swift) | Runtime epoch plus monotonic sequence for one actual operation. Coalesced callers share it; a queued follow-up gets a distinct sequence. |
| Observation ID | Scene status model | One read sequence bound to account, runtime and execution snapshot. Cannot order network work. |

Core owns the account's current snapshot. Move authoritative [completion handling](../Sources/VaultCore/Core/VaultCore+SyncAndHandoff.swift) inside the shared execution boundary. Publish one started transition and exactly one terminal record (success, failure, cancelled or superseded) for each started execution, including background and [push](../Sources/VaultCore/Core/RealtimePushCoordinator.swift) paths. Fan the result out to waiters; do not finalize again per caller. Deduplicate the direct return and event by execution ID. A caller cancellation is not an execution failure. If the last caller detaches, track any outstanding effect until settlement or durable uncertainty. No prior runtime can publish into its replacement.

Register each observer and capture an initial snapshot plus event sequence in one serialized operation. Deliver only subsequent transitions, or subscribe first, buffer, read a versioned snapshot and replay newer events. On a sequence gap, reload; do not infer completion. Bound the buffer and use invalidation plus reread on overflow. Joining during a running operation must neither miss its terminal event nor report the previous green result.

The [view model](../Sources/VaultUI/ViewModels/SyncStatusViewModel.swift) tracks its outstanding caller IDs, Core's ordered execution snapshot and the scene's sample sequence separately. Never compare caller UUIDs for ordering or treat cancellation of a waiter as a terminal execution event. The [report reducer](../Sources/VaultCoreAPI/SyncStatusReport.swift) receives request phase explicitly. On start, invalidate current success synchronously before suspension. Keep historical timestamps visibly historical. Settle only the matching operation. Ignore stale results for the current headline, error, timestamps, handoff and announcements; retiring an older operation cannot clear a newer busy indicator. If an older operation can still change state, require a fresh sample after it settles.

A current green result requires no outstanding relevant request or follow-up, a current clean completion, verified host and independent sources, no rescan, confirmed delivery and current projections. Failure, unknown or cancellation without verification cannot resurrect earlier green. A read-only status retry must not replay a mutation. Clear state on lock and account switch. Keep aggregation linear in pending work.

**R20 exit:** success → failure → paused retry; A starts → B fails → A succeeds late; reverse the completion order; cancel one shared caller; deliver push while sampling; lock and reopen in another scene. Exercise the public view model and real serialized supervisor separately. Check headline, progress, error, times, Settings, handoff, EN/zh-Hans labels and accessibility announcements at each barrier. Assert that the next genuinely successful sample restores success.

### R24: success has a scope

Extend the [outcome contract](../Sources/VaultPrimitives/Protocol/SyncOutcome.swift) with an explicit kind, scope evidence and execution reference. Counts, empty warnings and `skippedUnchanged == false` do not imply full coverage. The host, status reducer and both platforms use the same classification.

| Kind | What it can establish | Effect on account status |
| --- | --- | --- |
| Full inventory | T's complete application of all required scopes | Only a clean full application advances the last successful full-pull time. Green still requires the other verified sources. |
| Verified unchanged | A prior complete proof remains valid under R23 for every required scope | May renew verification time, not full-pull time. No new proof without a prior complete base. |
| Incremental items | Only named items and versions | Update those observations. Never create global coverage or erase a broader failure. |
| Scope refresh | Only the enumerated and applied scope | May close that scope's repair debt, never certify the rest by itself. |
| Delivery only | Specific effect receipts and pending work | Update delivery, not pull success. |
| Verification only | Matching confirmation or remaining uncertainty | Update the obligation, not pull success. |
| Projection repair | Applied local target prefix | Update that target, not remote freshness. |

An execution can return several typed facts. Keep the latest result per applicable scope and the latest account-wide attempt separately. A narrow success may retain a still-valid full proof, never manufacture one. A narrow failure invalidates affected claims. Preserve historical full-pull time across retries. Advance the fully verified time only when all required facts are current and compatible; never announce a new full pull after a local-only repair.

**R24 exit:** emit incremental success with no prior full proof, after full failure, during full refresh, after proof expiry and with an existing valid full proof. Verify no false timestamp advance, failure clearing, global certification or duplicate announcement. Add a real host push-path test in addition to a view-model double. Coalesce two callers, cancel one, join a new scene between snapshot and completion, inject duplicated and dropped events, and assert one host finalization and at most one announcement per observing scene. Use barriers instead of fixed delays in the [two-scene tests](../Tests/VaultViewModelsTests/V5ConsistencyStatusTests.swift).

## 8. W — Bound verification without replay

[Wake planning](../Sources/VaultCore/Storage/CommandAttemptStore.swift) owns durable eligibility. [Local delivery](../Sources/VaultCore/Core/LocalDelivery.swift) owns at most one cancellable timer per runtime. Use the earliest eligible deadline across independent work, including coverage repairs without a queued mutation. Recheck in the writer. Keep the existing transport retry and server floor; read verification is not an effect attempt.

| Per-obligation outcome | Next decision |
| --- | --- |
| Confirmed, explicitly resolved or superseded | Retire the matching obligation, wake eligible successors |
| Relevant new evidence | Re-evaluate that chain once; reset only if it materially advances verification |
| Transport failure, throttling, invalid authority | Apply the existing classified delay or stop; never shorten the server floor |
| Successful read, same unresolved evidence | Persist no-progress backoff; unrelated success or account revision churn does not reset it |
| Exhausted command checks | Park for review with a specific reason and read-only check action; no automatic mutation replay. Scope repair moves to the slow schedule instead. |

### Two independent obligations

| Kind | Identity and owner | Initial automatic policy after first due check |
| --- | --- | --- |
| Command verification | Account, kind, permanent target, immutable command version and evidence generation. Retire atomically with the resolved command. | Wait 2, 4, 8, 16, 32, 64 and 128 seconds before rounds two through eight. After eight unchanged rounds, park for review, not replay. |
| Scope repair | Account, scope, applicable profile and coverage generation. No command FK. Create with failed/deferred coverage or retain the pre-read obligation. | Retry after 1, 5, 15 and 60 minutes, then at most once per six hours while eligible. Keep visible debt and a manual read path until covered. Never clear because a command drained. |

The command schedule totals 254 seconds of waiting before round eight without jitter, server delays, initial eligibility or I/O. These are initial policy parameters, not a universal timeout or guarantee of background execution. Apply bounded nonnegative jitter, transport backoff and the longest applicable server floor. Persist absolute eligibility, sleep monotonically and recheck in the writer. Do not replay missed intervals in a burst after suspension. Explicit reads can bypass local no-progress delay, never a server floor or current authority. They cannot replenish the automatic budget simply by being requested.

**Progress** means settlement, a verified prerequisite becoming available, or a strict reduction of uncertainty for this obligation, such as eliminating a previously plausible candidate using authoritative evidence. A changed timestamp, unrelated revision, successful HTTP response, repeated push, window opening or alternating ambiguous candidate sets is not progress. A generation reset must be tied to a durable change in the decision being verified. Do not mint a new generation merely by reopening or oscillating between incomplete observations. A verified full read that leaves one creation ambiguous must not create an additional scope-repair loop solely for that creation. Conversely, a scope read needed for other entities may supply a late match without restarting dedicated command checks.

### Reserve, execute and settle

1. In one writer turn, select eligible obligations, recheck their generations, reserve one unique automatic round per participant and persist the provisional next deadline before I/O. At most one live reservation per obligation. Do not change effect attempt counts. A coalesced request charges each participating due obligation once and the transport once per actual call.
2. Perform read-only I/O outside the transaction. Overlapping manual or unrelated pulls may contribute authoritative evidence without charging an extra automatic round. They must not trigger an extra dedicated probe for a parked or not-yet-due command. Include all implicit verification requests in network accounting.
3. Under the original permit and reservation identity, commit the result, progress, retry floor and any settlement atomically. Ignore stale or duplicate callbacks. A positive match may settle a parked obligation. A failed or incomplete read is not negative evidence. Transport failures cannot create unbounded free probes.
4. Cancellation before reservation costs nothing. After reservation, count the round conservatively even if the process exits before dispatch or after reading but before commit. On recovery retire the abandoned reservation without refund, retain the persisted floor, and park an exhausted command or continue slow scope repair. A local wait for a gate must not reserve a round. Never reclaim an active owner's reservation.

**R21 exit:** zero-jitter virtual clock, unchanged evidence, 24 hours, five restarts and repeated unrelated changes. Per command generation: at most eight dedicated automatic rounds, zero repeated POSTs and no hot timer after parking. Per continuously eligible scope with first check at time zero: at most eight automatic rounds in the first 24 hours (0, 1, 6, 21, 81, 441, 801 and 1,161 minutes). Report checks, physical calls, incidental observations and manual reads separately. No due sibling starvation. Test cancellation and actual exit on both sides of reservation, request and receipt, including the last round, overlapping callers, 429, clock jumps and stale callbacks.

**Seven-day virtual run:** first run the unchanged, continuously eligible control from minute zero through but excluding minute 10,080: at most eight automatic command checks and 32 automatic scope-repair checks per unchanged generation. Then alternate connectivity and daily unlocks, overlap scopes, open multiple windows, churn unrelated data, cancel one waiter, exhaust one command, drain the last outbox row of a different account, and introduce a unique match days later. Assert persisted spacing without burst catch-up, at most one shared in-flight read for compatible participants, no automatic command budget reset, eventual scope repair without a push, and settlement on the late match. Remaining ambiguous work must stay visible and recoverable.

## 9. X — Separate batch commit from search scheduling

Keep the [250-row and byte-limited import](../Sources/VaultCore/Transfer/TransferImportSession.swift) and [64-ID journal](../Sources/VaultCore/Storage/ProjectionCursorStore.swift). Do not tune either limit just to hide repeated scans. Add an account- and lease-bound bulk scope around the [import runner](../Sources/VaultCore/Core/VaultCore+Transfers.swift). Make [batch completion](../Sources/VaultCore/Core/VaultCore+CipherOperations.swift) record durable changes immediately but coalesce search wake-ups across the job.

1. Each batch still commits accepted rows, blind indexes, required revisions, receipts and search IDs or marker atomically. Publish invalidation immediately. Do not delay unrelated external obligations, access withdrawal or another account's worker.
2. During bulk work, bound incremental effort and avoid starting a full pass for every batch from either a notification or an interactive read. Keep direct browsing bounded, nonempty queries deferred and old cursors invalid. Never label a stale page ready. Explicit blocking readers wait outside the writer or receive a documented retryable result; do not deadlock the importer.
3. On successful exit, failure or cancellation, release only the matching scope and wake the single worker for the highest committed requirement. Lock or process death leaves a durable obligation for the next authorized runtime. A later write must survive pruning. Reuse the [certified planner](../Sources/VaultCore/Storage/SearchCoveragePlan.swift); no import-only certification path.
4. Measure completed and aborted full passes, rows visited, delta counts, memory, writer wait, cancellation, time to first usable page and time to certified readiness. Count work, not only successful passes. Keep single edits on the fast path and preserve R6 publication bounds.

### R22: count work at admission, not just certification

Use a unique bulk token bound to account, import job, runtime generation and lease. Acquire before the first batch and release in an awaited finalizer on every exit. Reject stale releases. Readers, notifications, explicit refresh and normal worker startup consult the same coordinator. Never wait for a worker that is waiting for the importer to release its gate. Cancellation stops future batch acceptance, not recovery of the committed prefix. Hand off outstanding work to the authorized runtime, not a child of the cancelled task. Restart must not restore a stale hold.

For each uninterrupted run start with a warm certified base. Let `N` be final source rows, `D` the total distinct changed IDs summed per commit, and `B` the actual committed batches. Count from first acceptance until certified readiness, including work started by read paths and cancelled passes. Exclude test oracle scans, but not production checks. Instrument worker admission and actual source visits; [completed-pass counters](../Sources/VaultCore/Core/AccountEngine.swift) alone cannot pass this gate.

| Measure | Uncontended import gate |
| --- | --- |
| Full search passes | At most one started and one completed; zero abandoned or redundant full starts. A delta-only run may have zero full passes. |
| Source work | At most one full traversal. Across full and delta preparation visit at most `N + D` source item rows; no full inventory query hidden inside a delta. Track repeated metadata scans separately; no per-batch all-folder or all-organization sweep. |
| Derived verification | At most one full membership certification for the final rebuild. Count derived rows visited and per-index checks separately from source reads. No repeated complete hash inventory per batch. |
| Delta and memory | At most `D` changed-ID preparations outside the full pass. Keep the 64-ID bound, existing byte/page caps and no job-wide collection of intermediate batches. Report peak memory, including existing rebuild structures. |
| Usability and isolation | First bounded browse can finish while import is paused. No stale ready state, stuck bulk hold or unrelated account suppression. Preserve the [R6, R7 and interference budgets](V5_DELIVERY.md#5-performance-and-resource-gates). |

Run synthetic 1k, 10k and 20k imports on empty certified stores **and append 1k to an existing 20k store**, at 64, 65 and 250 rows per batch plus byte-limited splits. Hold the server offline for the isolated scan budget, then measure delivery and projection catch-up separately. Vary `B` for identical inputs; report started, completed and aborted passes, rows visited, metadata reads, wall time, memory and cancellation. A growing number of full scans as `B` grows is failure even if named incremental. Compare exact ordered IDs, fields, pending flags, counts and pagination against an independent model and fresh build.

Repeat with interruption and resume, a paused interactive reader, concurrent edits, access withdrawal, account switch and second-account queries. Attribute every extra pass to a specific invalidation and bound it by the number of distinct invalidating generations, not callback count. Verify the committed prefix after cancellation, relock, process exit and resume without duplicate import effects. The original 1k observations were counts, not latency or decryption measurements.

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

### Candidate evidence and negative controls

| Contract | Required failure discriminator in addition to the positive trace |
| --- | --- |
| I11 · R16–R17 | A final-value-only reducer or latest-row conflict check must fail the protected intermediate-state or lifecycle control. |
| I12 · R18, R20, R23–R24 | Distinguish an inventory never fetched, fetched but not applied, and applied only for one item. None can imply new global success. Test lost push, unchanged marker, partial response, stale generation and late completion independently. |
| I13 · R19 | A resolver that only clears an issue or creates twice after a lost local response must fail the second pull, identity or reopen assertions. |
| I14 · R21 | A scheduler that resets on successful transport, refunds a crash or drops scope debt when the queue empties must fail virtual-time and child-exit tests. |
| I15 · R22 | A worker that cancels all but one pass or performs an inventory read on every nominal delta must fail admission or visit counters. |

R records the minimal failing scenario for each ID, the expected state at each barrier and a control that differs by one condition. Run pure short-sequence enumeration separately from selected host and crash traces. Keep a reproducible seed and minimized sequence for every generated failure. The new assertions must run without timing sleeps or disabled cases. Record which obligations are verified only by mocks and which have independent service or device evidence.

**Combined acceptance:** one account appends to a populated vault while another remains interactive. Queue a protected draft edit and a lifecycle chain, change an independent remote sibling without a marker advance, omit its push, interrupt a receipt, overlap a manual retry with a narrow observation, restart and exercise the offered resolution. Compare working, confirmed, pending, projection and UI states at every boundary. Assert one finalization per shared execution, no duplicate ambiguous effect, no global success from a narrow event and no abandoned repair after the last command drains. Count verification rounds and search passes independently.

**Stop and rollback:** block affected publication on lost intent, weaker protection, ambiguous replay, false coverage, false success, stale-context writes or an advertised decision with no valid exit. Keep encrypted inputs, force conservative refresh, disable unsafe folding or automatic probes, and fall back to bounded browse plus certified search repair. Do not restore an older authority after writes or external effects. Follow the [cutover rules](V5_DELIVERY.md#3-cutover-interruption-and-rollback). No automatic conversion, destructive reset, downgrade, parallel dispatch against a second store or external submission.

**Decision:** R–X development completion requires R1–R24 functional coverage for enabled paths, all agreed storage decisions, and no unresolved I1–I15 violation. A disabled or blocked path is recorded explicitly, not counted as a passing feature. Y records candidate-specific evidence for G1 build and boundaries, G2 durability, G3 independent interoperability and scope capabilities, G4 resource budgets, G5 platform workflows and accessibility, and G6 authorized distribution. A missed mandatory budget or missing [G1–G6 evidence](V5_DELIVERY.md#7-release-evidence-and-commands) keeps release blocked. A plan, a green suite or an unsigned build is not release approval.
