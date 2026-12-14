# v5 storage decision — host 12, search 5

**2026-12-15 · Accepted design, not activated.** Reserve **host schema 12** for the [second-edition storage gate](V5_BUSINESS_SEMANTICS.md#mandatory-storage-gate). Keep **search schema 5**. The application continues to open host 11 and search 5. No installed-store conversion, reset, downgrade, dual writer or fallback reader is authorized. The [experiments](V5_EVIDENCE.md#storage-decision--2026-12-15) use synthetic SQLCipher files only.

## Why the host needs a new format

Keep the single [host writer](../Sources/VaultCore/Storage/VaultDatabase.swift), account and permanent entity bindings, outbox order, effect attempts, upload jobs, cache generations and projection journals. SQLCipher can implement the required transactions and indexes. The problem is what a committed row means, who owns it and when it can disappear.

| Question | Host 11 evidence | Decision |
| --- | --- | --- |
| What did the user accept, and against what state? | Two distinct deletion/archive states produce equal [encoded ancestors](../Sources/VaultCore/Core/VaultCore+SyncAndHandoff.swift). A working row can already include later edits or be gone. | Version the intent and its preconditions independently of the displayed row (S/U, R16–R17). |
| Which inventory actually applied? | One account marker plus a Send generation/completeness flag cannot describe different bases, validity and incomplete application across scopes. | Store one current application record per account and scope (T, R18/R23). |
| What still needs a read? | Deleting a command removes its [attempt](../Sources/VaultCore/Storage/CommandAttemptStore.swift). Reopen with a missing revision and an empty queue produced an idle delivery plan. | Separate read budgets from effect history and allow scope work without an outbox owner (W, R21). |
| Was the reviewed choice already consumed? | Neither a runtime offer nor an import receipt identifies the exact reviewed input after both commands retire. | Commit a bounded resolution receipt with the result (U, R19). |
| Which request won, or is a bulk import holding back search? | Neither observation is unique input. The source already certifies an index prefix against a particular materialization and revision. | Discard runtime observations and holds on restart (V/X, R20/R22/R24). No search migration. |

Adding fields to a JSON string could encode more states but would silently change the reader contract. It would not supply the other three lifetimes, referential checks or indexed due work. Do not put these facts in preferences, repurpose attempt counters, create a second authority or keep an unbounded event log. **Changing the version constant alone is unsafe:** the current [migrator](../Sources/VaultCore/Storage/SchemaMigrations.swift) advances older files automatically.

## Host 12 ownership contract

The [executable candidate](../Tests/VaultStorageTests/V5StorageGateFixture.swift) tests four relations, not final migration SQL. All keys below are account-local. Use non-reused identities, integer UTC milliseconds for persisted deadlines, constrained discriminators and foreign keys on every writer connection. A version is an identity, not an authorization. The host alone writes the relations. No plaintext field values, reusable session grants, request logs or provider access.

### Revision identity is not a deadline

**Block S/T activation on lossless revision handling.** With the current [wire codec](../Sources/VaultPrimitives/Protocol/Casing.swift), a synthetic Send revision ending in `.005Z` became `.004Z` and then `.003Z` across successive decode/encode cycles on the test host. An unchanged remote Send could then appear to conflict with a pending delete. This is a representation error, not a reason to widen the equality window or skip conflict checks. A new table alone will not fix it.

Capture the authoritative token before any lossy date conversion. Preserve it end to end through inventory, cache, confirmed base, intent, claim, rebase and evidence checks. Use a separate parsed instant for display or scheduling. Only apply a canonical comparison justified by the specific protocol; never collapse distinct server revisions just because their displayed milliseconds match. Existing outbox text and candidate coverage text preserved the exact test tokens after reopen. This proves storage capacity, **not** the current producer path. Add fixed-wire tests for both observed cases and adjacent higher-precision revisions before activation.

### 1. Command intent

`command_intent` has one row per accepted outbox command, keyed by `(account_id, command_id)` with a unique version per account, format tag and nonempty envelope. Reference the outbox by account and ID; make the existing account/order index unique rather than maintaining two equivalent indexes in production. The outbox supplies kind, permanent target and FIFO order. Deleting a consumed command cascades to its intent, never the reverse.

- Commit the working state, command, envelope, dependent receipts, index changes and revision together. Validate one envelope per command at write and reopen: a child foreign key alone only proves the opposite direction. Unknown formats, malformed fields or missing required facts block dispatch and preserve the input for review.
- Specify a typed, protected codec before enabling writes. Preserve Keep, Replace and Clear, the immediately preceding decision, lifecycle axes, parent, ownership, dependencies and required encrypted base. Distinguish unknown, absent, present and not applicable. A predecessor token is not the only copy of a fact needed after predecessor retirement. The fixture uses placeholder bytes, not a production encryption or wire format.
- Separate confirmed remote state, the head's dispatch preconditions and the latest working copy. Never overwrite an attempted request with a successor. Claims and acknowledgements compare the exact version, target, permit and attempt. Acknowledgement binds the target, settles only the matching head and establishes the next applicable base atomically. Recheck current rights; historical ownership is not permission.
- Replace an editable suffix only after comparing the complete ordered versions and proving semantic equivalence. Issue fresh versions and preserve FIFO, dependencies and applicable retry floors. A live attempt, issue, verification or dependent receipt precludes ordinary replacement. Keep immutable accepted input separate from mutable dispatch preparation when a protected successor needs a new confirmed base; otherwise defer for review. No generic detach-and-reinsert path. The candidate freezes input columns; existing in-place normalization, folder cleanup and rebase paths **must not** be used unchanged with it.

### 2. Scope application

`scope_coverage` stores the current `(account_id, scope)` and a unique epoch for that pair. Bind the epoch to the profile, remote subject, route/configuration version, applicable authority and covered source generation. An opaque context in the experiment stands in for this typed binding. Check the current runtime lease separately. Do not infer continuity from a reused profile ID.

Commit covered rows, protected overlays, applicable omissions, cache generation, coverage, repair work and any global watermark together. `applied` and `overlay` require an application time; `deferred` and `incomplete` require a reason and cannot certify a marker or validity interval. Stale generation or permit: reject the write, preserving the current work. Advance an account claim only if **all** required scopes qualify. A single-scope fixture does not certify that predicate.

Use explicit enumeration by default. A revision needs a complete base and a [qualified marker contract](V5_INTEROP.md#scope-freshness-qualification); bounded reuse needs an approved age and a trustworthy clock strictly before expiry. Neither exception is granted here. Invalidate on discontinuity, relevant hint, eviction, conflicting local change, route or authority change. Record missing coverage and repair atomically. Replace the current row rather than accumulating history; carry forward unchanged debt and floors. Inventory proof never substitutes for an effect receipt or a current dispatch grant.

### 3. Verification work

`verification_obligation` has exactly one owner: `(account_id, command_id, intent version)` **or** `(account_id, scope, coverage epoch)`. Enforce the exclusive choice explicitly because a null component disables a composite SQLite foreign key. Enforce one live row per owner, unique progress generation per account and immutable ownership. Command work cascades with the consumed version. Scope work has no command dependency and remains discoverable with an empty queue.

Index `(account_id, eligible)` for unreserved, non-parked rows, where `eligible = max(due, server_floor)`. Store the round count, reservation identity, review reason and evidence of actual progress. Only a proven change in this obligation can reset its generation and budget. Failure, unlock, a successful unrelated read or an oscillating candidate set cannot do so.

1. Under the current permit and writer, compare owner, generation, eligibility and lack of reservation. Reserve once, charge one round and store the next deadline **before** I/O. Never hold a transaction across a request.
2. Settle with the matching generation and reservation. An old callback updates zero rows; it cannot insert work. Retire with matching coverage or resolution. Keep the longest applicable server floor. No change to effect attempt counts.
3. After proving the previous owner has stopped, settle an abandoned reservation without refund. Park a command after eight unchanged rounds; keep scope repair on the slow schedule. Reopen never triggers burst catch-up. The [W policy](V5_BUSINESS_SEMANTICS.md#8-w--bound-verification-without-replay) governs pacing, not a database timer.

### 4. Resolution results

`resolution_receipt` uses `(account_id, decision_id)` and a unique consumed review identity per account. Bind that identity to context, source, ordered reviewed versions and exact scope. Record action, redacted outcome, affected local identities and expiry. No cascading reference to either command. A result is not proof of later publication or convergence.

Revalidate the entire offered snapshot, authority, dependencies and absence of unresolved effects. Commit consumption, any new identity and command, working state, obligations and receipt together. A retry of the same committed decision can return the recorded result under current authority; a changed choice or stale target cannot consume it again. Never treat a missing receipt as a fresh offer.

Retain for the supported result-retry interval, not as history. Define that interval and the maximum offer lifetime before enabling U. Expire only when an old offer cannot authorize work and replay cannot recreate the consumed versions. Index `(account_id, expires_at)` and remove at most 64 expired results per writer turn, oldest first. Resume after interruption; preserve live and sibling results. After pruning, reject stale input and rebuild offers from current evidence. Never prune unique accepted work to satisfy a size limit.

## Lifecycles and derived state

- **Lock, sign-out, reauthentication:** fence the old writer and cancel work, not accepted inputs. Preserve encrypted intent, receipts and budgets. Resume only with verified binding and fresh authorization. Reopen unverified; do not restore request sequence, green status, observer membership or a bulk hold.
- **Route change and relocation:** invalidate prior proof and offers even for an exclusive profile whose ID survives. Keep the existing relocation eligibility checks. Under the cutover transaction retain only eligible intent, retire source-only schedules and invalidate the watermark. Create destination coverage work before claiming freshness. Remove obsolete results only if replay is impossible in the new context. Leave siblings untouched.
- **Removal:** protect unresolved effects and unique input through the existing authorization and inventory checks. Repair debt alone must not block a settled removal. Cascade account-owned facts only on authorized removal and fence callbacks before deletion.
- **Search:** keep the [journal and prefix checks](../Sources/VaultCore/Storage/SearchCoveragePlan.swift) and [schema 5 index](../Sources/VaultCore/Storage/SearchIndexStore.swift). Every source batch still journals changes. Coalesce worker wakeups, not commits. After interruption replan from the durable prefix or rebuild. The X work limits still need measurement. No changes to upload, extension inbox or snapshot ownership.

## Activation and rollback

**Next implementation gate: fresh isolated stores only.** The candidate proves feasibility, not permission to open an installed file with new semantics. Follow the [cutover rules](V5_DELIVERY.md#3-cutover-interruption-and-rollback).

1. Gate every open and reopen, including read-only handles, before migration, recovery writes or client admission. Distinguish a newly allocated empty destination from an existing, unreadable, unversioned or incompatible file. Refuse the latter without mutation. The current version-11 writer rejects 12; the current read-only path does not provide this guard. Do not rely on an older binary for enforcement.
2. Implement typed codecs, all producers, consumers and cleanup paths against an isolated host 12. Commit DDL and version together. Verify real foreign keys, constraints, due plans, integrity, protected successor rebasing and missing/invalid envelope handling. Replace the version-11 characterization with explicit format fixtures when changing the runtime. Exercise host opens on each target platform.
3. Before any installed cutover, obtain a separate preservation or disposable-store decision. Without it, stop and keep the original with its matching build. Never infer lost field intent, negative coverage or successful effects from absent data. Unreconstructible work requires review, not an automatic default.
4. If preservation is separately approved, freeze host and extension admission and external effects. Use a resumable, exclusive staging operation, durable stage record and explicit identity map. Keep source and destination separate. Inventory accounts, entities, bindings, dependencies, commands, ancestors, attempts, receipts, staged events, configuration references and file jobs. Verify continuity, counts, ownership, unresolved work and reopenability; rebuild derived stores. No delivery from staging. Test interruption at each stage and atomically select the verified destination before admitting work.
5. Before activation abandon only disposable staging. After activation reselect a verified source only under exclusivity and proof of no new inputs, extension events or effects. Otherwise stop delivery, preserve the active work and repair forward. Never downgrade the active file or run competing writers.

The [storage tests](../Tests/VaultStorageTests/V5StorageGateTests.swift) and [lifecycle tests](../Tests/VaultStorageTests/V5StorageGateLifecycleTests.swift) qualify selected storage transitions. They do not qualify a production reader, a live conversion, server capabilities, every lifecycle/producer combination, or R16–R24 behavior. Keep those features blocked on their own acceptance tests, the [v5 invariants](ARCHITECTURE_V5.md) and [release gates](V5_DELIVERY.md#7-release-evidence-and-commands).
