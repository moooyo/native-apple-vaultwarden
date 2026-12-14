# OpenVault v5 convergence plan

**Status:** Proposed implementation plan, 2026-12-14. Baseline `f008c62`, main schema 11, disposable search schema 5. This document neither fixes the findings nor qualifies a release.

**Implementation follow-up (2026-12-15):** See [current architecture](ARCHITECTURE.md), [development results](V5_EVIDENCE.md) and [server matrix](V5_INTEROP.md). The baseline and proposed acceptance criteria below remain the decision record. The [final consistency hardening plan](V5_CONSISTENCY.md) continues A–J with K–Q and proposed regressions R11–R15.

**Decision:** Keep the native client and the local-first model. Make it impossible for an incomplete pull, an obsolete callback or an early retry to enter a normal commit path. Do not increase delivery concurrency until those rules hold at one writer boundary. Serial execution is an acceptable final configuration if parallel execution does not earn its cost.

The [v5 contract](ARCHITECTURE_V5.md) defines I1–I10. The [original delivery plan](V5_DELIVERY.md) defines R1–R7, resource budgets and G1–G6. This plan orders **remaining work** after the [implementation baseline](ARCHITECTURE.md) and [development evidence](V5_EVIDENCE.md). A–J are work packages, not replacements for the original phases. Where proposed sequencing differs, use A–J for new work; preserve the original acceptance criteria. Record results, including failures, in the evidence log, not in this proposal.

## 1. Starting point and decision criteria

The review ran the existing local SwiftPM suite (17 targets, 703 reported cases, 10 configured skips) and repository boundary checks. Separately, temporary synthetic probes used the real decoder, SQLCipher writer, a fake sync transport, an active writer lease and host-managed sync mode. The probes observed the following behavior; they are **not** checked-in regression tests. The first change in each work package must turn its observation into a permanent failing assertion before fixing it.

| ID | Observed on the baseline | Required outcome | Owner / invariant |
| --- | --- | --- | --- |
| R8 | Start with one confirmed item. A valid profile with `ciphers` omitted or null removed the local row, as did an explicit empty array. An invalid array element preserved it. | Missing, null and malformed scopes cannot prove absence. Only a verified complete empty scope may remove the confirmed row. | Protocol + pull / I2, I7 |
| R9 | Fence the writer after dispatch, before returning a profile with changed protected key material. The retired writer was rejected by `accepts`, yet the command issue changed to `accountKeyChanged`. | The obsolete response changes no business state, including on early exits. Current-session key changes still pause unsafe delivery. | Session + storage / I1, I6 |
| R10 | With a fixed clock, one retry scheduled in the future and one due independent command, a normal sync dispatched both. | Only the due command dispatches. The deferred row, attempt count and deadline remain unchanged until due, including across restart. | Delivery + storage / I3, I4 |

These observations do not establish remote data loss, the frequency of such responses in production, or failures in every analogous path. Test analogous paths rather than assuming them broken or safe.

**Keep:** one SQLCipher host writer, per-account runtimes, immutable local entity keys and scoped remote mappings, durable encrypted intents, user-key-encrypted disposable search, independent AutoFill snapshots and inbox, native platform composition, bounded compute budgets and one owner for the system-wide credential inventory. The last documented two-account hot-page P95 was 0.030 ms alone and 0.157 ms under load. This supports retaining one writer, not a claim about cold unlocks or all devices.

**Do not add:** a second authority, general event sourcing, CRDTs, a cross-platform runtime, a network-capable provider, an actor per service, a package per feature, an alternate online-first mutation path or an automatic legacy-store converter. Revisit sharding only under the [measured interference rule](V5_DELIVERY.md#5-performance-and-resource-gates). No new remote service is required.

## 2. Ownership and execution model

The names below describe responsibilities and proposed contracts, not mandatory filenames. Prefer pure functions and immutable values for planning, conversion and validation. Use actors for shared mutable state or lifetime ownership, not as a substitute for a transaction.

| Owner | Owns | Must not decide |
| --- | --- | --- |
| Host composition / `VaultContainer` | Dependencies, durable session owners, account routing, app lifecycle, global budgets | Per-command eligibility, field merges, per-feature state |
| Account session / `AccountEngine` | Runtime identity, one work supervisor per account, client lifetime, admission and cancellation | Whether a stale write can bypass the writer |
| Protocol adapter | Endpoint capabilities, raw scope presence, typed wire IDs, error and retry classification | Local deletion, local ID allocation, queue completion |
| Local mutation service / repository | Validation, immutable local intent, one transaction for working state, command, receipts and invalidations | Remote success or OS publication |
| Pull reconciler / conflict resolver | Coverage plan, causal base, merge or explicit conflict, safe checkpoint proposal | Sending changes or publishing suggestions |
| Delivery scheduler / operation handlers | Due work, dependencies, attempt lifecycle, network effects, evidence of outcome | Replacing newer edits or interpreting a wake-up as permission |
| Projection coordinator / search worker | Per-target coverage, rebuilds, index generation and direct browse | Delivery status or original user input |
| Transfer and file services | Import checkpoints, encrypted staging, file reservations, export lifetime | Inferring upload success from metadata or deleting the last copy |
| Feature models and platform shells | Account-scoped requests, redacted outcomes, rendering, user decisions | Raw commands, session acquisition for an old request, protocol semantics |

Use three distinct paths:

1. **Accept:** UI or inbox → validated local mutation → writer transaction → local receipt → advisory wake-ups. A blocked network or projection cannot change acceptance into a failed save. If the transaction fails, preserve the draft or inbox event.
2. **Reconcile and deliver:** capture context → read remote evidence if required → plan outside the writer → guarded pull commit → claim eligible local work → dispatch outside the writer → guarded acknowledgement. A new wake-up never authorizes an old callback.
3. **Publish:** durable required revision → bounded source snapshot → external or derived write → guarded acknowledgement of the covered prefix. Rebuild from authoritative rows when coverage is unknown. Lost events may add latency, never change correctness.

### Shared vocabulary

| Proposed value | Contents and rule |
| --- | --- |
| `AccountContext` | Local account, binding incarnation, active configuration version, login ID, unlock generation and runtime identity. Capture once before suspension. A current account ID alone is insufficient. |
| `EntityRef<Kind>` | Account and typed local item, folder or Send ID. A separate remote ID type is accepted only by protocol adapters and binding resolution. A remote-origin identity mapping does not authorize an unconfirmed local create. |
| `WritePermit` | A short-lived, writer-validated context for a defined operation. It cannot be made fresh by looking up the account again after I/O. |
| `ScopeEvidence` | Presence, decode quality, enumeration completeness, authority, source watermark and any continuation for one endpoint and scope. Keep observations separate from permission to delete. |
| `AttemptClaim` | Command ID, attempt ID, account context, entity version, dependency versions, immutable encrypted request or reference, and dispatch phase. A successor is a separate intent. |
| `SyncReport` | Independent pull coverage, delivery outcomes, pending reasons and projection health. No single Boolean can certify all three. |

An account switch invalidates scene requests and sensitive UI state. It need not lock an independently authorized background account. Lock, sign-out, removal, replacement of a session or route, and suspension each have explicit admission rules. Keep the [session and removal contract](ARCHITECTURE_V5.md#4-session-lifetime-and-removal).

## 3. Execution order

| Package | Priority / owner | Entry | Exit evidence |
| --- | --- | --- | --- |
| A. Scope authority | P0 / protocol and pull | Baseline | R8 and scope matrix; no destructive inference or false checkpoint |
| B. Writer authority | P0 / session and storage | Baseline; coordinate shared commit API with A | R9 and stale-completion matrix; every host write classified |
| C. Serial command admission | P1 / delivery and storage | R10 fixture now; integrate after B, require A for reconciliation | R10 through every trigger, dependency, restart and failure-isolation tests at width 1 |
| D. Separate outcomes | P1 / sync and product | A–C | All triggers use one supervisor and the same policies; partial outcomes survive refresh and restart |
| E. Bounded execution | Conditional / runtime and performance | A–D and serial reference trace | Measured decision: retain width 1 or enable a proven bounded width |
| F. Derived coverage | P1 / storage and platform | B; integrate D reports | Missing-notification tests and incremental vs full oracle for each sink |
| G. Feature boundaries | P2 / Core and UI | Vocabulary agreed; finish after D and F | Typed boundaries, small test doubles, no duplicate business paths |
| H. Resource-bounded transfer | P2 / transfer | B; use C for dependencies and D for outcomes | Bounded export/share path, cancellation and resource-pressure evidence |
| I. Interoperability | Qualification / protocol | Prepare fixtures now; run on stabilized paths | Versioned directional capability matrix, explicit exclusions |
| J. Platform and release | Qualification / platform and release owner | A–I decided for enabled scope | G1–G6 recorded for the exact candidate or release blocked |

**Parallel work:** A owns decode/coverage and B owns transaction admission. Agree on the pull plan and guarded writer signature before either edits the common commit path. C can prepare clocks, transport barriers and reference traces immediately. F and H may run alongside C–D after B. G starts with interfaces on touched paths; do not combine broad file moves with behavior changes. I can build independent fixtures throughout. Assign one integration owner to schema numbering, one to the sync entry point and one to global OS publication. No competing writes to shared implementation files.

**First merge sequence:** A1 decoder and destructive-diff guard with R8; B1 key-change early return with R9; A2 dependent scopes, durable rescan and watermark; B2 remaining writer and completion audit; C1 atomic due check with R10; C2 dependency and failure isolation; D1 supervisor and D2 UI outcomes. A1 and B1 are independently shippable fixes. Each merge includes a regression, implementation, relevant UI state and evidence. Do not land a failing default suite or wait for the entire refactor to contain a P0 issue.

**First test slice:** in [VaultSyncTests](../Tests/VaultSyncTests/SyncTestFixtures.swift), reuse the fake transport and SQLCipher harness, but install the persisted session and activate its writer before invoking host-managed `syncIfNeeded`. For R8 vary actual JSON presence while holding the profile and sibling scopes fixed. For R9 fence inside the response handler, not before the request. For R10 defer the first of two independent deletes and assert the exact transport calls, not just a progress counter. Add lower-level claim tests alongside [V5CommandAttemptTests](../Tests/VaultStorageTests/V5CommandAttemptTests.swift). Once these proposed tests exist, run `swift test --disable-automatic-resolution --filter V5Convergence` and check which scenarios ran.

## 4. A — Decide what the response proves

Start in [SyncModels](../Sources/VaultPrimitives/Protocol/SyncModels.swift), [SyncEngine](../Sources/VaultCore/Sync/SyncEngine.swift) and [SyncCommitStore](../Sources/VaultCore/Storage/SyncCommitStore.swift). Exercise decoded JSON, not only convenience initializers that default absent arrays to empty.

| Incoming scope | Allowed | Forbidden |
| --- | --- | --- |
| Present, all pages complete, valid ownership and unique IDs, endpoint promises a full inventory | Apply validated rows and compare omissions in this scope, including an explicit empty array | Removing pending work, unrelated scopes or accepted successors |
| Missing, null, unsupported or deliberately excluded | Retain local data. Mark an expected scope incomplete; mark an intentionally excluded scope unrequested. | Treating absence as an empty list or granting coverage |
| Partial page, malformed element, unsupported encryption, failed conversion, duplicate or colliding identity | Apply only independently safe rows; quarantine ambiguous identities and request rescan | Omission deletes, unique-echo confirmation, or advancing past missing evidence |
| Incremental fetch or push hint | Apply a verified matching object, otherwise request a full pull | Inferring a collection-wide deletion from an event or isolated 404 |
| Access unclear or explicitly revoked | Restrict display, fill and delivery as policy requires. On confirmed revocation withdraw access and derived exposure; preserve only permitted recovery material. | Restoring access from stale cached rows or treating an authorization error as an ordinary deletion |

- Carry evidence for ciphers, folders, organizations, collections, Sends and policy data through the adapter, diff, conflict resolution, relocation checks and batch commit. A scope cannot certify dependent references it cannot interpret. An unresolved folder may block affected item associations without blocking unrelated independent work.
- Require a positive authority decision to construct a destructive diff. Bind it to account, route, pull generation, scope and captured source revision. Validate again in the writer. Do not represent an unrequested replacement as an empty array. Never use a partial listing to confirm a lost create or to select a server winner on conflict.
- Commit accepted rows and safe watermarks together. For A1, invalidate the account short-circuit on incomplete required coverage. For A2, persist a rescan obligation per required scope if using independent watermarks. Do not advance a global shortcut while any required scope is incomplete. A restart with unchanged remote revision must still re-fetch. Optional unsupported scopes do not cause a retry loop. Bound retries and surface persistent incompatibility.
- R8 matrix: seed confirmed rows, a local edit, a tombstone and an uncertain create. Vary one scope at a time, including absent vs null vs empty, malformed vs duplicate, unknown type, incomplete pagination and denied access. Assert exact retained IDs, access visibility, pending payload preservation, checkpoint and next pull after reopen. Include the positive control: a subsequent complete authoritative omission actually removes the eligible confirmed row.

## 5. B — Make the writer enforce lifetime

Use [account binding](../Sources/VaultCore/Storage/AccountBindingStore.swift), [attempt commits](../Sources/VaultCore/Storage/CommandAttemptStore.swift) and [session transitions](../Sources/VaultCore/Core/AccountSessionActor.swift) as the starting points. The decision to write and the write itself must share one synchronous writer turn and transaction. Actor isolation before an `await` is not that guarantee.

| Write family | Mandatory predicate at commit |
| --- | --- |
| Local acceptance, inbox import, file stage, review action | Current context, permitted operation, expected local version and applicable receipt or review token |
| Pull, incremental fetch, key-change parking, conflict marking, three-way merge | Current context plus source snapshot or row compare-and-swap, ownership and relevant scope evidence |
| Delivery acknowledgement, deferral, ambiguous result, file transition | Current context plus exact active attempt and immutable input version; never replace a newer successor |
| Search install, snapshot activation, projection receipt | Current context or explicit provider authority, materialization epoch and captured high-water boundary |
| Login, lock, relocation, removal and startup recovery | Dedicated restricted transition or recovery authority, expected previous incarnation and durable operation record; never a missing permit interpreted as permission |

- Audit all writer calls, including early returns, error handling and cleanup. Put ordinary mutations behind a scoped transaction interface. Restrict raw primitives to the repository. Remove optional production checks and avoid using `managedProjections` to decide whether a writer must validate a session. Standalone tests construct explicit fixture authority.
- For R9, fence at the response barrier before the changed-key branch. Compare the account, issue, attempt, command payload, receipt, revision, cursor and emitted events. Repeat after lock/unlock, sign-out/relogin, relocation, profile edit, removal and background expiration. Add a positive current-session control. Changed wrapping bytes alone are not proof of a new underlying key; pause uncertain delivery until compatibility is verified.
- Fence admission before teardown. Capture immutable route and client identity before dispatch. Reject outdated results at the writer and before publishing UI or OS outcomes. In particular, [push finalization](../Sources/VaultCore/Core/RealtimePushCoordinator.swift) must retain the initiating context rather than reacquire a new session by ID. Recheck at the operation owner after every suspension that crosses a lifetime boundary.
- Cancellation cannot unsend a request. If a retired task cannot finalize, a current authorized recovery pass classifies the durable attempt, without requiring a process restart. Recover possible effects as uncertain; retry only proven non-dispatch. A late OS callback cannot certify current coverage; schedule a compensating refresh if an external change may already have occurred.
- No SQL transaction spans network I/O, expensive cryptography, Keychain, file coordination or system publication. Cross-store operations use a durable intent, idempotent external step and conditional completion. Test termination on both sides of each pointer switch.

## 6. C–E — One scheduler, independent outcomes

### C. Eligibility before concurrency

Replace the split decision in [LocalDelivery](../Sources/VaultCore/Core/LocalDelivery.swift), [outbox dispatch](../Sources/VaultCore/Sync/SyncEngine+Outbox.swift) and [CommandAttemptStore](../Sources/VaultCore/Storage/CommandAttemptStore.swift). The database is the durable queue. A timer, a user gesture, a 40 ms local-save refresh window and a SignalR message are only wake-ups.

1. Capture the account context, trigger and time. A bounded planner selects candidates in deterministic order. Prioritize prerequisites, then oldest eligible work with fair rotation across accounts. A candidate list is not an authorization.
2. Reserve execution capacity, then atomically recheck context, operation policy, authoritative base where needed, entity and folder versions, retry deadline, predecessor completion, binding availability and absence of a competing attempt. Claim exactly one matching command or return a typed skip reason. Do not create an attempt or increment its count for skipped work.
3. Resolve wire IDs at dispatch. Persist the possible-dispatch boundary before effectful I/O. A process death after that boundary is not proof of failure. Revalidate admission immediately before dispatch. Release capacity on every exit.
4. Commit the result under B. Record mappings and confirmed bases, release dependents, retain successors and settle only the matching command. Never overwrite the accepted body of a later edit. Preserve the local tombstone if a create is confirmed after a delete was queued.
5. Re-read eligible work and the earliest meaningful deadline. Maintain one cancellable wake-up per runtime. Recompute on foreground, reconnect, unlock and new work. No timers for user-blocked items. Use a persisted absolute deadline and monotonic waits, with injected clocks and jitter for tests. Recheck after clock jumps and restart; never treat a backwards jump as permission to retry early.

**R10 rule:** a null deadline is due; otherwise `now >= next_attempt_at` must hold in the claim transaction. Enforce this for local fast delivery, manual refresh, reconnect, push fallback, foreground recovery and background jobs. A user refresh does not waive backoff, a server minimum delay, dependency order or uncertainty. A separate reviewed resolution may create a new intent, not silently reset the old attempt. Use bounded exponential backoff with jitter, respecting any longer server delay. An uncertain command can schedule read-only reconciliation, never another blind POST. Test just before, exactly at and after the boundary, including competing claimers and persisted restart.

**Dependencies:** serialize by account, kind and local entity. Derive simple edges from existing command order and parent IDs. Persist an explicit prerequisite only when it cannot be reconstructed or might disappear on pruning. Folder creation precedes dependent writes; confirmed item identity precedes attachment reservation; publication requires file completion, not a listing. Reject cycles and report missing parents. Cancelling a parent must settle or explicitly block dependents. Keep file jobs in their existing journal; share admission and outcomes, not a duplicate outbox record.

| Result | Durable treatment | Scheduler scope |
| --- | --- | --- |
| Confirmed or provably unsent cancellation | Receipt or terminal removal in the guarded transaction | Release eligible successors |
| Known non-delivery | Retry with deadline, preserving accepted input | Continue independent work unless the transport is unavailable |
| Possible remote effect | Persist uncertainty; verify by operation-specific evidence, otherwise require review | Block this dependency chain |
| Conflict, rejection or missing prerequisite | Keep intent and reason; require correction, resolution or a dependency event | Continue other eligible entities |
| Session invalid, route changed, incompatible key or authorization | Stop admission, drain or fence, then revalidate under the authorized owner | Account or affected policy scope |
| Rate limit, offline or storage failure | Respect server scope and delay; stop issuing effects when durable acknowledgement is unavailable | Affected account, endpoint or shared writer |

### D. Split decisions without adding parallel writers

Manual refresh, reconnect, push hints, post-import work and background maintenance enter one account supervisor. Coalesce requests by union of required scopes and highest required freshness. A normal reconnect must recover without another push. Keep at most one pull per account. Start with no overlap between a pull commit and a delivery round for the same account. A validated pull or equivalent fresh base is required before sending conflict-sensitive updates; an unchanged watermark never suppresses due local work.

Extract the pull plan, command planner, per-operation handlers and projection requests from the current sync coordinator. Reuse the existing merger and operation-specific evidence rules. Commit the pull before dispatch, and schedule projection catch-up from the committed revision even if delivery later fails. A report contains separate scope coverage, command counts by outcome, next action and per-sink lag. Reconstruct the visible state from persisted facts after restart. Do not report a whole-account success for a partial pull or a whole-account failure for one rejected entity.

### E. Prove bounded parallelism or keep serial delivery

Retain a width-1 execution mode using the same claim path and storage. Compare widths 1, 2 and 4 on the same fixed fixtures. Begin with a proposed global cap of 4 network effects and a per-account cap of 2; width 4 per account is an experiment only. Cap binary transfers separately and charge them to the global cap. Reserve interactive compute capacity, fairly rotate accounts, and never hold a writer while waiting for a slot.

Use deterministic barriers to reverse completions, pause one entity, change permissions, expire a session and interrupt durable acknowledgement. Compare final local state, remote inventory, unresolved commands, receipts, projection coverage and actual mutation counts to the serial oracle, not to an identical completion order. A slow independent item must not block all other eligible work at width 2. A single entity must never have two active effects. Enable a higher default only with repeatable drain-time improvement, no correctness difference, no additional throttling and passing [resource budgets](V5_DELIVERY.md#5-performance-and-resource-gates). Otherwise keep width 1 and record why. Disable parallelism by stopping new admissions and draining or recovering existing attempts, never by resetting the queue.

## 7. F–H — Derived data, interfaces and transfers

### F. Revision coverage is a transaction property

Create a producer-to-target matrix for every mutation, including folder rename/delete, item moves, collection access, pending issue changes, remote confirmation, recent use, equivalent domains, attachment metadata and removal. Each outer SQL transaction advances required coverage once for each affected account and records item IDs or a structural rebuild obligation. Savepoint rollback restores bookkeeping. A lost runtime notification must not leave a permanently clean-looking stale view.

| Change | Minimum invalidation to verify |
| --- | --- |
| Folder rename, detach or membership change | Folder metadata, filtered counts, affected search text and item summaries; include dependent targets when item eligibility changes |
| Item edit, delete, permission change or confirmed binding | Summary and search, applicable AutoFill, OS and SSH inventory, and affected recent references |
| Command status only | Pending summaries and visible delivery indicators; no unnecessary credential rebuild |
| Recent use only | Recent ordering, not a full search or credential rebuild |
| Sink disabled, interrupted or compacted | Preserve the required boundary or rebuild marker until a verified replacement covers it |

Keep separate source revision, required target revision, applied revision and materialization epoch. Search index revision is also a cursor invalidator, not proof of source coverage. Preserve [bounded direct browse](../Sources/VaultCore/Core/SearchRecovery.swift), no false zero-result state, and one search worker per account. A structural change may invalidate more than 64 item IDs; request a full rebuild rather than dropping any. Test with all refresh notifications suppressed, then reopen and compare incremental and fresh builds. A failed A at revision 41 followed by B at 42 cannot be acknowledged by publishing B alone. Run the existing prefix, compaction and cross-account OS union oracles.

### G. Narrow the APIs where correctness depends on them

Move typed identity conversion first into the repository and network boundary, then the scheduler, uploads and conflict resolution. Use explicit constructors for remote-origin identity mappings. Keep strings in serialized formats where required. A compile-time negative fixture or API boundary test must reject a local item ID in a wire-only request and a folder ID in an item command. Runtime ownership and collision checks remain mandatory.

Inject account-bound capabilities rather than the full [service composition](../Sources/VaultCoreAPI/VaultCoreServicing.swift). Start with sync status and vault list, then editor, Send and transfer. Login and account management receive session/profile capabilities, not item access. No feature needs a full-service mock to test a single status. Remove redundant capability casts and old call paths as callers move. Split the mixed Send, transfer, audit, generator and SSH workflows by ownership, not line count. Require behavioral parity per extraction; no parallel shadow dispatch.

### H. Bound the entire user-facing transfer

Replace all-row preparation and final in-memory sharing on large exports with a consistent paged read, bounded decryption and a protected file handoff. Pin account incarnation and source revision. Use a bounded snapshot or fail and restart on incompatible changes; never silently combine versions. Keep only required folder metadata and bounded item chunks. Do not hold a writer through encryption or a share sheet. A file has one owner, explicit lifetime, cancellation cleanup and an interrupted-cleanup sweep. Preview and import must enforce source identity, destination, limits and receipts before resumption. Preserve accepted batches on cancellation.

Start at [export preparation](../Sources/VaultCore/Core/TransferExportService.swift) and the [UI handoff](../Sources/VaultUI/ViewModels/TransferViewModel.swift). Keep the current 250-row import and 64-row export batches as initial ceilings. Add a byte limit and reject unsupported oversized records explicitly; a row count alone cannot bound memory. Instrument the maximum buffered rows and bytes across the whole pipeline. With a fixed record-size distribution, neither buffer may grow with total item count. Stream to a protected temporary destination and expose only the finalized file. If a format requires full materialization, enforce and disclose its size limit before accepting the job.

Measure peak resident memory, temporary bytes, cancellation latency and cleanup at 200, 10k and 20k items, plus low-disk failure before and after acceptance. Verify actual platform save/share paths, not only the internal exporter. Keep sensitive export material out of logs, shared caches and unprotected staging. Retain the existing rule that a lost file Send acknowledgement cannot be inferred from its listing.

## 8. Persistence, rollout and rollback

- **A1/B1/C1:** first use existing rows, the session lease and `command_attempt.next_attempt_at`. Do not require a schema rewrite to stop deletion, reject stale callbacks or enforce due times. If completeness is unknown, invalidate the shortcut and request a verified pull.
- **Further storage:** one owner reviews the first additive migration after schema 11. Add only facts that must survive restart and are not already represented: per-scope rescan state, binding/configuration generations, durable attempt evidence, non-derivable dependencies and per-target rebuild obligations as needed. Specify key, ownership, retention, transaction and restart rules for each. A missing generation or unknown dispatch history is never treated as a confirmed safe default. Keep download URLs, secrets and unwrapped material out of this metadata.
- **Authority cutover:** for each converted operation, retain one writer and one dispatch implementation. Compare pure plans offline before replacing a decision. Do not dual-write live stores or replay an effect for comparison. Keep local acceptance available where safe if remote delivery must be paused. If no verified destructive-diff path is available, disable omission deletion and surface incomplete sync; never revert to treating absence as empty.
- **Compatibility:** use fresh synthetic stores for breaking changes. A development store with prior remaps remains subject to the [schema 11 guard](../Sources/VaultCore/Storage/SchemaMigrations.swift). Do not reset it, claim automatic conversion or test against an installed vault. Any real preservation project requires separate approval and the [cutover procedure](V5_DELIVERY.md#3-cutover-interruption-and-rollback).
- **Rollback:** before new accepted writes, a verified matching store/build may be reselected only under the existing cutover rules. After new input or external effects, pause unsafe effects, preserve the current store, receipts, inbox and staged files, then repair forward. Do not switch to a stale copy, downgrade a live schema or reuse a retired identity. Prove the recovery procedure on disposable data before enabling a new path.

## 9. Test and release contract

### Invariant suite

Land tests in the existing SwiftPM products, sharing a fixed clock, controllable transport, deterministic barriers, disposable SQLCipher stores and a reference inventory. Use the `V5Convergence` suite prefix for new cross-module scenarios. Do not count a filter that selected zero tests as evidence. Each run records the seed, barrier, expected outcome, observed counts and exit status. Compare sensitive values inside tests without printing them. No real vaults, credentials, URLs, queries, entity identifiers or request bodies in logs or evidence.

| Check | Required fault and oracle | Gate |
| --- | --- | --- |
| I1 | Same remote IDs on two profiles; same IDs across kinds; switch route mid-flight. Only the intended local binding changes. | B, G |
| I2 | Reject disk write, terminate after acceptance, retain sign-out, lose share destination. Last accepted copy survives or explicit discard is recorded. | B, H |
| I3 | Fail between working row, claim, receipt and invalidation. Reopen shows all or none of the transaction. | B, C, F |
| I4 | Lose reply, deliver duplicate or delayed acknowledgement, edit or delete in flight. No blind duplicate or overwritten successor. Check R10 deadlines too. | C–E |
| I5 | Suppress events, fail one sink, compact and restart. Applied coverage never exceeds the complete prefix. | F |
| I6 | R9 at every suspension boundary, including merge, push completion and upload. No obsolete business write or current-session UI success. | B, D |
| I7 | R8 across all scope states, then a good unchanged-revision pull. No false deletion; authoritative cleanup eventually runs. | A |
| I8 | Pending publication, delayed revocation, rejected permissions and uncertain upload. UI reflects only confirmed effects. | C, D, H |
| I9 | Delete or corrupt a derived cache and interrupt rebuild. Source and accepted commands remain intact; direct browse and recovery work. | F |
| I10 | Trace each supported operation and direction to a dated build, server, client and platform result. Unknown combinations are not advertised. | I, J |

For every durable boundary, inject failures before and after commit and before and after network dispatch. Separately use actual child-process termination on macOS; an exception is not a process-death test. Reopen under a fresh runtime. Verify eventual progress when authorization, connectivity, storage and execution time are restored. A permanent external refusal must remain visible without a hot loop. Keep [R1–R7](V5_DELIVERY.md#1-start-with-reproducible-evidence) and the existing simulation suite active.

### Product outcomes

| Durable fact | Required presentation and action |
| --- | --- |
| Accepted locally, server not confirmed | Saved on this device; show pending work, never invite a duplicate save |
| Partial pull | Some data could not be refreshed; retain permitted data, show retry or required action |
| Future retry or blocked dependency | Distinguish waiting for time, parent, sign-in, permission or user review |
| Unknown result | Checking server or review required; no generic resend or provisional share link |
| Pull succeeded, delivery failed | Show both results and affected counts; do not claim that the vault is fully synchronized |
| Delivery confirmed, suggestions or search behind | Separate local repair status; retry only the failed target |

Ship English and Simplified Chinese states with the behavior, including screen-reader announcements, keyboard actions and Dynamic Type. Test a second window and account switch during every long-running state. No suggestion, item detail, action or success message from an old context may become current.

### I–J. Qualification and evidence

Follow the [existing platform matrix](V5_DELIVERY.md#6-interoperability-and-platform-qualification) and [release gates](V5_DELIVERY.md#7-release-evidence-and-commands). Pin server image versions for qualification. For each supported operation record server version, independent client and version, OS, direction, fixture, semantic result, limitations and date. Test both directions and an unrelated intervening edit. Two instances of this client are not independent evidence. Include organization access changes, custom endpoints, CA, mTLS, headers, reconnect, attachments, Sends and passkeys. Mark unsupported or unverified combinations explicitly.

| Gate | Candidate evidence and stop condition |
| --- | --- |
| G1 | Clean candidate, dependency boundaries, host and provider builds, explicit skips. Failed or missing required checks block. |
| G2 | R1–R6 and R8–R10, stale completion and interruption matrix, storage pressure, inbox and cutover drills. Any unresolved loss, false confirmation or stale commit blocks. |
| G3 | Pinned live server and independent client matrix. Narrow claims or block affected capability. |
| G4 | R7 and original budgets, real-device cold and warm timings, import/export memory and cancellation, queue drain, per-account fairness and writer wait. Failed budgets need remediation or an explicit revised scope. |
| G5 | Signed provider, real biometrics, offline launch, lock, denied background time, multi-scene iPad, Mac lifecycle, accessibility and both languages. Simulator snapshots alone do not close this gate. |
| G6 | Signed artifacts, provider entitlements, recovery runbook and channel-specific checks. Distribution, notarization and external submissions require separate authorization. |

**Local baseline commands** (Xcode selected; use synthetic data only):

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
env -u OPENVAULT_INTEGRATION_URL -u OPENVAULT_SCALE swift test --disable-automatic-resolution
./Scripts/verify-security-boundaries.sh
swift test --disable-automatic-resolution --filter 'V5CommandAttemptTests|V5AccountTests|OutboxAndIdentityTests|V5ProjectionJournalTests|SearchRecoveryTests|ServerRelocationTests|StableEntityBindingTests'
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultCoreTests --filter v5AccountInterference
OPENVAULT_SCALE=1 swift test -c release --disable-automatic-resolution --test-product VaultStorageTests --filter 'v5IndexScaleTiers|r7TwentyThousandEntriesBenchmarkAndOracle'
```

Run performance workloads separately from builds. Use the previously documented UI, live and signing procedures only in their approved environments. Log candidate commit, fixture and environment, exact command, expected and actual outcomes, skips, resources and remaining owner. Record a failed run even if a repeat passes. Do not close a gate by test count alone.

**Completion rule:** A–D, F–H meet their acceptance criteria, E has a recorded width decision, I–J have evidence for the enabled scope, and no known I1–I9 violation remains. Development completion, platform qualification and distribution permission are separate decisions. Until then this remains a development build.
