# OpenVault v5: local commits, remote confirmation, and recoverable projections

**Status:** Proposed design, 2026-12-14. Not an implementation or release claim.

**Baseline:** `a981cbc` (v4, main database schema 8).

**Companions:** [Original delivery plan and release gates](V5_DELIVERY.md), [convergence](V5_CONVERGENCE.md), [consistency hardening](V5_CONSISTENCY.md), [business semantics and recovery closure, second edition](V5_BUSINESS_SEMANTICS.md) and [host schema 12 implementation plan](V5_SCHEMA_12.md).

**Current implementation:** [Architecture overview](ARCHITECTURE.md) and [v4 design record](ARCHITECTURE_V4_REDESIGN.md).

## 1. Product contract

OpenVault is a native Apple client for self-hosted Vaultwarden and compatible Bitwarden servers. The most important question after a save is **where does the only recoverable copy live?** A successful UI, network, or operating system callback alone is not proof that the other two succeeded.

The unit of correctness is a user action followed through loss of connectivity, process termination, a different foreground account, and recovery. The design covers macOS, iPhone, iPad, and the system credential provider. It requires no new server component.

| User-visible statement | Required evidence | What it does not promise |
| --- | --- | --- |
| Saved by AutoFill on this device | A recoverable, account-bound inbox event has been committed, or its host receipt already exists | Imported into the main database or available on another device |
| Saved on this device | One committed local transaction contains the new state and any required delivery work | Server acceptance, backup, or fresh system suggestions |
| Synced to server | The server confirmed this version or reconciliation established the same outcome; no later pending edit for the item | Another device has fetched it |
| Ready to share | A confirmed, usable server-issued Send identity exists for the published version | A pending update or revocation is effective |
| Suggestions updated | The relevant publisher accepted the covered changes and its checkpoint was persisted | Apple will display a particular result |
| Needs attention | A specific unresolved operation, uncertain outcome, or recovery condition exists | Retrying blindly is safe |

A local save protects against ordinary application interruption on the same device. It does not protect against uninstall, device loss, permanent loss of required keys, storage failure beyond the platform durability contract, or deliberate removal. The UI must not describe unsynced data as backed up.

### Non-negotiable invariants

| ID | Rule |
| --- | --- |
| I1 | Different server profiles never share an account namespace just because their remote user IDs or email addresses match. |
| I2 | No accepted user input loses its last recoverable representation through timeout, sign-out, retry, cache eviction, or automatic cleanup. Explicit discard is a separate decision. |
| I3 | Each accepted local change has a single commit point. Entity state, necessary indexes, delivery intent, receipt, and change notification metadata agree after restart. |
| I4 | An ambiguous remote effect is reconciled, not replayed as a new creation. Late responses cannot erase a newer local intent. |
| I5 | A projection checkpoint certifies a complete covered prefix for one target and account, never just the latest successful attempt. |
| I6 | Lock, account removal, configuration replacement, or a new session prevents stale work from publishing into the new context. |
| I7 | A partial remote listing is not proof of deletion. Missing, unreadable, unauthorized, and explicitly deleted are different outcomes. |
| I8 | External effects such as sharing, revocation, and permission changes are not reported as effective before confirmation. |
| I9 | A rebuildable artifact can be discarded without losing user input. Neither logs nor UI caches become a recovery store. |
| I10 | Support claims are scoped to a tested implementation, platform, operation, and version. |
| I11 | Folding or replacing decisions preserves field intent, causal prerequisites, observable protection, dependencies and recovery semantics, not just final display values. |
| I12 | No success or freshness claim exceeds the subject, scope, version, context or validity period established by its evidence. |
| I13 | Each offered recovery decision has a defined commit and outcome. Under stable evidence it ends the reviewed conflict or reports a distinct, actionable reason without losing unreviewed work. |
| I14 | Automatic work without relevant progress has a bounded budget that restart, unrelated changes and new observers cannot silently reset. |
| I15 | Derived maintenance is bounded by actual changes and necessary coverage work. Splitting the same input into batches cannot multiply full-inventory traversals without bound. |

I11–I15 extend the original contract in the [second-edition R–Y plan](V5_BUSINESS_SEMANTICS.md). They are implementation requirements, not claims about the reviewed baseline.

## 2. Decisions and boundaries

| Decision | v5 choice | Reason and reconsideration condition |
| --- | --- | --- |
| Runtime | Swift 6.2+, SwiftUI, Observation, in-process host core, separate AutoFill extension, macOS-only in-process SSH service | Preserve native integration and distribution simplicity. Revisit process boundaries only for a demonstrated requirement. |
| Storage | Keep the private SQLCipher database, one bounded writer, and per-account encrypted search databases | Preserve atomic commits. Physical account sharding requires the measurements and decision in section 9. |
| Interop | Keep the Swift protocol implementation; validate against independently produced examples and clients | Replace a component only after comparing semantics, licensing, platform support, and maintenance burden. |
| Writes | Local-first for reversible vault content; separate server-authoritative operations | One save path, without pretending that offline remote effects are possible. |
| Derived state | Bounded change journal and independent checkpoints, not event sourcing | Current rows remain authoritative. A projection can rebuild from them without replaying the entire history. |
| Extension | Keep paged base + delta snapshots and encrypted inbox. No main DB, network client, or host-only credential store in the extension | Avoid sharing a live writer or requiring host availability. Keep the existing format unless a measured need requires replacement. |
| UI | Share domain contracts and feature state; retain platform navigation, windows, menus, accessibility, and lifecycle adapters | Do not force identical layouts or introduce a global state framework. |
| Non-goals | No second cloud, relay, CRDT, custom server protocol, wholesale SDK/language rewrite, or fixed module-count target | These do not resolve the observed failure paths. |

### Ownership and dependency direction

| Owner | Owns | Must not own |
| --- | --- | --- |
| `VaultHub` | Account registry, runtime lifetime, app lifecycle arbitration, global policy, resource budgets, system-wide sink coordination | Per-item business logic, a shared mutable current account used to route in-flight work |
| `AccountEngine` | One local account's session, mutation service, sync worker, network context, projection scheduling, search and jobs | Other accounts' state, system-wide replacement of identities |
| `VaultDatabase` | Transactional repositories, ownership checks, sequencing, durable work and receipts | Network calls, UI callbacks, cross-actor awaits inside a transaction |
| Protocol and transport adapters | Wire DTOs, server capability mapping, request/response translation, typed errors | Local identity allocation, checkpoint advancement, deciding user conflicts |
| Projection consumers | Materializing and acknowledging a bounded input batch | Editing source records or declaring unrelated work complete |
| AutoFill provider | Read-only discovery and fill, durable staging of user-approved events | Remote sync, authoritative vault mutation, host policy editing |
| Feature models | Presentation state, typed intents, cancellation, showing local and remote outcomes | SQL, command payloads, policy persistence, session ownership |

Evolve the existing [SwiftPM targets](../Package.swift) incrementally. Keep `VaultCoreAPI` as the host-facing contract. Separate domain values from wire DTOs inside `VaultPrimitives`; separate host-only storage and networking from extension-safe reading. In `VaultCore`, organize vertical operations under account, persistence, sync, projection, transfer, and platform services. Move a responsibility behind its owner before making it a separate target. Promote a target when it enforces a concrete dependency rule or measurable build improvement. No new package is required by this design.

## 3. Identity, server profiles, and policy

### Typed identities

| Type | Definition and scope |
| --- | --- |
| `ServerProfileID` | Locally generated stable ID for a user-managed server configuration. URLs are editable attributes, not primary keys. |
| `LocalAccountID` | Locally allocated ID, unique on device. One active binding per `(ServerProfileID, RemoteUserID)`. All local repositories, jobs, key references, snapshots, leases, inboxes, and caches use it. |
| `RemoteUserID` | Opaque server subject. Used only within its profile and at protocol boundaries, including fields such as `encryptedFor`. |
| `LocalEntityID` | Stable item, folder, or Send ID in one local account. UI selection, jobs, and command dependencies never change when a remote ID arrives. |
| `RemoteEntityID` | Optional until confirmed. Unique within `(LocalAccountID, entity kind, remote ID)` when present. |
| `SessionID` / `sessionEpoch` | Login instance and monotonic transition fence. A fresh process or sign-in creates a new runtime identity; a numeric epoch alone is not globally unique. |
| `profileVersion` / `bindingGeneration` | Configuration version and account incarnation. Pin both when starting asynchronous work. Never recycle a removed binding. |

Create or choose a profile **before** prelogin. After authentication, look up the profile-scoped subject in a serialized binding transaction. Password login, two-factor continuation, and device login must use the same resolver. Email changes update display data; they do not rebind accounts. Reauthentication must match the retained binding and compatible protected data before resuming pending operations. A second server with the same subject gets its own local account and no inherited work.

A user may explicitly change a profile's location. Preview affected accounts and pending work, pause new network effects, settle or mark in-flight effects uncertain, validate the candidate configuration, and require explicit continuity confirmation per affected account. A matching email or remote ID alone is insufficient. If continuity is not established, create a separate profile and leave the previous binding recoverable; never automatically transfer pending work to a different server.

### Configuration lifecycle

Use one profile editor before login and in settings. Support base/API/identity/notifications/icon endpoints, custom trust configuration, client certificate selection, and headers. Store non-secret profile data in SQLCipher and sensitive values in host-private Keychain references, with account-specific overrides kept separate. Choosing an existing profile must not silently share one account's credentials with another.

Stage a new version, validate it with a scoped connection check, persist its references, then atomically switch the active version. Keep the previous version until the switch commits. Interrupted staging rolls back or resumes using a durable operation record. Retire clients, push subscriptions, and icon fetchers on version changes. Prelogin, login, two-factor, device approval, HTTP, push, icons, and transfers must explicitly select the intended profile and endpoint policy. Do not automatically apply one endpoint's private configuration to unrelated services. Icons and external breach checks remain opt-in.

Core is the sole writer of operational policy. UI submits typed patches with an expected version and renders the committed result or an error. App Group preferences are a minimal, versioned projection for the extension, not another authority. Appearance and layout preferences may remain UI-local. For restrictive changes, do not rely on eventual propagation to retire previous grants: suspend affected access until the new policy is effective. Missing or indeterminate policy must not grant more access.

## 4. Session lifetime and removal

Separate account retention from runtime access. `signedOutRetained` has no live authenticated session and cannot serve vault content. `locked` has a retained login but no unlocked runtime. `removing` is a durable, non-routable cleanup state. Only an explicit removal decision can enter it.

| Intent | Immediate effect | Durable effect |
| --- | --- | --- |
| Lock or system lock | Fence requests, clear UI and sensitive runtime state, enforce the selected extension policy | Keep all local and staged work. |
| Timeout configured to sign out | End access and stop network work without waiting for user input | Retain unresolved work and required protected recovery material; never convert timeout into destructive removal. |
| Sign out | Retire login grants, independent extension access and published suggestions; close live services | Retain encrypted account data and pending work, inaccessible until reauthentication. Distinguish this explicitly from removal in UI. |
| Remove from device | Freeze admission and prepare a loss summary | Remove only after a current confirmation; retry interrupted cleanup. Do not delete the remote account. |

Do not retain a reusable login or biometric unlock merely to preserve pending work. Retain the protected envelopes, staged files, receipts, and recovery metadata needed after legitimate reauthentication. Reauthentication can fail after a server-side key change: preserve the unresolved state, explain the limitation, and never silently replay or discard it. If policy requires immediate data erasure and cannot allow retention, disable incompatible offline acceptance up front rather than accepting a save and later silently erasing it.

### Removal protocol

1. Freeze new host writes and extension admission for this binding. Retire in-flight extension writers through a short cross-process admission barrier covering final event commit, not the whole UI interaction. A mere directory count before deletion cannot close this race. If durable coordination is unavailable, defer removal.
2. Obtain a `RemovalAssessment` covering queued, in-flight, uncertain and conflicted commands, unacknowledged inbox events including drafts, unresolved quarantine, unfinished imports and transfers, and any material needed to recover them. Count work without displaying secrets. Unreadable is **unknown**, not zero.
3. Offer sync/review, cancel, or an explicit local discard with counts and consequences. While locked, allow non-destructive sign-out; require appropriate confirmation for destructive removal. Never hold a database transaction or file lock while awaiting input.
4. Reacquire the barrier and compare the assessment's binding, work revision, and inbox generation. On a change, reassess; on unknown state, stop. Persist the confirmed removal intent and cleanup inventory before deleting anything. Cancellation before this point restores normal admission when permitted.
5. Finish idempotent cleanup of the confirmed account only. Store a minimal, independent cleanup record until DB, Keychain, staged files, snapshots, search, system identities, and runtime resources have been reconciled. Startup resumes `removing` before account routing. No cleanup record may contain vault contents.

In the initial containment release, if retained sign-out is not yet ready, lock instead of deleting whenever pending work exists or cannot be ruled out. Make this temporary behavior explicit in the product; it is not a completed sign-out.

## 5. Persistence and the local commit

### Authority and proposed storage changes

Names below are logical contracts, not a requirement to mirror every type in a new table. Extend [schema 8](../Sources/VaultCore/Storage/SchemaMigrations.swift) and reuse [sync batch commits](../Sources/VaultCore/Storage/SyncCommitStore.swift), [outbox storage](../Sources/VaultCore/Storage/OutboxStore.swift), and [import receipts](../Sources/VaultCore/Storage/PasskeyReceiptStore.swift) where their semantics fit.

| Record | Key and critical state | Retention |
| --- | --- | --- |
| Profile and account binding | Profile ID, config version, local ID, remote subject, binding generation, retention state | Until explicit removal; profile deletion cannot cascade into other accounts' pending work |
| Entity and remote mapping | Account + kind + stable local ID, optional remote ID, encrypted working state, local version, remote base revision | Tombstone while deletion is pending; retain the encrypted merge base for outstanding edits |
| Command and dependencies | Unique command ID, account, entity, operation, encrypted intent, expected base, local version, state, attempt, retry time, reason; same-account predecessor edges | Until confirmed or explicitly resolved; compact terminal evidence only after dependents and receipts are safe |
| Inbox receipt | Unique `(local account, event ID)`, outcome, linked command or durable no-op reason, import version | Independent of command deletion; retain through source acknowledgement and replay horizon |
| Account revision and change rows | `(account, revision, ordinal)`, entity kind/ID, change class, target mask or rebuild marker | Bounded by consumer coverage, not by wall-clock deletion alone |
| Projection state | `(account, target)`, required and applied revisions, materialization epoch, rebuild flag, retry metadata | Rebuildable from authoritative rows; preserve pending cleanup across removal |
| Sync state | Account, last complete remote watermark, incomplete scopes, rescan requirement, last attempt/success | Do not conflate with local revision or snapshot generation |
| Job and staged artifact | Account, job ID, type, checkpoint, protected artifact reference, progress, pending compensation | Until terminal result and artifact cleanup are confirmed |
| Lifecycle operation | Independent operation ID, binding generation, stage, minimal cleanup references | Must survive removal of the account row |

Use foreign keys, scoped uniqueness, and transactional ownership checks. Index due work by account/state/time, dependencies by predecessor, journal by account/revision, and pending work by account/entity. An ID from another account is never enough to resolve a record. Keep command payloads and merge bases protected; store neither raw inputs nor decrypted content in the journal, progress records, or diagnostics.

### One commit point

For an ordinary mutation, the account service prepares a typed intent using a captured session and entity version. Perform expensive work outside the writer. Inside **one synchronous SQLCipher transaction**:

1. Recheck binding, session admission, entity version, relevant policy, and command dependencies. On mismatch, reject or re-prepare; never overwrite blindly.
2. Apply the working row or tombstone, its authoritative associations, and required blind-index updates. Index failures that are not transactionally recoverable abort the commit.
3. Enqueue or safely coalesce delivery intent. Include the source receipt in this transaction for extension events and import rows.
4. Allocate one account revision for the entire batch. Record target-specific changes, including old references that must be removed. Raise required revisions in the same transaction.
5. Commit. Only now return `LocalCommitReceipt(account, revision, entity, deliveryState)` and wake consumers. A missed wake-up is recovered by scanning durable work on restart.

A failed commit reports no saved result. A committed operation followed by a failed summary render remains saved; reload by receipt instead of resubmitting. A cancelled caller after commit does not cancel delivery. Sync responses and conflict resolutions enter the same commit machinery, but applying remote state must not create an echo command. Never call the network, Keychain, extension, or OS store inside the SQL transaction.

### Worked example: offline edit during first delivery

A user creates a folder and a login offline, then edits the login while creation is being confirmed. The named revisions below are local to one account.

| Step | Durable state | Observable result |
| --- | --- | --- |
| 11: create folder F | Local F and queued create F | F is selectable immediately. |
| 12: create login X in F | Local X references local F; create X depends on F | X is saved locally even with the network paused. |
| Reconnect | Confirm F and record its remote mapping. Claim create X with immutable version 12. | The selected local folder and item IDs do not change. |
| 14: edit X before reply | Working X is version 14. A successor depends on the claimed create. | The editor shows the latest content as pending. |
| Process exits after the remote create | Restart finds an abandoned attempt, not a fresh create | No second create is sent while the first outcome is unknown. |
| Reconcile X | On conclusive evidence, bind the remote ID and base to X, preserve edit 14, then deliver the successor. Otherwise pause for review. | Only the confirmed latest version can be labeled synced. |

The OS suggestion and search consumers can catch up independently. An unavailable suggestion store neither rolls back X nor authorizes a clean suggestion checkpoint.

### External storage transitions

SQLCipher, Keychain, files, and Apple services do not share a transaction. Each cross-store operation needs a durable intent, an idempotent external step, and a final receipt. Stage protected files before committing references; sweep only verified unreferenced artifacts after recovery. Keep old references reachable until the new state commits. If a referenced artifact is missing, surface a blocked job, not an empty successful result.

## 6. Remote delivery and reconciliation

### Operation policy

| Operation | Local acceptance | Confirmation rule |
| --- | --- | --- |
| Personal item or folder create/edit, favorite, trash, restore, archive | Commit locally and schedule delivery | Confirm response or reconcile against authoritative state |
| Permanent delete | Explicit intent and local tombstone | Do not report remote removal until confirmed; retain enough metadata to resolve edits and dependencies |
| Text Send | Create a local draft, queue publication; no provisional share URL | Enable sharing only for a usable server-confirmed access ID. A queued revocation may leave an existing link active. |
| File Send or attachment | Accept a resumable job only after protected staging; otherwise require online operation | Confirm required upload and server finalization. Resume only where supported, otherwise reconcile and restart safely. |
| AutoFill event | Durable inbox then host transaction | Host receipt confirms import, not remote delivery |
| Organization content | Allow queued edits only under a supported, current policy; preserve unresolved intent on rejection | Revalidate server authorization; ownership and access changes require server confirmation |
| Master password, KDF, 2FA, device approval, membership or sharing permissions | Online only; no optimistic effective state | Require authoritative confirmation. Uncertain results require state refresh before another attempt. |

### Command state machine

| State | Admissible transitions |
| --- | --- |
| `queued` | Claim when predecessors are confirmed, account is eligible, and retry time is due; coalesce only unattempted compatible work |
| `inFlight` | A durable attempt ID and immutable input exist before dispatch. Transition to confirmed, known-not-applied retry, uncertain, blocked, or conflict. |
| `uncertain` | Reconcile before another effectful attempt; mark confirmed on sufficient evidence or require user resolution when ambiguous |
| `retryScheduled` | Return to eligibility after bounded backoff with jitter and server retry guidance; a user retry cannot override uncertainty |
| `blocked` | Wait for reauthentication, changed permissions, missing input, key recovery, or explicit correction; no hot loop |
| `conflict` | Retain local and remote versions plus base where available; a version-checked user decision creates a new intent or accepts server state |
| `confirmed` / `cancelled` | Terminal for this command. Cancellation means provably unsent or explicitly resolved, never merely an expired task. |

Persist attempts before I/O. Recover an abandoned `inFlight` as `uncertain` unless non-delivery can be established. A local command UUID is not a server idempotency key. For ambiguous creates, use reliable server evidence and the captured request; multiple plausible matches, absence in a partial listing, or insufficient evidence remain unresolved. Extend the existing unconfirmed-create handling to folders, Sends, and multi-step jobs. Do not coalesce away an uncertain effect.

Serialize effects per entity. Use bounded concurrency across independent entities and accounts; reject cycles and surface blocked dependencies. Example: a new folder precedes an item in the folder, which precedes its attachment. Resolve stable local IDs to remote IDs at dispatch. On acknowledgement, atomically persist mappings, response, completion, and dependent readiness. Compare attempt and entity version. If an edit arrived in flight, update only the confirmed base and rebase the successor; never replace the newer working content. A delete following an uncertain create waits for reconciliation.

Coalesce unattempted create + edit into one create and cancel unattempted create + delete only after resolving dependents. Cancel opposite lifecycle operations only when the net result equals the known baseline. Preserve independent edits on other axes. Keep conflict resolution, discard, and user-approved duplication explicit and auditable without retaining sensitive content in logs.

### Pull, push, and conflict handling

One per-account sync scheduler processes manual refresh, reconnect, foreground, inbox import, queued work, and SignalR hints. Push is a hint, not an authoritative sequence. Coalesce compatible IDs; fall back to full pull after dropped messages, discontinuity, unsupported events, or failed incremental fetch. A normal reconnect must recover without another push. Schedule delivery even when the remote revision appears unchanged.

Capture a conservative remote watermark before a complete pull. Parse each scope, apply accepted changes and the safe watermark together, and retain a rescan requirement for incomplete scopes. Never infer deletion from a degraded listing, clear pending edits due to absence, or use a post-flush timestamp to skip remote edits. For missing access, stop presenting restricted content as available while retaining the minimal protected recovery state allowed by policy. Explicit server revocation must not be reversed by later local projection work.

Use the existing [three-way merger](../Sources/VaultCore/Sync/CipherThreeWayMerger.swift) only with a valid base and supported field semantics. Disjoint edits may merge; overlapping changes, delete-versus-edit, unsupported fields, or unknown ownership require resolution. When an update cannot preserve unknown remote fields, make the affected operation read-only rather than rewriting a lossy payload. Distinguish wrapping changes from a confirmed account-key change. Pause pending delivery when compatibility is uncertain. Do not claim global serializability or exactly-once remote execution on servers that do not enforce conditional writes.

## 7. Projection protocol

The [existing coordinator](../Sources/VaultCore/Core/ProjectionCoordinator.swift) becomes the only authority for advancing projection checkpoints, including after local mutations, manual sync, push, import, and repair. No caller may read the latest revision after an external write and acknowledge it by inference.

### Version vocabulary

| Value | Meaning |
| --- | --- |
| `remoteWatermark` | Last complete server view, scoped to this account; not a local ordering primitive |
| `revision` | Monotonic local account transaction number |
| `required[target]` | Highest committed revision affecting this target |
| `applied[target]` | Highest covered boundary certified for this target, including all earlier relevant changes |
| `generation` | Published artifact identity; one publication may cover many revisions |
| `epoch` | Validity of a session, sink, or materialization. Resets force reconciliation, not numeric guesses. |

### Batch and checkpoint algorithm

1. A single worker per account and target reads `L = applied` and `H = required` from a consistent database view. Capture binding, materialization epoch, relevant changes in `(L, H]`, and the source rows or tombstones for that same view. Gaps in unrelated revisions are harmless. For large rebuilds use a bounded consistent snapshot or staged immutable input; never hold a writer across I/O.
2. Coalesce repeated changes by stable entity ID **within the captured range**. Include removals, aliases, folder metadata fan-out, equivalent domains, and structural changes. If coverage is incomplete, a base is absent, or an input cannot be read, request a full rebuild or retry. A failed read is never a tombstone.
3. Publish the batch outside the writer. The sink returns a typed receipt for the captured scope and `H`, or an explicit deferred, failed, or uncertain result. A complete no-op needs evidence that the desired result already matches the last confirmed state.
4. On success, persist the receipt, confirmed inventory, and `applied = H` with a compare-and-set on the previous checkpoint, binding, and epoch. A concurrent `required > H` stays pending. On uncertainty or failed receipt commit, replay idempotently or perform authoritative replacement. Never skip an earlier failed range.
5. Re-read pending work. Coalescing must union requested targets and forced rebuilds, not just remember that somebody asked for a rerun. Persist retry scheduling; avoid a tight loop when a sink is disabled or the account is locked.

**Example:** revision 41 adds A and fails publication; revision 42 adds B. The next valid batch covers both A and B or a complete snapshot through 42. A successful B-only call does not certify 41. If 43 commits during publication, the maximum resulting checkpoint is still 42.

### Consumer-specific behavior

| Consumer | Completion and recovery |
| --- | --- |
| Search and summary index | Store materialized revision and index schema inside the index transaction. On divergence, replay or rebuild. Folder renames and pending-status changes invalidate affected summaries. |
| AutoFill snapshot | Record the source boundary associated with the published generation. Append a delta only with complete coverage; otherwise publish a consistent base. Verify the active artifact before confirming after a crash. |
| Recent items | A base covers recents only when the same source snapshot actually included them. A delta is not automatically a recents receipt. |
| System credential suggestions | One device-wide serial writer, with per-account desired and confirmed inventories and a version vector. Cold start hydrates all accounts before replacement. Preserve unrelated accounts; serialize across awaits, not just actor entry. |
| macOS SSH identities | Publish the selected eligible account's inventory under a selection epoch. Switching or locking invalidates stale work. Disabled service is explicitly inactive, not proof of publication. |
| UI | Notifications are hints, not durable queue consumers. Coalesce by account/revision and always support reloading authoritative state. |

For system suggestions, OS disablement, partial writes, unknown inventory, or a crash between OS acceptance and DB acknowledgement require a retry or verified replacement. A removed account contributes a durable removal intent until the global sink has reconciled. Extension-side immediate registration, where retained, is provisional and must be included in reconciliation; it never advances host checkpoints.

Bound journal growth by pruning only covered target ranges. When a consumer is far behind, transactionally mark `requiresRebuild` with its required boundary before pruning its history. Keep non-reconstructible removals and unsettled external effects independently. A disabled consumer must rebuild on reactivation. Pruning the journal must never prune the command queue or inbox receipts.

## 8. AutoFill handoff and lifecycle

Keep the [snapshot store](../Sources/VaultAutoFillEngine/SecurityBridge/AutoFillSnapshotStore.swift) and [event inbox](../Sources/VaultAutoFillEngine/SecurityBridge/AutoFillEventInbox.swift) separate. A snapshot is replaceable. An unimported save may be irreplaceable.

- The extension binds events to a local account and binding generation. Commit durable input before reporting a save. On capacity, disk, or lifecycle failure, do not report success. Preserve a clear distinction between drafts and confirmed saves.
- The host captures a finite event set, validates ownership, deduplicates by event ID, and commits the receipt, entity, command, required indexes, and journal together. Only then acknowledge the captured event IDs. A crash after commit but before acknowledgement repeats cleanup, not creation.
- Coalescing counters or related updates must account for every covered event ID. Late events stay pending. Draft and confirmation events from the same operation must not create two records. Unreadable events are quarantined for explicit recovery, not discarded as a successful import.
- Schedule on eligible unlock, foreground, local write notification, and opportunistic background execution. A locked or suspended host records deferred work rather than reporting delivery. A cold launch, denied background time, or a different active account must not prevent later recovery. Do not unlock unrelated accounts merely to drain them.
- Publish account-level pending indicators without exposing item names while locked. Never promise background sync by a deadline. While unlocked, distinguish staged, imported, awaiting server confirmation, and blocked items.
- Validate base/delta overlays against a full reference materialization. Use bounded pages, overlay budgets, safe compaction, and recovery of interrupted publication. A missing or invalid artifact triggers bounded repair by the host, not a fallback to the main database in the extension.

On iOS, one app-level lifecycle owner aggregates scene state, coordinates foreground and background tasks, cancels work on expiration, and awaits database suspension before completing a background job. Avoid multiple independent reopen/close paths. On macOS, window close is not logout; menu-bar lifetime, sleep, lock, and explicit quit each have an ordered transition. The SSH service remains optional and macOS-only.

## 9. Concurrency and storage decisions

Actor isolation is not a transaction, and an actor awaiting I/O is reentrant. Keep transition admission short, serialize commit decisions, and reject stale callbacks using the captured binding, runtime session, epoch, and configuration version. Do not recreate a removed engine in a completion handler. An effect that may already have reached the server remains reconcilable even when its original task is cancelled.

Use cancellable admission with separate budgets for memory-heavy computation, file I/O, indexing, and network work. Prioritize lock and lifecycle transitions, then interactive work, delivery, and maintenance. Reserve interactive capacity; apply fairness across accounts. Remove cancelled waiters and check cancellation before starting work and between bounded chunks. Let a running non-interruptible operation finish privately and discard an obsolete result. Never block the cooperative executor waiting for a semaphore or external I/O.

**Physical storage decision:** retain one host database initially. Measure two accounts under actual import, full sync, database contention, and indexing. First bound transaction size, reduce redundant writes, and separate compute from the writer. If the interference budget in [the delivery plan](V5_DELIVERY.md#5-performance-and-resource-gates) still fails due to shared database contention, require a new decision record comparing a control DB plus account DBs against the measured baseline. A split must preserve account-local transaction boundaries, crash recovery of registration/removal, file protection, and app suspension limits. Do not shard to match the actor count.

## 10. Search, bulk work, and transfer

### Search

Keep allowlisted search-document extraction and the encrypted per-account index. Do not broaden searchable inputs to improve recall. Preserve normalized fields, filters, CJK matching, and stable tie-breaking. Continue FTS5 trigram for long tokens. Prototype compact bigram postings for two-character CJK tokens. For mixed queries intersect indexed candidates before verifying each token against the original normalized fields. Evaluate one-character postings against bounded scans using measured space and latency. Do not change substring semantics to prefix-only without a product decision.

Rank and page candidates in the database or a bounded top-K selector. Fetch summaries only for the requested page, with a deterministic final ID tie-breaker. Bind pagination to query, index revision, and sort order; restart on incompatible changes. Keep count and results consistent or label a deferred count. Cancel superseded queries. Preserve read-your-write behavior via a committed summary overlay or direct bounded reads until the index catches up; never display stale deleted items as current. A rebuild exposes progress and a usable browsing fallback.

### Import, export, and files

An import job has a preview, format and destination, approved plan, stable source-row IDs, counts, checkpoints, and terminal report. Stage only the protected inputs required to resume. Validate duplicate policy, unsupported fields, personal versus organization ownership, folder mappings, and exclusions before commit. Use bounded batches with a unique `(job, source row)` receipt. Persist progress with each batch. Pause publication until a bounded checkpoint or end of batch window, never indefinitely. A cancelled job retains already committed items and clearly reports remaining work; undo after sync is a separate compensating operation.

Export from a pinned, consistent personal-vault view. Stream bounded records to a private temporary output and publish the final file only on success. Formats requiring a whole-message operation must use a bounded staged implementation or reject oversized input with a clear explanation. Require the applicable verification before starting. Cancel on lock, remove partial outputs, and distinguish exclusions from corruption. Test semantic round trips, not byte equality. File jobs track protected staging, remote reservation, transfer, finalization, and cleanup; ambiguous completion is reconciled before another upload.

## 11. UI, privacy, and support contracts

Replace broad feature dependencies on `VaultCoreServicing` with narrow account-bound read, mutation, sync-status, transfer, and session interfaces. Keep composition roots responsible for wiring only. Use typed `LocalCommitReceipt`, `DeliveryStatus`, `ProjectionHealth`, `RemovalAssessment`, `JobProgress`, and `SendPublicationState`; expose a redacted pending-work summary rather than stored outbox payloads. Separate stable item identity, per-scene navigation, and account-session state. An editor checks the base version on save and keeps the draft available on failure.

UI messages must name the next action: “Saved on this device”, “Open and unlock to finish saving”, “Waiting for server confirmation”, “Revocation pending; the link may still work”, or “Review conflict”. Never enable sharing from a provisional ID. Never conflate a successful pull with all pending changes being delivered. Show remote delivery separately from degraded search or suggestions. Treat local commit and remote confirmation as distinct accessibility announcements. Provide English and Simplified Chinese, keyboard navigation, Dynamic Type, VoiceOver, and reduced-motion behavior. Keep native Mac commands and windows, phone navigation, iPad columns and multi-scene behavior, and minimal extension flows.

Keep summary-first rendering, scoped secret presentation, core-owned operational policy, host-private authentication material, and separate extension access. Avoid unnecessary plaintext copies and lifetime extension through tasks, caches, exports, or diagnostics; do not claim that arbitrary Swift strings can be reliably erased. Audit, generator history, clipboard lifetime, and external checks must honor the same account and lifecycle rules. Collect local aggregate timings, queue age/counts, retry classes, and checkpoint lag only. No vault values, URLs, queries, identifiers, credentials, or raw protocol payloads in evidence or telemetry. No new remote telemetry service.

Maintain a capability matrix per operation, platform, server version, and independent client. Distinguish implemented, internally tested, live-server verified, independently interoperable, unsupported, and unverified. Parsing is not editing; a primitive is not a wired Apple feature. See [delivery and evidence requirements](V5_DELIVERY.md) before promoting a claim.
