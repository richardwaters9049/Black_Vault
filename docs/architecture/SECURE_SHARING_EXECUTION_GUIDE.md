# Secure Sharing — Implementation and Security Guide

**Status:** implementation brief for the active desktop application  
**Baseline reviewed:** 17 December 2026  
**Product boundary:** offline-first Tauri 2 desktop application

This document is the execution guide for the coding AI implementing cross-user secure sharing. It complements the [Secure Transfer Protocol](../security/SECURE_TRANSFER_PROTOCOL.md), [Transfer Threat Model](../security/TRANSFER_THREAT_MODEL.md) and [existing implementation plan](SECURE_SHARING_IMPLEMENTATION_PLAN.md). Those documents remain the source for the wire-format and threat-model details; this guide turns them into an ordered, testable delivery plan.

## 1. Product decision

Black Vault sharing is **recipient-addressed encrypted package transfer**, not cloud file sharing.

A sender selects files in an unlocked local vault and creates a `.blackvault` package for a specific recipient identity. The package can travel over USB, AirDrop, email, a network share or any other channel. The transport is untrusted and must never receive plaintext or private keys. The recipient imports the package into Black Vault and decides when to open or decrypt its contents.

There is no central account, key directory, relay service or server dependency in this scope. The app remains useful offline. Do not reintroduce the legacy Axum/PostgreSQL/web architecture into the active Tauri desktop product.

The intended product areas are:

- **My Vaults:** existing local vaults and their files.
- **Trusted Contacts:** public identities, fingerprints and explicit trust state.
- **Share:** create a package for a selected recipient.
- **Received Vaults:** inspect, verify, accept, open and manage packages received from others.

Nested vaults are local organisation/compartment features. They are not the cross-user sharing mechanism.

## 2. Current implementation baseline

The coding AI must re-check the actual branch and source before each milestone. The following is the baseline observed during this review, not a substitute for current code inspection.

| Capability | Observed status |
| --- | --- |
| Active app | Tauri 2 + Rust + React + TypeScript in `desktop/` |
| Local vault crypto/storage | Implemented; Rust owns keys and privileged filesystem operations |
| Public transfer identity | X25519 recipient key and Ed25519 signing key |
| Private identity storage | Rust identity manager backed by OS credential storage; no plaintext fallback |
| Contact lifecycle | Import, fingerprint display/verification, changed-key and revoked states |
| Package cryptography | Rust in-memory HPKE encryption/decryption and Ed25519 signature primitives |
| Package codec | Versioned canonical binary v1 parser/serializer; 64 MiB ciphertext bound |
| Protocol tests | RFC 9180 vector, round-trip, wrong-recipient, mutation, signature and malformed-input tests; fuzz target exists |
| Transfer IPC | Not exposed; transfer module deliberately has no Tauri commands |
| Package file export/import | Not implemented |
| Received Vaults workflow | Not implemented |
| Durable replay history | Not implemented |
| Contact trust-state tamper protection | Not sufficient against valid attacker-controlled replacement of local JSON |
| Cross-platform transfer acceptance | Not complete; platform-specific credential and packaged-app checks remain necessary |

Important implications:

1. Do not rebuild or casually replace the existing cryptographic foundation. Extend it behind tests.
2. `transfer.rs` currently encrypts an in-memory byte payload. That is not yet a complete file-sharing format or user workflow.
3. The codec's 64 MiB ciphertext limit is a hard parser constraint today, not proof that streaming or large-file sharing exists.
4. Contact names, public keys and trust state are persisted outside the encrypted vault. Strict JSON validation alone does not authenticate that state against a local attacker who can replace the file.
5. The legacy `backend/` and `frontend/` are reference implementations, not the active product.

## 3. Security objectives and non-negotiable invariants

Every implementation milestone must preserve these invariants.

### Confidentiality

- Only the intended recipient identity can decrypt a package.
- Use the existing reviewed HPKE suite (RFC 9180: X25519/HKDF-SHA256/AES-256-GCM) for recipient encryption. Do not invent primitives or modes.
- Use fresh cryptographically secure randomness for each package and all required keys/nonces.
- Encrypt filenames, vault labels, file counts, MIME-like descriptions and other sensitive manifest data. Keep the outer header minimal.
- Do not place plaintext file contents, filenames, vault passwords, master keys, DEKs or private identity material in the package's unencrypted header, logs, telemetry or WebView state.
- Never ask users to share their vault password with a recipient.

### Authenticity and recipient binding

- Sign the canonical package bytes with the sender's Ed25519 signing key.
- Bind the package ID, recipient key ID, sender signing-key ID, suite/version and ciphertext to the authenticated protocol context exactly as specified by the v1 protocol.
- A package for identity A must not open as identity B.
- Verify the sender signature against the selected sender public identity before releasing decrypted manifest information.
- An imported display name is not proof of identity. A contact becomes trusted only after explicit fingerprint verification through an independent channel.

### Key custody and application boundary

- Rust owns identity private keys, vault keys, package keys, file decryption, package parsing, signature verification and filesystem operations.
- Never return private keys, plaintext key material, arbitrary native paths or raw internal errors through Tauri IPC.
- React receives only the minimum presentation data and real operation-stage events.
- Keep Tauri commands narrow, explicitly allow-listed and scoped to the main trusted window. Do not add generic filesystem, shell or network capabilities.
- Store private identity material only through the existing OS credential abstraction. If secure storage is unavailable or corrupt, fail explicitly; never fall back to plaintext files, browser storage or localStorage.
- Use best-effort zeroising secret buffers and clear protected UI state on lock. Do not claim guaranteed memory erasure.

### Safe parsing and persistence

- Treat every package byte, public identity and manifest field as hostile until validated.
- Enforce size, count, length, version and allocation limits before expensive cryptography or allocation.
- Reject unsupported versions/suites, truncation, trailing bytes, inconsistent lengths, duplicate/ambiguous fields and malformed identifiers. Fail closed.
- Never interpret a package filename or manifest path as an authoritative filesystem path. Use generated internal IDs and native destination selection.
- Write completed packages through restrictive temporary files, sync and atomic publication where supported. Do not report success until the output has been re-opened/verified.
- Received data must be staged and authenticated before it becomes visible as an accepted vault. A failed import must not leave a trusted partial record or plaintext residue.
- Do not overwrite an existing package or vault silently.

### Trust, replay and limitations

- A changed sender key loses verified status and requires independent re-verification.
- Preserve revoked state when an old identity is re-imported; never silently restore trust.
- Record accepted package IDs durably and identify duplicates/replays. Make clear that local replay history cannot defeat rollback if an attacker restores all local state.
- Contact-state integrity needs a design before send/receive depends on it. Evaluate an authenticated local record using a key protected by OS credential storage, with versioning and recovery behaviour. This can detect edits but does not independently prevent deletion or rollback of every local copy. Do not invent a fake global revocation or freshness guarantee.
- Offline revocation is local and cannot instantly notify every recipient.
- Do not claim forward secrecy for packages encrypted to a long-lived recipient key.
- Do not claim protection from a compromised unlocked endpoint, administrator, kernel, malicious process or recipient who deliberately exports plaintext.

## 4. Target user journeys

### Sending

1. User opens and unlocks a local vault.
2. User selects one or more eligible files and chooses **Share**.
3. User selects a recipient contact.
4. The UI clearly displays the recipient name, fingerprint and trust state. A verified contact is preferred for sensitive data.
5. If the recipient is unverified, show a clear warning and require an explicit informed confirmation or block the action according to the approved product policy. Never silently treat the contact as verified.
6. Rust revalidates selected file IDs and the active vault session; it does not trust paths or security decisions supplied by React.
7. Rust reads/decrypts selected content within the native boundary, constructs the private manifest and package, encrypts for the recipient and signs the canonical package.
8. Rust writes the package atomically to a user-selected destination.
9. Rust verifies the completed package and only then reports success.
10. The UI displays the output location and a clear reminder that the package can be transported over an untrusted channel.

### Receiving

1. User chooses **Import package** and selects a file through a native picker.
2. Rust opens and bounds the exact selected file. The package's own filename is never trusted as an extraction path.
3. Rust parses the fixed v1 envelope and rejects malformed/oversized/unsupported input before expensive work.
4. Rust checks whether the recipient key ID matches one of the user's local identities.
5. Rust resolves the sender identity and current contact trust state. Unknown senders are shown as unverified; a name in the package must not establish trust.
6. Rust verifies the signature and recipient binding, then authenticates/decrypts the private manifest. No filenames or private metadata are sent to React before these checks succeed.
7. Rust validates manifest schema, counts, identifiers and declared sizes. It checks durable replay history.
8. The UI presents a safe summary and sender trust state. User explicitly accepts the package.
9. On acceptance, Rust writes the received contents into a new isolated received-vault container using fresh local encryption keys and authenticated persistence. It must not merge/overwrite a user's existing vault by default.
10. The received vault remains locked until the user explicitly opens it. Contents are decrypted only on explicit user action.

The exact point at which a package ID is marked as accepted must be transactionally designed with persistence. A crash must not make a partially imported package appear successfully accepted or allow an accepted package to be replayed as new. Document and test the chosen ordering.

## 5. Implementation sequence

Work in small milestones, each on a **new feature branch** from the current agreed base. Do not combine all phases into one large change. Do not commit, push or merge unless explicitly instructed. Before editing, inspect Git status and preserve unrelated work.

### Milestone 0 — audit and design lock

- Inspect current `transfer.rs`, `transfer_codec.rs`, `identity_store.rs`, `contacts.rs`, `contact_commands.rs`, vault file APIs, Tauri capabilities, frontend routing/state and test setup.
- Confirm the current branch, clean/dirty state, exact package limits and actual file-size constraints.
- Trace the current local file encryption/decryption and atomic persistence path. Do not assume local vault ciphertext can be copied into a transfer package: vault/file AAD and key wrapping are context-bound.
- Specify the encrypted inner manifest schema, file-record representation, size/count limits, staging model and replay transaction before implementing workflows.
- Resolve how authenticated contact trust state will be stored and recovered. Record the residual rollback/deletion limitation.
- Identify any mismatch between the protocol document and current implementation and resolve it with tests before changing wire format.
- Produce a short design decision record. No product UI or broad refactor in this milestone.

**Exit gate:** reviewed design with explicit data flow, bounds, trust-state integrity model, replay semantics, error handling and test matrix. Existing v1 wire format is preserved unless a documented security defect requires a new version.

### Milestone 1 — trusted-state integrity and identity lifecycle

- Protect local contact/trust records against undetected valid-file replacement using the approved OS-backed integrity design.
- Version and validate the authenticated record; handle missing, corrupt, unsupported and unavailable credential states explicitly.
- Preserve existing contact lifecycle: unverified, verified, key changed and revoked.
- Ensure importing the same identity is idempotent and importing a changed key cannot inherit verification.
- Add explicit identity export and rotation UX only if included in the scoped milestone; rotation must warn that contacts must verify the new fingerprint.
- Do not silently regenerate an identity when credential storage is corrupt or inaccessible.

**Exit gate:** tampering is detected; failures do not downgrade to unauthenticated trust; key changes/revocation remain safe across restart and import; tests cover credential-store failure and corrupted records.

### Milestone 2 — encrypted package payload model

- Define a strict, versioned inner manifest containing package ID, sender/recipient bindings, creation metadata and a list of file records.
- Keep sensitive manifest fields encrypted inside the existing recipient-encrypted payload.
- Use logical file IDs, not filesystem paths. Define strict UTF-8/name policy, count limits, per-file size limits, aggregate size limits and duplicate-ID handling.
- Reuse existing local-vault decryption only inside Rust. Re-encrypt imported content into a new local vault using fresh local keys; never assume local vault ciphertext is portable between vaults.
- Avoid plaintext temporary files. Use bounded zeroising memory buffers for the current v1 limits. If the bounded memory model is insufficient, stop and design a separately versioned streaming/chunked format rather than raising limits casually.
- Validate every decrypted record before making any data visible.

**Exit gate:** deterministic schema tests; valid multi-file in-memory round trips; malformed manifest, path traversal, oversized lengths, duplicate IDs and tampering tests; no plaintext filesystem writes.

### Milestone 3 — sender package creation

- Add a narrow Rust service that accepts selected vault file IDs and a recipient identity reference, not arbitrary paths or keys.
- Re-check active vault session, selected file ownership and file existence at operation time.
- Require explicit recipient confirmation and show fingerprint/trust status before creation.
- Reuse the existing `seal_for_recipient`/canonical codec foundation after validating the payload schema.
- Write using a native save dialog and Rust-controlled destination handling. Use create-new semantics or explicit overwrite confirmation.
- Emit truthful stage events: Preparing, Reading, Encrypting, Binding recipient, Signing, Writing, Verifying, Complete.
- Never simulate percentage progress. Add byte progress only for genuinely measurable work.
- Return only safe status and destination information to the UI.

**Exit gate:** package opens with the intended recipient identity on a second test profile; wrong recipient, tampering, sender substitution and interrupted writes fail safely; no secrets or plaintext leak through IPC/logging/temp files.

### Milestone 4 — package import and Received Vaults

- Add a native-picker-authorised import flow and a Rust-only bounded package reader.
- Check format/version/length bounds before allocation and cryptographic work.
- Resolve local recipient identity and sender identity; verify signature and recipient binding before exposing private metadata.
- Display unknown/unverified sender state honestly; do not let package-supplied names create contacts or trust.
- Implement a preview/accept boundary. Preview shows only authenticated metadata and must not execute or extract embedded content.
- Persist accepted content into a new received-vault container, encrypted at rest with fresh local keys, using atomic/recoverable writes.
- Keep received vaults locked by default. Opening and file decryption require explicit user action and normal lock/session rules.
- Add durable replay/duplicate handling as part of the same transaction design.

**Exit gate:** wrong-recipient, invalid-signature, malformed, oversized, duplicate/replayed, interrupted and disk-full cases leave no accepted partial vault; successful import survives restart and remains locked until opened.

### Milestone 5 — product UI and lifecycle

- Add a clear Share action to eligible local file selections.
- Add Received Vaults with explicit states: inspecting, sender unverified, verified sender, duplicate/replayed, rejected, accepted-and-locked, open and error.
- Keep contact trust state visible at both send and receive decision points.
- Add deliberate accept/reject/delete flows. Deleting a received vault must follow existing authenticated destructive-action patterns.
- Clear received-vault plaintext views and drafts on lock, timeout, navigation away and stale IPC responses, following the existing session invalidation model.
- Keep progress tied to Rust operation events and expose generic errors without leaking cryptographic/parser internals.

**Exit gate:** manual GUI privacy review; keyboard/reduced-motion support; no stale response can restore content after lock; clear confirmation for irreversible actions.

### Milestone 6 — hardening and cross-platform acceptance

- Run the full desktop frontend and Rust regression suites, formatting, strict Clippy, typecheck, build and dependency audit.
- Run parser fuzzing on the production parser source and retain corpus/regression cases for every discovered issue.
- Run RFC 9180 known-answer tests and package interoperability tests across macOS, Windows and Linux.
- Test OS credential persistence and failure behaviour on each supported platform. Do not infer Windows/Linux acceptance from macOS results.
- Test interruption at every persistence boundary, including temp creation, partial write, sync, rename, received-vault commit and replay-record update.
- Review metadata leakage, crash logs, debug logs, temporary files, backups, clipboard, drag/drop and WebView state.
- Review key rotation, changed-key, revoked-contact and compromised-key scenarios.
- Complete manual packaged-app acceptance. Obtain independent cryptographic/security review before making high-assurance or public security claims.

**Exit gate:** all automated and manual evidence is recorded with platform, command, result and date. Any untested platform or known limitation remains explicit.

## 6. Required security test matrix

| Area | Required cases |
| --- | --- |
| Recipient binding | Correct recipient; wrong recipient; unknown local identity; recipient key changed |
| Sender authenticity | Valid verified sender; unverified sender; unknown sender; wrong sender key; signature mutation |
| Package integrity | Ciphertext bit flip; signature bit flip; package ID mutation; suite/version mutation; truncation; trailing bytes |
| Parser safety | Empty input; random corpus; oversized lengths; integer overflow; invalid UTF-8; duplicate IDs; excessive file count/depth |
| Manifest safety | Traversal strings; absolute paths; separators; duplicate names/IDs; inconsistent declared/actual lengths |
| Contact trust | First import; explicit verification; changed key; revoked key reimport; corrupt trust file; valid-file tampering; missing/unavailable MAC key |
| Replay | First import; same package twice; concurrent duplicate import; crash before/after acceptance commit; restored old local state limitation |
| Persistence | Disk full; permission denied; symlink destination; pre-existing output; crash during temp write; crash during rename; recovery after restart |
| Session lifecycle | Vault locks during share/import; stale IPC response; app closes mid-operation; user cancels picker |
| Key storage | First creation; restart; corrupt record; unavailable OS store; failed write/delete; rotation confirmation; platform-specific acceptance |
| Leakage | Logs; errors; temp files; WebView state; IPC payloads; filenames in outer header; clipboard/drag-drop |

Every security-sensitive bug found during implementation must become a regression test.

## 7. UI and IPC design rules

- Keep all security decisions in Rust. The frontend can request an operation and render its state; it cannot decide whether a sender signature is valid or whether a contact is trusted.
- Prefer typed request/response structs and explicit enums over loosely typed JSON.
- Pass opaque IDs to Rust. Resolve IDs to vault files and contacts inside Rust after checking the active session.
- Never pass arbitrary filesystem paths from React to privileged commands. Native picker selection is the authority; Rust must revalidate and open the exact selected file safely.
- Commands should be narrow: create package, inspect package, accept package, reject package, list received vaults, open/lock received vault, delete received vault. Do not expose a generic decrypt or filesystem command.
- Avoid sending decrypted manifests to React during initial verification. Only return the minimum authenticated preview fields needed for a user decision.
- Use generic user-facing failure messages. Keep detailed diagnostic context native-side and secret-free.
- Do not add cloud sync, account registration, relay APIs, analytics or remote identity lookup as part of this work.

## 8. Delivery discipline for the coding AI

For every milestone:

1. Read this guide, `docs/AGENTS.md`, the protocol and transfer threat model.
2. Inspect current Git status and source; do not assume this document describes code that has changed since the baseline review.
3. Create a new, clearly named feature branch from the agreed base. Never work directly on `main`.
4. State the exact scope and intended files before broad changes. Keep the milestone small.
5. Implement tests alongside code. Do not weaken existing crypto parameters, remove tests, suppress lints broadly or change the wire format to make implementation easier.
6. Run the focused tests first, then the relevant full checks. Report exact commands and results; do not claim tests were run if they were not.
7. Update the protocol, threat model, implementation status and documentation index whenever the actual security behaviour changes.
8. Report what is implemented, what remains, risks, test evidence and the proposed next milestone.
9. Do not commit, push, merge, delete branches or alter secrets without explicit user approval.

## 9. Definition of done

Secure sharing is not complete merely because encryption and decryption pass a round-trip test. It is complete only when:

- a sender can safely create a recipient-bound package from an unlocked local vault;
- a recipient can safely inspect and accept it into a separate encrypted received vault;
- sender authenticity and recipient binding are enforced;
- contact trust and key changes are handled honestly and safely;
- duplicate/replay handling is durable within the documented offline limitation;
- no plaintext or private key crosses the Rust/WebView boundary or is written to an unintended temporary location;
- failures and crashes leave no partially trusted state;
- the workflow passes hostile-input, persistence, session, fuzz and cross-platform tests;
- manual acceptance and known limitations are documented.

Until those gates are met, describe the feature as **transfer foundations implemented; end-user secure sharing in progress**, not as a completed secure-sharing product.
