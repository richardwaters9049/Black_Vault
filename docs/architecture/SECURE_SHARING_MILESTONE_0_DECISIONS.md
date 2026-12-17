# Secure Sharing — Milestone 0 Audit and Design Decisions

**Date:** 17 December 2026  
**Branch:** `feat/secure-sharing-milestone-0-audit`  
**Base:** `68b2b72` — secure sharing implementation guide  
**Scope:** read-only implementation audit and design decisions. No application code or wire format changed.

This record captures what was verified in the repository and locks the decisions that should guide the first implementation milestone. Re-check source before coding if the branch has moved.

## 1. Audit result

The active product is the Tauri 2 desktop app in `desktop/`. The legacy `backend/` and `frontend/` are not part of the active secure-sharing implementation.

### Implemented and verified in source

- `transfer.rs` implements in-memory recipient encryption/decryption using HPKE RFC 9180 base mode: X25519/HKDF-SHA256/AES-256-GCM.
- Sender authentication uses Ed25519. The signature covers the canonical encoded outer package bytes (excluding the signature field itself).
- HPKE associated data binds the package ID, recipient key ID and sender signing-key ID.
- `transfer_codec.rs` is a standalone strict v1 binary decoder. It rejects unsupported versions/algorithm IDs, truncated input, trailing bytes, overflow and ciphertext over 64 MiB.
- Transfer tests include an RFC 9180 known-answer vector, recipient mismatch, sender substitution, signature/ciphertext/package-ID mutation and malformed input.
- `identity_store.rs` keeps the recipient private key and signing seed behind a Rust-only abstraction backed by the OS credential store. Corrupt/unavailable credential state fails closed; identity generation occurs on a genuinely absent credential.
- `contacts.rs` models unverified, verified, key-changed and revoked states. A changed key does not inherit verification. Re-importing the same identity preserves its current trust state.
- `ContactStore` uses bounded JSON parsing, strict schema validation, a private directory/file mode on Unix, no-follow file opens, and temp-write/sync/rename/directory-sync persistence.
- `ContactState::update_contacts` uses copy-on-write and updates in-memory state only after persistence succeeds.
- Tauri IPC exposes public identity and contact lifecycle commands only. There are no transfer package commands or transfer-related Tauri capabilities yet.
- The existing native dialog plugin is already used through Rust commands for file open/save selection. JavaScript does not supply arbitrary paths for those operations.

### Not implemented

- No cross-user package export or import workflow.
- No transfer-specific Tauri IPC, progress events or UI.
- No inner multi-file manifest/schema.
- No received-vault data model, preview, acceptance or lifecycle.
- No durable accepted-package/replay ledger.
- No authenticated integrity protection for contact JSON.
- No crash-recoverable transaction joining received-vault persistence and replay history.
- No cross-platform manual package workflow acceptance.

## 2. Important storage and size constraints

The current local file format is not a transferable format:

- `file_crypto.rs` limits each local file to **5 MiB**.
- A local encrypted file envelope is limited to **8 MiB** and uses a random per-file DEK, AES-256-GCM, and AAD bound to the local vault ID and file ID.
- Local ciphertext cannot be copied into another user's vault: it is bound to the sender's local vault/file context and DEK wrapping key.
- The vault API currently offers metadata-only decrypt verification and user-directed plaintext export. It does not expose a purpose-built, bounded, in-memory multi-file read API for package creation.
- The transfer codec permits at most **64 MiB ciphertext**, but this is a parser/format ceiling, not a sensible first-release aggregate plaintext target. Encoding/signing/decoding/opening currently creates owned buffers and copies; peak memory must be measured.

**Decision M0-1 — reuse local file decryption, not local ciphertext.** Add a narrow Rust-only vault operation for selected file IDs. It must revalidate the active vault session, file IDs, regular-file status and envelope authentication, then provide bounded plaintext only to the package builder in zeroising buffers. Do not write plaintext staging files and do not route contents through React.

**Decision M0-2 — conservative v1 application limits.** Keep the 64 MiB codec ciphertext ceiling unchanged. For the first UI workflow, cap each file at the existing 5 MiB local limit, cap package file count at 20 and cap aggregate raw file content at 32 MiB. The encrypted manifest and HPKE tag must also fit below the codec ceiling. Reject before large allocation. Record peak memory measurements; do not raise these limits without a separately reviewed memory/format change. This is a conservative product limit, not a cryptographic limit.

## 3. Contact trust-state integrity

The current contact file is carefully bounded and atomically written, but it is not authenticated. An attacker able to replace `contacts.json` with a structurally valid document can change a contact's trust value or keys. File permissions do not prevent a same-user attacker from replacing it.

**Decision M0-3 — authenticate sharing state with an OS-protected integrity key.**

- Generate a random 256-bit local integrity key and store it only through a separate OS credential-store entry. Do not derive it from a public value, vault password or contact identity.
- Authenticate exact serialized payload bytes with HMAC-SHA-256 and a domain-separated context containing the store purpose and format version. Use a vetted HMAC implementation; do not implement HMAC manually.
- Store a versioned envelope containing the payload and authentication tag in one atomically replaced file. Verify the tag in constant time before deserializing or using trust state.
- Apply the same authenticated local sharing-state mechanism to contacts and the accepted-package/replay ledger, with distinct domain separation. Keep the state file bounded.
- If the integrity key is unavailable, malformed or inconsistent with existing state, fail closed. Never create a replacement key automatically when an existing state file is present.
- If the key exists but the authenticated state file is missing, treat it as possible deletion/tampering, not a fresh empty installation.
- Provide an explicit, strongly warned recovery/reset path that discards local trust/replay state and requires contacts to be re-imported and re-verified. Do not silently restore verified state.
- HMAC detects modification but cannot prevent an attacker who can restore an older valid state file from rolling state back. It also cannot prevent deletion of all local state and its key. Document this limitation; do not claim external freshness or global revocation.

Bootstrap logic must distinguish a genuinely new installation (neither key nor state exists) from inconsistent state (only one exists). Add tests for each combination, keyring errors, valid-file replacement, tag mutation, file deletion and restart.

## 4. Received-vault and replay transaction

An accepted package must not be marked accepted before received data is durable, and the data must not be exposed as accepted before replay protection is durable. A crash between unrelated writes otherwise creates a replay gap or orphaned partial vault.

**Decision M0-4 — use an explicit recoverable acceptance journal.**

Use an authenticated local sharing-state record with transaction states such as:

1. `pending`: authenticated package ID, generated local received-vault ID and intended operation are durably recorded.
2. `staging`: verified package content is being written into a new isolated local vault using fresh local encryption keys; the vault is not yet visible as accepted.
3. `committed`: the received vault is complete, synced and independently re-opened/validated; the package ID is durably recorded as accepted.
4. `cleanup`: stale staging data can be safely removed or recovery can resume.

At startup, reconcile pending transactions before enabling receive actions. Never silently mark a partial vault accepted. A duplicate package ID found in pending or accepted history is not offered as a new import. Restoring the entire local state to an older snapshot can still roll back this ledger.

**Decision M0-5 — received content is a new local vault, not a copied sender vault.** Generate fresh local encryption keys and re-encrypt each accepted file under the recipient's local storage context. Do not reuse sender vault IDs, master keys, file IDs as paths or ciphertext. The user must explicitly choose/provide the local protection credential for the received vault; it is locked after acceptance and appears in a distinct Received Vaults view backed by metadata linking it to the local vault ID and authenticated package receipt.

Before implementation, inspect whether the existing `VaultStore` can support this lifecycle without unsafe switching of its single active session. If not, extend the storage abstraction in a scoped way rather than creating a second ad hoc vault implementation. The journal must cover all cross-file commit/recovery boundaries.

## 5. Package payload and trust decisions

**Decision M0-6 — retain protocol v1 outer bytes.** Do not change the existing magic, version, suite IDs, field ordering, signature coverage or HPKE AAD. Add a strictly versioned inner manifest inside the encrypted payload. Any required outer-format change requires a new protocol version and interoperability tests.

**Decision M0-7 — sender identity resolution is explicit.**

- The outer sender signing-key ID is a lookup hint, not proof of a human identity.
- Resolve a matching public identity from local contacts; validate that its derived key ID matches the package header.
- A verified contact may be presented as verified only if the authenticated local trust store says so for that exact current key.
- An unknown sender can be shown as unknown/unverified after cryptographic signature verification against the public identity supplied by the package or user, but that does not establish human identity. The package must not auto-create a trusted contact.
- A changed or revoked contact must never be presented as verified. Do not silently fall back to another contact with a matching display name.
- User acceptance policy for unverified senders must be explicit and conspicuous; high-sensitivity sharing should require verified sender/recipient fingerprints.

**Decision M0-8 — scan accepted files before local persistence.** After package signature, recipient binding, HPKE authentication and inner manifest validation, run the existing offline import screening against each decrypted file before accepting it. The scan is a conservative static gate, not antivirus. Never execute content. A blocked file rejects the package or requires a clearly designed all-or-nothing policy; v1 should be all-or-nothing.

**Decision M0-9 — package metadata remains encrypted.** Put names, count, descriptions, sizes and file metadata in the encrypted manifest. The outer header keeps only the routing/cryptographic fields already defined by v1. The recipient must not see private manifest metadata before successful signature and AEAD verification.

## 6. Required Rust/IPC boundary

- React submits opaque file IDs and a contact reference; Rust resolves both against live state.
- Rust re-checks the vault is unlocked and all IDs belong to the current vault at operation time.
- No arbitrary filesystem paths, plaintext file bytes, private keys or DEKs cross IPC.
- Native open/save dialogs select package paths inside Rust. Rust opens the selected file with bounded, no-follow regular-file checks.
- Keep commands narrow: create package, inspect package, accept package, reject package, list received vaults, open/lock received vault, delete received vault.
- Inspect/verify commands return only authenticated preview fields. No manifest metadata before verification.
- Long operations need a clear lock/cancellation policy. A stale async result must never restore data after lock. The existing vault session mutex and frontend operation-scope pattern should inform the design.

## 7. Verification evidence

The following baseline command was run on this branch before any application-code changes:

```text
cd desktop
cargo test --manifest-path src-tauri/Cargo.toml --locked

94 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out
0 main-binary tests; 0 doc tests
exit code 0
```

The ignored test is the real macOS Keychain integration test and is intentionally reserved for explicit platform acceptance. This validates the current baseline only; it does not validate a future sharing workflow or Windows/Linux credential storage.

The transfer unit tests prove primitive and codec behaviour. They do not prove package file workflows, contact-store integrity, replay durability, received-vault recovery or cross-platform application acceptance.

## 8. Remaining design questions before Milestone 1

These product/storage decisions must be answered by inspecting the current vault lifecycle and proposing the least invasive implementation:

1. **Received-vault password:** Recommendation: prompt for a new password when creating the received vault; never derive it from the sender's vault or package.
2. **Sender receipt:** Recommendation: retain the authenticated public key and trust-at-receipt snapshot, while showing current trust separately if the contact is later revoked.
3. **Rejected package tombstones:** Recommendation: retain a minimal package-ID tombstone only when the user explicitly chooses “Reject and block this package”; ordinary dismissal should not create a permanent block.
4. **Unknown sender acceptance:** Recommendation: allow only after a prominent explicit warning and user confirmation; do not call the sender verified.

Do not silently settle these UX policy questions in code. Record the final decisions before implementing the corresponding flows.
