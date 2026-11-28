# AGENTS.md: Developer & Agent Guidelines for `mesh_chat` (Dart Bindings)

> **PRIMARY DIRECTIVE FOR ALL AGENTS:**
> The `mesh_chat` Dart package is a **pure Dart binding** with **Dart Native Assets** (`dart:ffi`) for the standalone `mesh-chat` Rust library.
> It must be **completely self-contained**, maintain **zero Flutter framework dependencies**, and project the underlying Rust cryptography and protocol state machines into idiomatic, defensive Dart without introducing speculative abstractions.

---

## 1. Architectural Principles & Boundaries

1. **Pure Dart (Framework Agnostic):**
   - Do **NOT** introduce `flutter` or any UI framework dependencies. The library must run identically in Flutter, Dart CLI tools, background isolates, and server-side environments.

2. **Defensive FFI & Memory Safety:**
   - **Zero Raw Panics Crossing C-ABI:** Every `extern "C"` function in `native/src/lib.rs` must use the `ffi_guard*` helpers (`std::panic::catch_unwind(AssertUnwindSafe(...))`).
   - **Handle Poisoning:** Any native panic must mark the owning handle(s) as poisoned (`poisoned = true`), record the panic message, and return `MESH_CHAT_ERR_PANIC`. Subsequent calls on that handle must immediately fail with `PoisonedHandleException`.
   - **Pre-Allocation Input Validation:** Always enforce defensive bounds on untrusted input in both Dart and Rust before allocating native memory.
   - **Error Channel Hygiene:** Every native entry point must invoke `clear_last_error()` immediately upon entry to prevent stale TLS error text leakage.
   - **Secret Zeroization:** Native buffers holding `masterKey`, `personaSeed`, or `RecoveryKey` bytes, plus temporary Dart `Arena` and `Uint8List` buffers, are explicitly zeroized immediately after use. `personaSeed` in `.meshbak` export/restore is passed through a dedicated wipeable binary buffer rather than JSON strings (note that Dart `String` values such as Base32 recovery keys are immutable on the Dart VM heap).
   - **Concurrency Constraint:** Native handles wrap raw synchronous pointers without internal locking. `ChatDevice` and `ChatGroupHandle` instances must not be accessed concurrently across multiple Dart isolates; UI apps should host all handles inside a single dedicated background `Isolate`.
   - **Rollback Protection & Seeds:** `ChatDevice.openOrCreate` supports an optional `anchorPath` file-backed monotonic commit-sequence anchor. Because `mesh-chat` `0.1.0` requires `personaSeed` on `open_or_create`, callers are responsible for zeroizing their Dart `Uint8List` seed buffers after calls return.

3. **Strict Library Privacy & Ownership:**
   - Raw pointers (`ffi.Pointer<ffi.Void>`) and internal state machine handles must never be exposed to consumers.
   - `ChatGroupHandle` retains a reference to its owning `ChatDevice` and the native layer enforces `owner_device_id` on every group operation.

4. **Package Self-Containment & Dependency Invariants:**
   - `native/Cargo.toml` must depend only on published crates from `crates.io` (`mesh-chat = "0.1.0"`) with zero `path` or `git` dependencies.
   - Never reference repositories, sibling crates, or internal sandboxes outside `mesh-chat`. Local development overrides belong only in an uncommitted `.cargo/config.toml`.

---

## 2. Roadmap Slices

- [x] **Slice 1: Core Device, Group Messaging & QoL**
  - `ChatDevice` (`openOrCreate`, `personaPk`, `deviceMlsPk`, `createKeyPackage`, `recordRevocation`)
  - `ChatGroupHandle` (`create`, `joinFromWelcome` with `expectedGroupId`, `rejoinFromWelcome`, `load`, `addLeaves`, `selfUpdateCommit`, `commitPendingProposals`, `leaveGroup`, `removePersona`, `revokeDevice`, `sendChat`, `sendContent`, `sendAppState`, `receiveFrame`, `chatArchive`, `appArtifacts`, `searchMessages`, `activeLeaves`, `isArchived`, `epoch`, `groupId`)
  - QoL: `SafetyNumber`, `RecoveryKey` + `.meshbak` backup export/restore, `ContactProfile` encrypted storage (full + incremental) + `.vcf`/`.csv` import/export, `NotificationPrefs`, `PresenceControl`, and encrypted drafts.
- [x] **Slice 2: Blobs & History Bundle Import**
  - `BlobEncoder` (`encodeBytes`, `inspectPointer`, `serveRange`), `BlobPuller` (`start`, `resume`, `nextRequests`, `ingestRange`, `saveProgress`, `finish` with `SparseMemoryStore` or `VaultChunkStore`), and `ChatGroupHandle.importHistoryBundle`.
  - (`BackfillExporter` / `PendingBackfillRequest` await `Signer`-based device constructors in `mesh-chat` `0.1.1`.)
- [ ] **Slice 3: Transport & Relay Client**
  - `RelayClient`, `ChatTransportDriver`, WebSocket mailbox session.

---

## 3. Working Standards & Verification

Before presenting changes or submitting pull requests, **all** of the following must pass cleanly with zero warnings:

```bash
# 1. Native crate verification
cargo fmt --manifest-path native/Cargo.toml --check
cargo clippy --manifest-path native/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path native/Cargo.toml

# 2. Dart package verification
dart format --output=none --set-exit-if-changed .
dart analyze --fatal-infos
dart test

# 3. Upstream repository hygiene guard
cargo test --manifest-path ../../../Cargo.toml --test core_protocol public_repo_hygiene_has_no_private_references
```
