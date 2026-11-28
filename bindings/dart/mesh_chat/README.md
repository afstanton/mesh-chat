# mesh_chat

Pure-Dart bindings for [`mesh-chat`](https://crates.io/crates/mesh-chat) using Dart Native Assets (`dart:ffi`, `hooks`, and `native_toolchain_rust`).

## Features (Slice 1)

- **Encrypted Device Vault (`ChatDevice`)**: Open/create `redb` encrypted storage, persona/device Ed25519 keys, and MLS `KeyPackage` generation.
- **MLS Group Messaging (`ChatGroupHandle`)**: Create/load groups, add members (`addLeaves`), join via `Welcome`, send UTF-8 text or typed `ChatContent` (replies, reactions, edits, deletes), receive frames, and inspect the causal `chatArchive`.
- **Quality-of-Life Primitives**:
  - `SafetyNumber`: Symmetric 60-digit out-of-band fingerprint verification.
  - `RecoveryKey`: Checksummed Base32 keys and encrypted `.meshbak` archive export/restore.
  - `ContactCodec` & `ChatDevice.loadContacts` / `saveContacts`: Encrypted contact book plus vCard 4.0 and CSV import/export.
  - Encrypted unsent message drafts (`saveDraft`, `loadDraft`, `clearDraft`).

## Usage

See [example/mesh_chat_example.dart](example/mesh_chat_example.dart).
