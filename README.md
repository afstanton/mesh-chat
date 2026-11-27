# mesh-chat

Offline-first causal messaging, group authorization, and sync primitives built on `mesh-identity`.

## Modules

- `limits`: Resource ceilings and protocol bounds.
- `cbor`: Deterministic CBOR encoding and bounded canonical decoding.
- `auth`: Device authorization, monotonic revocation, and `CertifiedRoster` traits.
- `envelope`: Group-bound `AppArtifact`, canonical `Envelope`, and `SyncControl`.
- `dag`: Unified `CausalHistory` with live-verified and backfilled provenance.
- `fork`: Frontier head comparison and bounded `ForkSnapshotRing`.

## Features

- `default = []`: Core protocol primitives (all modules above are always available).
- `test-support`: Reserved for future integration test helpers.

## Security & Non-Claims

- `#![forbid(unsafe_code)]`
- Bounded CBOR decoding (`MAX_CBOR_DEPTH = 8`) with canonical round-trip verification.
- Explicit resource ceilings on envelopes, causal parents, pending DAG buffers, and revocation entries.
- `CausalHistory::insert_live` requires `VerifiedLiveEnvelope`; the caller's MLS layer is responsible for authenticating ciphertext and verifying `author_persona` and `author_device_leaf_pk` against the MLS leaf credential before constructing `VerifiedLiveEnvelope`.
- `RecordProvenance::BackfilledUnverified` records are not MLS-ciphertext-verified; consumers must surface provenance appropriately.
