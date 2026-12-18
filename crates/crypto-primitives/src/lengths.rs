// SPDX-License-Identifier: AGPL-3.0-only
//! The lengths that several modules of this crate share, each with one home:
//! a 32-byte key, the canonical seed, an AES-256-GCM nonce and tag, and the
//! process context of a hedged value. A length that only one module uses stays
//! in that module.

/// Length of every 32-byte key and secret of this crate: a derived key of the
/// seed (ADR 0001 section 2.3), the database key with `Kt` and `Ks` (ADR 0002
/// section 2.12), the hedge keys `HK`, `OHK` and `NHK`, a root key with the
/// AES-256-GCM key made of it and the 32-byte `X` of a nonce row (ADR 0013
/// section 3.2), the operator key, a node secret and an identity seed of a
/// node (ADR 0031 sections 5.1 and 5.2).
pub(crate) const KEY_LEN: usize = 32;

/// Length of the canonical seed: 64 ASCII bytes (ADR 0001 section 2.1), the
/// input of the seed derive and the `S` of the root-key row (ADR 0013 section
/// 3.2).
pub(crate) const SEED_LEN: usize = 64;

/// Length of an AES-256-GCM nonce.
pub(crate) const NONCE_LEN: usize = 12;

/// Length of an AES-256-GCM tag.
pub(crate) const TAG_LEN: usize = 16;

/// Length of the process context of a hedged value: `u64` BE start time ‖
/// `u64` BE counter (ADR 0013 section 3.2).
pub(crate) const PROCESS_CONTEXT_LEN: usize = 16;
