// SPDX-License-Identifier: AGPL-3.0-only
//! Exact operation counts of the constant-work checks, for tests only (ADR 0021
//! sections 2.3, 2.5, 2.14 and ADR 0025 section 2.6.1).
//!
//! The counts live in `pigeon-crypto-base` (ADR 0004 section 3) and keep this
//! public path; the record hooks stay inside this crate, at its verifiers and
//! hash sites (ADR 0025 section 2.8.8). Compiled only with the `test-support`
//! feature, which turns on the same feature of `pigeon-crypto-base`.
// Module-wide because clippy refuses lint attributes on a `use` item
// (`useless_attribute`); `tests/it/public_inventory.rs` fails on any `pub use`
// that `public_items.txt` does not list.
#![expect(
    clippy::pub_use,
    reason = "ADR 0004 section 3: the counts live in pigeon-crypto-base and keep their \
              public path here; `public_items.txt` lists each re-export"
)]

pub use pigeon_crypto_base::work_count::NO_WORK;
pub use pigeon_crypto_base::work_count::WorkCounts;
pub use pigeon_crypto_base::work_count::reset;
pub use pigeon_crypto_base::work_count::take;
pub(crate) use pigeon_crypto_base::work_count::{
    record_canonical_key_check, record_classical_signature_check, record_hashed_bytes,
    record_post_quantum_signature_check,
};
