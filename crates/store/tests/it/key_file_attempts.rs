// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 attempt list of a profile (card PS-967, holder SL-HOLD-PS967 notes 3/6
//! to 5/6 and 7/6, ruling 8/6; ADR 0008 section 2.10): recording, the T1
//! creation from an attempt, the clean-up and its live rule, and the removal
//! refusal, on real files under a real profile lock.
//!
//! The source of the clean-up is a scripted `os-keychain` double: it stands in
//! for the credential store, not for cryptography, records every name it is
//! asked to remove and answers a scripted outcome. The wraps of the fixtures are
//! structurally valid and never opened, as in `tests/it/key_files.rs`.
//!
//! The move onto T1 (card PS-973, holder SL-HOLD-PS973 5/7 cases S1 to S4) takes
//! the token of a real re-wrap: a real password-only key file (Argon2id at the
//! test cost of ADR 0002 section 2.3, AES-256-GCM) re-wrapped by `pigeon-crypto`
//! through a T1 store kept in memory, which stands in for the OS credential
//! store, not for cryptography. The key files are read back with
//! `KeyFiles::with_kdf_cost` and the test cost, so they run outside the
//! `argon2-heavy` nextest group.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod clean_up;
mod crash_points;
mod kind_change;
mod kind_change_onto_t1;
mod recording;
mod removal;
mod stale_step;
pub(crate) mod support;
mod t1_rewrap;
