// SPDX-License-Identifier: AGPL-3.0-only
//! The NIST ACVP vectors of ML-KEM-1024 (spec §3.12, ADR 0001 [A33]), as text
//! for the known-answer tests in `keys/canary_tests.rs`.
//!
//! They live outside `src/keys` because the key-type lint driver refuses
//! `include!`, `include_str!` and `include_bytes!` called inside the adapter
//! (`INCLUDE_MACROS` in `tools/guards/keylint/driver/src/expansions.rs`): such a
//! call loads bytes at compile time that the digest of `src/keys` does not
//! cover. Here they are plain data, which the adapter's tests take as input.
//! The files are cut from ACVP-Server commit `975de31e` by
//! `tests/vectors/ml_kem_1024/cut_acvp.py`. Compiled for tests only.

pub(crate) const ACVP_KEYGEN: &str = include_str!("../tests/vectors/ml_kem_1024/acvp_keygen.txt");
pub(crate) const ACVP_ENCAP: &str = include_str!("../tests/vectors/ml_kem_1024/acvp_encap.txt");
pub(crate) const ACVP_DECAP: &str = include_str!("../tests/vectors/ml_kem_1024/acvp_decap.txt");
pub(crate) const ACVP_EK_CHECK: &str =
    include_str!("../tests/vectors/ml_kem_1024/acvp_ek_check.txt");
pub(crate) const ACVP_DK_CHECK: &str =
    include_str!("../tests/vectors/ml_kem_1024/acvp_dk_check.txt");
