// SPDX-License-Identifier: AGPL-3.0-only
//! The items that `pigeon-crypto` and its key adapter both need, in a crate
//! below both: the locked block of the secret types ([`secret`]), the device
//! id ([`device`]), the length of an account id ([`account`]), the error of
//! these items ([`error`]) and, for tests only, the operation counts of the
//! constant-work checks (`work_count`) and the wiped-on-drop probe of the
//! secret types (`test_support`).
//!
//! What may live here: plain types and constants with no cryptographic act.
//! The crate has no edge to a cryptographic library or to `rand`, `rand_core`
//! or `getrandom`, and its only internal edge is `pigeon-platform`, for the
//! locked-allocation port (ADR 0004 section 3; `[crypto]` and `[direction]` of
//! `tools/guards/metadata_check.py`); `pigeon-crypto` and `pigeon-keys` are
//! its only dependents, and `pigeon-crypto` keeps the public paths of these
//! items.
#![deny(clippy::pub_use, unreachable_pub, missing_docs)]

pub mod account;
pub mod device;
pub mod error;
pub mod secret;
// The operation counts of the constant-work tests; absent from a product build
// (`tools/dev/product-artifact-check.sh`, `PAC_MARKERS`).
#[cfg(any(test, feature = "test-support"))]
pub mod work_count;
// The one wiped-on-drop probe of the tests of this crate, `pigeon-keys` and
// `pigeon-crypto`; absent from a product build
// (`tools/dev/product-artifact-check.sh`, `PAC_MARKERS`).
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    //! Compile-time probes for the tests of the secret types.

    use zeroize::ZeroizeOnDrop;

    /// Compiles only for a type whose values wipe themselves on drop.
    pub const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
}
