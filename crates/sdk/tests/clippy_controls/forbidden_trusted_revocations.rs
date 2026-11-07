// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the `VerifiedDeviceList::with_trusted_revocations` ban
//! in `clippy.toml` (card PS-960, SL-HOLD-PS960 H10).
//!
//! Each function below applies unsigned tombstones to a list through one of
//! the ways the ban could be walked around: a method call, the fully qualified
//! path, the `<T>::` form, a type alias and a method value. `clippy_disallowed`
//! runs clippy on this example and counts one error per shape, so a ban that
//! names something unreachable, or a spelling clippy resolves differently,
//! shows up as a missing error. The example is never built into a product: it
//! needs the `lint-negative-controls` feature.
//!
//! It lives here and not in `examples/` because the crypto scan
//! (`crates/crypto/tests/trusted_revocations.rs`) reads every file under
//! `crates/sdk/examples` and admits a call of the function only in
//! `crates/sdk/src`; `tests/` is skipped by that scan.

use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;

/// The same type under another name.
type Held = VerifiedDeviceList;

/// `with_trusted_revocations` through a method call.
fn method_call(list: &VerifiedDeviceList) {
    let _ = list.with_trusted_revocations(&[]);
}

/// `with_trusted_revocations` through the fully qualified path.
fn ufcs(list: &VerifiedDeviceList) {
    let _ = VerifiedDeviceList::with_trusted_revocations(list, &[]);
}

/// `with_trusted_revocations` through the `<T>::` form.
fn angle_bracket_form(list: &VerifiedDeviceList) {
    let _ = <VerifiedDeviceList>::with_trusted_revocations(list, &[]);
}

/// `with_trusted_revocations` through a type alias.
fn through_an_alias(list: &Held) {
    let _ = Held::with_trusted_revocations(list, &[]);
}

/// `with_trusted_revocations` taken as a method value and called through it.
fn method_value(list: &VerifiedDeviceList) {
    let apply = VerifiedDeviceList::with_trusted_revocations;
    let _ = apply(list, &[]);
}

fn main() {}
