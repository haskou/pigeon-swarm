// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the `VerifiedDeviceList::with_trusted_revocations` and
//! `VerifiedDeviceList::restricted_to_allowed_pairs` bans in `clippy.toml`.
//!
//! Each function below applies unsigned sets to a list through one of
//! the ways a ban could be walked around: a method call, the fully qualified
//! path, the `<T>::` form, a type alias and a method value, for each of the two
//! methods. `clippy_disallowed` runs clippy on this example and counts one
//! error per shape and method, so a ban that
//! names something unreachable, or a spelling clippy resolves differently,
//! shows up as a missing error. The example is never built into a product: it
//! needs the `lint-negative-controls` feature.
//!
//! It lives under `tests/clippy_controls/` and Cargo registers it by path
//! (`Cargo.toml`, `tests/clippy_disallowed.rs`).

use pigeon_crypto::identity_records::device_list::{VerifiedDeviceList, reload::StoredCheckpoint};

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

/// `restricted_to_allowed_pairs` through a method call.
fn restricted_method_call(list: &VerifiedDeviceList, checkpoint: &StoredCheckpoint) {
    let _ = list.restricted_to_allowed_pairs(&[], &[], &[], checkpoint);
}

/// `restricted_to_allowed_pairs` through the fully qualified path.
fn restricted_ufcs(list: &VerifiedDeviceList, checkpoint: &StoredCheckpoint) {
    let _ = VerifiedDeviceList::restricted_to_allowed_pairs(list, &[], &[], &[], checkpoint);
}

/// `restricted_to_allowed_pairs` through the `<T>::` form.
fn restricted_angle_bracket_form(list: &VerifiedDeviceList, checkpoint: &StoredCheckpoint) {
    let _ = <VerifiedDeviceList>::restricted_to_allowed_pairs(list, &[], &[], &[], checkpoint);
}

/// `restricted_to_allowed_pairs` through a type alias.
fn restricted_through_an_alias(list: &Held, checkpoint: &StoredCheckpoint) {
    let _ = Held::restricted_to_allowed_pairs(list, &[], &[], &[], checkpoint);
}

/// `restricted_to_allowed_pairs` taken as a method value and called through it.
fn restricted_method_value(list: &VerifiedDeviceList, checkpoint: &StoredCheckpoint) {
    let apply = VerifiedDeviceList::restricted_to_allowed_pairs;
    let _ = apply(list, &[], &[], &[], checkpoint);
}

fn main() {}
