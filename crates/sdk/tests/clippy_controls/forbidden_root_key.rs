// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the root-key entries in `clippy.toml`: the method `Unlocked::into_parts`
//! and the type `RootKey`.
//!
//! Each function below reaches the entry through one of the ways a ban could be walked around: a
//! call, the fully qualified path, the `<T>::` form, a `use ... as` rename, a type alias, a glob
//! import, a function value and a closure. `clippy_disallowed` runs clippy on this example and
//! counts one error per use, so an entry that names something unreachable, or a spelling clippy
//! resolves differently, shows up as a missing error. The example is never built into a product: it
//! needs the `lint-negative-controls` feature.
//!
//! `fn inferred` is the shape with no type spelled: the key arrives through the destructuring of
//! `Unlocked::into_parts`, so only the method entry sees it (ADR 0028 section 2.5.5, escape E-r).
//! The type `RootKey` has an entry of its own, with no site in the crate: every place a type can
//! be written (an import, a rename, an alias, a parameter, a return, a field, a generic bound, a
//! turbofish and a glob import) is below, one error each. The producers of a key are in
//! `pigeon-key-protection`, which returns a `RootKeyHandle` and never the key.
//!
//! It lives under `tests/clippy_controls/` and Cargo registers it by path (`Cargo.toml`,
//! `tests/clippy_disallowed.rs`).

use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::RootKey as RenamedKey;
use pigeon_crypto::local_protection::Unlocked;
use pigeon_crypto::local_protection::Unlocked as RenamedUnlocked;

type UnlockedAlias = Unlocked;
type KeyAlias = RootKey;

/// A field of the type.
struct HoldsAKey {
    _key: RootKey,
}

/// A parameter and a return of the type.
fn takes_a_key(_key: RootKey) {}

fn returns_a_key() -> Option<RootKey> {
    None
}

/// A generic bound that names the type.
fn bound_by_a_key<T: Into<RootKey>>(_value: T) {}

/// A turbofish that names the type.
fn turbofish() {
    let _ = Vec::<RootKey>::new();
}

/// A renamed import and an alias, used as a type.
fn takes_a_renamed_key(_key: RenamedKey) {}

fn takes_an_aliased_key(_key: KeyAlias) {}

/// The glob import of the module of the type.
mod glob {
    use pigeon_crypto::local_protection::*;

    pub fn splits(unlocked: Unlocked) {
        let _ = unlocked.into_parts();
    }

    pub fn takes_a_glob_key(_key: RootKey) {}
}

/// `Unlocked::into_parts` in the ways a call can be written.
fn into_parts(unlocked: Unlocked) {
    let _ = unlocked.into_parts();
}

fn into_parts_by_path(unlocked: Unlocked) {
    let _ = Unlocked::into_parts(unlocked);
}

fn into_parts_fully_qualified(unlocked: Unlocked) {
    let _ = pigeon_crypto::local_protection::Unlocked::into_parts(unlocked);
}

fn into_parts_by_the_type_form(unlocked: Unlocked) {
    let _ = <Unlocked>::into_parts(unlocked);
}

fn into_parts_renamed(unlocked: RenamedUnlocked) {
    let _ = RenamedUnlocked::into_parts(unlocked);
}

fn into_parts_aliased(unlocked: UnlockedAlias) {
    let _ = UnlockedAlias::into_parts(unlocked);
}

fn into_parts_as_a_value() {
    let _value = Unlocked::into_parts;
}

fn into_parts_in_a_closure(unlocked: Unlocked) {
    let _ = (|held: Unlocked| held.into_parts())(unlocked);
}

/// The inferred binding: no line spells `RootKey`, the method entry is the one
/// that sees the key.
fn inferred(unlocked: Unlocked) {
    let (key, _) = unlocked.into_parts();
    drop(key);
}

fn main() {
    let _ = (
        into_parts,
        into_parts_by_path,
        into_parts_fully_qualified,
        into_parts_by_the_type_form,
        into_parts_renamed,
        into_parts_aliased,
        into_parts_as_a_value,
        into_parts_in_a_closure,
        inferred,
        glob::splits,
    );
    let _ = (
        takes_a_key,
        returns_a_key,
        bound_by_a_key::<RenamedKey>,
        turbofish,
        takes_a_renamed_key,
        takes_an_aliased_key,
        glob::takes_a_glob_key,
    );
    let _ = HoldsAKey {
        _key: unreachable_key(),
    };
}

/// A key out of nothing, so the field control builds without a real key.
fn unreachable_key() -> RootKey {
    unreachable!("the control is only linted, never run")
}
