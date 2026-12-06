// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the root-key method entry in `clippy.toml`: `Unlocked::into_parts`.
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
//! The type `RootKey` has no entry: a pinned suppression site of the type lint cannot sit on a
//! field, an impl bound or a type alias, so the profile keeps the key out of its domain modules by
//! `Vault`'s visibility and its assertions instead. The other producers of a key,
//! `key_unlock::unlock`, `create::create` and `set_up::write_new_key_files`, are not public, so no
//! example can name them; their control is the pinned `expect` at their pinned callers in the crate
//! (`ROOT_KEY_ENTRIES_CONTROLLED_IN_CRATE` of `tests/clippy_disallowed.rs`).
//!
//! It lives under `tests/clippy_controls/` and Cargo registers it by path (`Cargo.toml`,
//! `tests/clippy_disallowed.rs`).

use pigeon_crypto::local_protection::Unlocked;
use pigeon_crypto::local_protection::Unlocked as RenamedUnlocked;

type UnlockedAlias = Unlocked;

/// The glob import of the module of the type.
mod glob {
    use pigeon_crypto::local_protection::*;

    pub fn splits(unlocked: Unlocked) {
        let _ = unlocked.into_parts();
    }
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
}
