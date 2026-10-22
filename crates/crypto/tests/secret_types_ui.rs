// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests for the secret-type policy (spec §3.4.3, PS-017).
//!
//! `tests/ui/fail/<type>_<trait>.rs` each try one forbidden operation (`Debug`,
//! `Display`, `Serialize`, `Deserialize`, `Clone`, `Copy`, `PartialEq`, `Hash`
//! or `Default`) on one of the three secret types and must **not compile**;
//! the expected compiler output sits in the `.stderr` next to it, so a file
//! that stops compiling for a different reason (a typo, a missing import) is
//! also caught.
//!
//! `tests/ui/pass/` is the negative control: a deliberately printable,
//! cloneable, copyable, comparable, hashable, defaultable, serializable and
//! deserializable dummy type, and the public names of the secret types, must
//! compile with exactly the same imports and expressions. If the harness or
//! the dependencies were broken, those would fail, so the compile-fail
//! results cannot be vacuous.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `TRYBUILD=overwrite ./dev cargo test -p pigeon-crypto --test secret_types_ui`
//! and review the diff: every file must still complain about the missing trait.

#[test]
fn secret_types_have_none_of_the_forbidden_trait_impls() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}
