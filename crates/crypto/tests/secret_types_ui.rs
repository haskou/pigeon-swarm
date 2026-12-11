// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests for the secret-type policy (ADR 0001 section 2.7.2 item
//! 3).
//!
//! `tests/ui/fail/<type>_<trait>.rs` each try one forbidden operation (`Debug`,
//! `Display`, `Serialize`, `Deserialize`, `Clone`, `Copy`, `PartialEq`, `Hash`
//! or `Default`) on one of the secret types (`Password`, `Seed`,
//! `IdentityPrivateKey`, `DeviceAuthKey`, `PendingSeed`, `RootKey`, `Unlocked`,
//! which holds one, `DatabaseKey`, the record keys `RecordKeys` of ADR 0002
//! section 2.12, the hedge key `HedgeKey`, the ML-DSA-87 identity key
//! `IdentityPqKey`, the private prekeys `PrivatePrekeys` and
//! `PrivateOneTimePrekeys`, and the keystore `Factor`, the port's `RawOutput`
//! buffer and its `T1Value`, ADR 0008 section 2.7 rule 5) and must **not
//! compile**;
//! the expected compiler output sits in the `.stderr` next to it, so a file
//! that stops compiling for a different reason (a typo, a missing import) is
//! also caught. The same directory holds the API-shape tests of ADR 0001
//! section 2.5 (a)-(e) for the seed creation flow (`seed_generate_is_not_public`,
//! `pending_seed_struct_literal`, `pending_seed_from_seed`,
//! `seed_has_no_expose_for_display`, `display_text_cannot_escape_the_closure`,
//! `pending_seed_confirm_twice`) and the other API-shape tests (`account_id_*`,
//! `identity_public_key_*`, `libsignal_types_are_not_reexported`,
//! `secret_blocks_are_private`, and
//! `session_initiate_to_device_public_bundle`: a bare `PublicBundle` cannot
//! start a device-bound session; `unlocked_kind_*`: the kind
//! token of a verified unlock has no constructor from a byte, no struct
//! expression, no readable field and no default, no
//! conversion from a stored wrap (`unlocked_kind_from_wrap`) and no `Debug`
//! (`unlocked_kind_debug`: it holds copies of the wraps); the provisioning of
//! device linking: `provisioning_session_start_from_*` (only a
//! `VerifiedLinkingTarget` starts one),
//! `verified_linking_target_public_bundle_is_private`,
//! `provisioning_plaintext_no_read` and the forbidden traits of the
//! provisioning types; and the verified mailbox registration:
//! `mailbox_registration_check_floor_is_private` (no floor check on a record
//! whose signature was not checked), `verified_mailbox_registration_struct_literal`
//! and `verified_mailbox_registration_from_record` (the only way to the verified
//! type is `MailboxRegistration::verify_signature`); and `version_window_*`: a
//! version window with a floor of 0 or a floor above its newest version does
//! not compile).
//!
//! `base_secret_*` try `Debug`, `Display` and `Serialize` on the heap block
//! `Secret` of `pigeon-crypto-base`, which every secret type of this crate
//! wraps; `pass/base_secret_is_nameable` is their control.
//! `same_account_rule_outside_the_crate` implements the identity store's
//! address rule `SameAccount` from another crate: the trait is sealed inside
//! this crate, and its one implementer is the crate's address module.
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
    // Two `TestCases`, one per kind: trybuild checks all the compile-fail files
    // of a run that has no `pass` file with one `cargo check --keep-going`, and
    // builds a run that mixes both kinds one file at a time (191 nested `cargo`
    // calls here). Every file is still compiled and its `.stderr`
    // compared, so nothing is checked less; the pass run goes first, as before.
    {
        let pass = trybuild::TestCases::new();
        pass.pass("tests/ui/pass/*.rs");
    }
    let fail = trybuild::TestCases::new();
    fail.compile_fail("tests/ui/fail/*.rs");
}
