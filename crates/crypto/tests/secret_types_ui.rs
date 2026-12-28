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
//! buffer and its `T1Value`, ADR 0008 section 2.7 rule 5; `password_key_debug`
//! and `primitive_factor_debug` try `Debug` on the primitive layer's `PwKey`
//! and `Factor`) and must **not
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
//! The admission token of ADR 0021 section 2.3.1 (`admission_token_*` for
//! `AdmissionToken`, `admission_token_bytes_*` for the `pigeon-proto` type a
//! `Register` carries it in) tries `Debug`, `Display`, `Clone`, `PartialEq` and
//! `Serialize`.
//!
//! The node keys of ADR 0031 (`operator_key_*`, `node_secret_*`,
//! `node_hedge_key_*`, `node_identity_seed_*`, `network_key_*`) try `Debug`,
//! `Display`, `Serialize` and `Clone`, and `PartialEq` on the identity seed and
//! the network key; `identity_seed_bytes_cannot_escape_the_closure` and
//! `network_key_bytes_cannot_escape_the_closure` let no borrow of the bytes out
//! of the closure that takes them (section 5.5 requirement 1; a copy is not
//! refused).
//!
//! `base_secret_*` try `Debug`, `Display` and `Serialize` on the locked block
//! `Secret` of `pigeon-crypto-base`, which every secret type of this crate
//! wraps; `pass/base_secret_is_nameable` is their control.
//! `same_account_rule_outside_the_crate` keeps the old path of the identity
//! store's address rule `SameAccount`: the rule is fixed inside `pigeon-keys`
//! with no trait a caller can implement, and this crate has no `keys` module
//! that could name one (the boundary case `same_account_rule_is_not_a_public_trait`
//! holds the adapter side).
//!
//! `signing_domain_constructor_is_private` and the `device_auth_*_domain`,
//! `dual_*_domain`, `mailbox_key_sign_*_domain` and
//! `mailbox_write_key_sign_*_domain` cases hold the typed signing domains of
//! ADR 0001 section 2.3.1: no crate but `pigeon-proto` makes a domain, and a
//! byte string or a domain of another key kind does not reach a signer or a
//! verifier; their twins are in `pass/signing_domain_twins.rs`.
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

use pigeon_test_support::trybuild::refused_error_lines;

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

/// Each case of `tests/ui/boundary/` with the only error codes its `.stderr`
/// may carry. The libsignal cases resolve no libsignal path (E0432, E0433):
/// the crate has no edge to the five libsignal packages, normal, build or dev
/// (ADR 0004). The adapter cases reach no libsignal value, gate or raw key
/// through `pigeon_keys`; the identity cases keep the crate-private methods of
/// the identity keys private (E0624). The `seed_*` cases hold the purpose
/// functions of the primitive layer `pigeon-crypto-primitives`: no label, no
/// second argument, no other input length, no crossed output, no field, byte
/// getter, `Clone`, `Debug`, `Default` or struct expression; one code each,
/// with their twins in `pass/seed_purpose_twins.rs`. The `argon2_*`,
/// `password_key_*`, `cost_*`, `unlock_*` and `factor_*` cases hold the same
/// for the password key, the wrap keys and the keystore factor of the primitive
/// layer (no `argon2` path in this crate, no raw cost, no label, no byte exit,
/// no crossed input or output), with their twins in
/// `pass/password_chain_purpose_twins.rs`. `Cost::test` and
/// `Factor::test_bytes` have no case: the `test-support` feature is on in the
/// graph of this harness, so they resolve; the product artifact check holds
/// their absence from a release build. The `history_*` and `record_keys_*`
/// cases hold the object key of the history root and the record keys of the
/// database key the same way (the 35 header bytes and no other input, no
/// crossed root or purpose, no byte exit, no `Clone`, no `Debug`), with their
/// twins in `pass/storage_keys_purpose_twins.rs`. The `hkdf_*`, `hedged_*` and
/// `hedge_key_*` cases hold the hedged derivation of the primitive layer (no
/// `hkdf` path in this crate, no label, no chosen `R`, no byte exit, no key
/// made by hand, a hedge key made of a root key only), and the `root_key_*`
/// cases hold the root key (no byte exit, no field reach, no key of chosen
/// bytes), with their twins in `pass/random_purpose_twins.rs`, which
/// also holds the closed domain enum. `with_planted_r` has no case for the
/// same reason as `Cost::test`: the product artifact check holds its absence.
/// The `node_*`, `network_key_*` and `operator_key_*` cases hold the node keys of
/// ADR 0031 sections 5.1, 5.2, 5.5 and 5.8: no byte exit, no field, no constructor from
/// bytes or by conversion, no unsealed producer, a network id type for a
/// private instance, the charter on every function that draws, builds, seals
/// or opens, the seed and the network key consumed once, and no hedged domain enum variant for rows
/// 11 and 37 to 40, with their twins in `pass/node_keys_twins.rs`. The
/// `creation_*` and `first_device_list_*` cases hold the creation witness of ADR
/// 0028 section 2.2 rule 2 (one mint, no struct expression, no `Clone`, no
/// inference, spent by value) and `device_list_is_crate_private` holds the plain
/// signer, with their twins in `pass/creation_witness_twins.rs`.
/// The `listing_*` and `own_device_list_*` cases hold the listing grant of ADR
/// 0028 section 2.2 rule 2 (no struct expression, one mint of a unit, no `Clone`
/// or `Debug`, no inference, spent by value),
/// `device_list_with_intent_is_crate_private` holds the signer under it, and the
/// `kept_list_*` cases hold the kept list of ADR 0027 section 2.3 (no byte exit
/// of the intended list, by value or by reference, before the keep, one
/// observation per list), with their twins in
/// `pass/listing_grant_twins.rs`.
/// The `key_protection_*_takes_the_charter` cases hold the key protection
/// charter of ADR 0004 section 13.3: each of the ten root-key functions of
/// `local_protection`, `Unlocked::into_parts` and `os_keychain_source` takes
/// it as its last argument, so a call without it does not compile (E0061),
/// with their twins in `pass/key_protection_charter_twins.rs`.
/// The `fetched_answers_*` cases hold every answer of one rotation of the R3
/// fetch (ADR 0025 section 9.7): no struct expression, no set without the
/// directory charter, no way to drop an answer, no exit of the bytes; the
/// `reply_seal_*`, `refused_reply_seal_*` and `reply_confirmation_*` cases hold
/// the seal of the linking reply: the confirmed reply takes the confirmation
/// of the R3 decision by value and once, never a list, and the refused reply
/// takes no list; their twins are in `pass/linking_r3_twins.rs`.
const BOUNDARY_CASES: &[(&str, &[&str])] = &[
    ("account_keys_derive_ec_key", &["E0432", "E0433"]),
    ("aead_keys_do_not_cross_purposes", &["E0308"]),
    ("aead_takes_a_purpose_key_not_raw_bytes", &["E0308"]),
    ("argon2_path_does_not_resolve_in_crypto", &["E0432"]),
    ("bound_projection_of_node_args", &["E0432", "E0433"]),
    ("cost_is_not_built_by_hand", &["E0451"]),
    ("creation_confirm_mints_one_witness", &["E0382"]),
    ("creation_witness_has_no_second_mint", &["E0624"]),
    ("creation_witness_has_no_struct_literal", &["E0451"]),
    ("creation_witness_is_not_clone", &["E0599"]),
    ("creation_witness_is_not_made_by_inference", &["E0277"]),
    ("creation_witness_is_spent_by_the_first_list", &["E0382"]),
    ("decrypt_takes_the_floor_gated_stores", &["E0308"]),
    ("device_list_is_crate_private", &["E0624"]),
    ("device_list_with_intent_is_crate_private", &["E0624"]),
    ("factor_has_no_byte_exit", &["E0599", "E0624"]),
    ("factor_takes_no_raw_output", &["E0061"]),
    ("fetched_answers_drop_no_answer", &["E0599"]),
    ("fetched_answers_have_no_literal", &["E0451"]),
    (
        "fetched_answers_lend_no_list_bytes",
        &["E0599", "E0624", "E0277"],
    ),
    ("fetched_answers_take_a_charter", &["E0061"]),
    ("first_device_list_takes_the_witness_by_value", &["E0308"]),
    ("generic_signed_pre_key_key_pair", &["E0432", "E0433"]),
    ("hedge_key_has_no_byte_exit", &["E0599"]),
    ("hedge_key_is_not_built_by_hand", &["E0423"]),
    ("hedge_key_takes_the_root_key", &["E0308"]),
    ("hedged_takes_no_chosen_r", &["E0603"]),
    ("hedged_takes_no_raw_domain", &["E0308"]),
    ("history_key_is_not_derived_from_record_keys", &["E0599"]),
    ("history_object_key_is_the_object_purpose_key", &["E0308"]),
    ("history_object_key_takes_the_header", &["E0308"]),
    ("history_root_has_no_byte_exit", &["E0599"]),
    ("hkdf_path_does_not_resolve_in_crypto", &["E0432"]),
    (
        "identity_private_key_crate_methods_stay_private",
        &["E0624"],
    ),
    ("identity_public_key_crate_methods_stay_private", &["E0624"]),
    ("inferred_try_into_target", &["E0432", "E0433"]),
    ("kem_public_key_alias", &["E0432", "E0433"]),
    ("kem_secret_key_alias", &["E0432", "E0433"]),
    ("kept_list_is_observed_once", &["E0382"]),
    ("kept_list_unkept_bytes_are_private", &["E0599"]),
    ("kept_list_unkept_is_not_sent", &["E0599"]),
    (
        "key_protection_change_password_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_change_password_with_factor_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_create_password_only_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_create_password_only_with_seed_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_create_with_factor_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_create_with_new_hardware_key_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_create_with_os_keychain_takes_the_charter",
        &["E0061"],
    ),
    ("key_protection_into_attempt_takes_the_charter", &["E0061"]),
    ("key_protection_into_parts_takes_the_charter", &["E0061"]),
    (
        "key_protection_os_keychain_source_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_rewrap_onto_new_hardware_key_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_rewrap_onto_os_keychain_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_unlock_password_only_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_unlock_with_factor_takes_the_charter",
        &["E0061"],
    ),
    ("libsignal_core_curve_pair", &["E0432", "E0433"]),
    ("listing_grant_has_no_struct_literal", &["E0451"]),
    ("listing_grant_is_not_clone", &["E0599"]),
    ("listing_grant_is_not_debug", &["E0277"]),
    ("listing_unit_has_no_mint", &["E0624"]),
    ("listing_unit_has_no_struct_literal", &["E0451"]),
    ("listing_unit_is_not_clone", &["E0599"]),
    ("listing_unit_is_not_made_by_inference", &["E0277"]),
    ("listing_unit_is_spent_by_one_signature", &["E0382"]),
    ("network_key_is_consumed_once", &["E0382"]),
    ("network_key_is_not_built_from_bytes", &["E0599"]),
    ("newtype_field_is_private", &["E0616"]),
    ("newtype_has_no_libsignal_exit", &["E0599", "E0624"]),
    ("newtype_inferred_into_has_no_target", &["E0283"]),
    ("node_hedge_key_has_no_byte_exit", &["E0599"]),
    ("node_identity_seed_is_consumed_once", &["E0382"]),
    ("node_identity_seed_is_not_built_from_bytes", &["E0599"]),
    ("node_instance_takes_a_network_id", &["E0308"]),
    ("node_key_fields_are_private", &["E0616"]),
    ("node_key_types_have_no_conversion_from_bytes", &["E0277"]),
    ("node_keys_have_no_unsealed_producer", &["E0425", "E0599"]),
    ("node_keys_take_the_charter", &["E0061"]),
    ("node_rows_are_not_hedge_domains", &["E0599"]),
    ("node_secret_has_no_byte_exit", &["E0599"]),
    ("node_secret_is_not_built_from_bytes", &["E0599"]),
    ("operator_key_has_no_byte_exit", &["E0599"]),
    ("operator_key_is_not_built_from_an_array", &["E0599"]),
    ("own_device_list_takes_the_unit_by_value", &["E0308"]),
    ("password_key_field_is_private", &["E0616"]),
    ("password_key_has_no_byte_exit", &["E0599", "E0624"]),
    ("password_key_is_not_cloned", &["E0599"]),
    ("password_key_takes_no_raw_cost", &["E0308"]),
    ("prekey_id_has_no_libsignal_exit", &["E0599", "E0624"]),
    ("record_gate_is_not_a_public_trait", &["E0432", "E0603"]),
    ("record_keys_are_not_cloned", &["E0599"]),
    ("record_keys_have_no_byte_exit", &["E0616"]),
    ("record_keys_have_no_debug", &["E0277"]),
    ("record_keys_take_no_history_root", &["E0308"]),
    ("refused_reply_seal_takes_no_device_list", &["E0308"]),
    ("reply_confirmation_is_spent_by_one_seal", &["E0382"]),
    ("reply_seal_takes_no_verified_device_list", &["E0308"]),
    ("root_key_field_is_private", &["E0616"]),
    ("root_key_has_no_byte_exit", &["E0599"]),
    ("root_key_is_not_built_from_bytes", &["E0599"]),
    ("s0_spelled_public_key", &["E0432", "E0433"]),
    ("s1_curve_pair_literal_full_path", &["E0432", "E0433"]),
    ("s2_kem_pair_literal_full_path", &["E0432", "E0433"]),
    ("s3_pattern_destructure", &["E0432", "E0433"]),
    ("s4_bundle_builder_glob", &["E0432", "E0433"]),
    ("s5_session_from_unvalidated_bundle", &["E0432", "E0433"]),
    (
        "same_account_rule_is_not_a_public_trait",
        &["E0432", "E0603"],
    ),
    ("seed_derivation_takes_no_label", &["E0603"]),
    ("seed_derivation_takes_only_the_seed", &["E0061"]),
    ("seed_derivation_takes_the_64_byte_seed", &["E0308"]),
    ("seed_output_field_is_private", &["E0616"]),
    ("seed_output_has_no_borrowing_byte_exit", &["E0599"]),
    ("seed_output_is_not_built_by_hand", &["E0423"]),
    ("seed_output_is_not_clone", &["E0599"]),
    ("seed_output_is_not_debug", &["E0277"]),
    ("seed_output_is_not_default", &["E0599"]),
    ("seed_outputs_do_not_cross_purposes", &["E0308"]),
    ("signal_crypto_aes_gcm", &["E0432", "E0433"]),
    ("spqr_state", &["E0432", "E0433"]),
    ("unlock_inputs_are_typed", &["E0308"]),
    ("unlock_output_is_the_wrap_purpose_key", &["E0308"]),
    ("unlock_takes_no_label", &["E0603"]),
];

/// The directory of the boundary cases, relative to the crate root.
const BOUNDARY_DIR: &str = "tests/ui/boundary";

#[test]
fn no_libsignal_path_resolves_outside_the_key_adapter() {
    // trybuild gives each case the normal and dev dependencies of this crate,
    // so a libsignal edge of any kind lets a libsignal case compile.
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/boundary/*.rs");
}

#[test]
fn every_boundary_case_fails_only_with_its_listed_error_codes() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(BOUNDARY_DIR);
    let mut on_disk: Vec<String> = std::fs::read_dir(&root)
        .unwrap_or_else(|error| panic!("{}: {error}", root.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}: {error}", root.display()))
                .file_name()
        })
        .filter_map(|name| name.to_str().map(str::to_owned))
        .filter_map(|name| name.strip_suffix(".rs").map(str::to_owned))
        .collect();
    on_disk.sort();
    let listed: Vec<String> = BOUNDARY_CASES
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert_eq!(
        on_disk, listed,
        "the cases on disk are not the listed cases"
    );
    let mut broken = Vec::new();
    for (name, allowed) in BOUNDARY_CASES {
        let stderr_path = root.join(format!("{name}.stderr"));
        let Ok(stderr) = std::fs::read_to_string(&stderr_path) else {
            broken.push(format!("{name}: no .stderr"));
            continue;
        };
        if !root.join(format!("{name}.stderr.license")).is_file() {
            broken.push(format!("{name}: no .stderr.license"));
        }
        for line in refused_error_lines(&stderr, allowed) {
            broken.push(format!("{name}: {line}"));
        }
    }
    assert!(
        broken.is_empty(),
        "boundary cases off their rule:\n{}",
        broken.join("\n")
    );
}
