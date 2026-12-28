// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of what the SDK keeps inside the crate, seen from outside it. Each file of
//! `tests/ui/fail/*.rs` tries one forbidden shape and must **not compile**; the expected compiler
//! output sits in the `.stderr` next to it, so a file that fails for another reason is also caught.
//! `tests/ui/pass/*.rs` are the controls: the permitted shapes compile, so no failure is the harness.
//!
//! The families, named by the file prefix of each case:
//! - the one linking state per profile (ADR 0025 section 2.8.4, rule A1) and the confirmed offer
//!   (E8): no reader or `Messenger` takes a state from the caller;
//! - the keys of the profile: the vault, the parts of a provisioning, the received grants and every
//!   function that takes or hands out a key, a seed or a write grant are crate-private; no
//!   key-bearing value crosses the public surface (spec section 3.2, "Revoking a device"); the
//!   raw device key of the `DeviceState` of `pigeon-store` is private to that crate (E0624,
//!   `device_state_lends_no_raw_key`), which signs only the typed statements;
//! - the seals of ADR 0028 section 2.4 that no outside crate can name: the `IntroSigner` has no
//!   `Clone`, `Copy`, `Debug`, `Display`, `Default` or serde impl, an `OwnIntroQueue` is not made by
//!   hand, a `MonotonicClock` is not implemented outside `pigeon-platform`;
//! - the rotation token (`RoundVerdict`, `DueRound`) and the proof of a fetched list;
//! - the types of the lower crates that the SDK replaces by its own (ADR 0004 section 3): one
//!   function per type returns the SDK value as the lower one (E0308,
//!   `sdk_types_are_not_the_lower_types`), the verified records and the account values are not
//!   made by hand (E0423 for the tuple types, `verified_records_made_by_hand`, and E0451 for the
//!   doc, `verified_identity_doc_made_by_hand`), and the lower error inside a cause is private
//!   (E0616, `cause_lends_no_lower_error`); that no `From` of a lower type exists for the account
//!   and record types is held by `assert_no_from!` in the unit tests of `identifiers`;
//! - the classes of what crosses the channel of the owned handle (ADR 0028 section 2.9), including
//!   `GatePassword` and `LinkingCodeText` as secret only;
//! - the node charter (ADR 0013 row 12, ADR 0004 section 3): the SDK cannot name
//!   `pigeon-node-charter` (E0433, E0463), call the challenge nonce draw without a charter (E0061)
//!   or get one by inference (E0277), the `node_charter_*` and `node_challenge_nonce_*` cases;
//! - the messaging target (ADR 0021 section 2.16): a synthesized target is made only by the SDK,
//!   has no `encode`, lends no card, and the trait of the send family is sealed
//!   (`messaging_target_*`);
//! - the stored state of a contact (ADR 0011 section 2.6.7): the SDK cannot name
//!   `pigeon-store-charter`, make a stored revoked set or reload state without its charter,
//!   fill one in by hand, hand a raw set to either rebuild or set a raw set on a `ContactRecord`;
//!   the `store_charter_*` and `stored_state_*` cases, whose error codes `STORED_STATE_CASES`
//!   pins;
//! - the R3 promotion (ADR 0011 section 2.6.5): the SDK cannot name `pigeon-directory-charter`
//!   (E0433, E0463) or get one by inference (E0277), make a fetched list without it (E0061), or
//!   make, copy, default, convert or reuse the `SendReadyConfirmation` that the promotion takes by
//!   value (E0451, E0599, E0277, E0382, E0308); the `directory_charter_*`, `fetched_device_list_*`,
//!   `send_ready_confirmation_*` and `outbound_confirm_*` cases, whose error codes `R3_CASES` pins.
//!   The set of every answer of one rotation (ADR 0025 section 9.7) is not made without the
//!   charter (E0061) and loses no answer on its way to the decision (E0599): the
//!   `fetched_answers_*` cases.
//! - the token of Try anyway (ADR 0002 section 2.4.1 rules a to d): only a refusal for memory
//!   makes one, and the one open that takes it spends it, so it is not made by hand (E0451), cloned
//!   or made by default (E0599) or taken by a second open (E0382); the `try_anyway_*` cases.
//! - the open of an account (ADR 0014 section 2.13, ADR 0028 section 2.9): only a `ConfirmedProfile`
//!   starts a session (E0308 for an `UnfinishedProfile` and for a plain `Profile`), it is not made by
//!   hand (E0451), lends no `Profile` (E0624), is spent by one start (E0382), no type of the open is
//!   `Clone` and neither type that holds a profile is `Debug` (E0277); the `opened_account_*` cases,
//!   whose error codes `OPENED_ACCOUNT_CASES` pins.
//!
//! The permits, the `IntroSigner` made by hand, the two signer accessors of `Profile`, the intro
//! calls on a class U connection and the private steps of a send are probed once, from
//! `pigeon-libp2p-client` (`tests/permits_ui.rs`).
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-sdk --test linking_state_ui`
//! and review the diff: every file must still complain about the shape named by its file name.

use pigeon_test_support::trybuild::refused_error_lines;

#[test]
fn no_caller_supplies_a_linking_state_and_no_confirmed_reply_is_sealed_without_r3() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}

/// Each case of the store charter and of the stored state of a contact (ADR
/// 0011 section 2.6.7) with the only error codes its `.stderr` may carry, so a
/// regenerated `.stderr` cannot hold the case by another error.
const STORED_STATE_CASES: &[(&str, &[&str])] = &[
    ("store_charter_is_not_a_dependency_of_the_sdk", &["E0433"]),
    ("store_charter_is_not_made_by_inference", &["E0277"]),
    ("store_charter_is_not_reached_by_extern_crate", &["E0463"]),
    (
        "stored_state_allowed_pairs_take_no_raw_sets",
        &["E0061", "E0308"],
    ),
    (
        "stored_state_checkpoint_has_no_raw_constructor",
        &["E0599", "E0624"],
    ),
    (
        "stored_state_contact_record_takes_no_raw_checkpoint",
        &["E0599", "E0624"],
    ),
    (
        "stored_state_contact_record_takes_no_raw_reload_guard",
        &["E0599", "E0624"],
    ),
    (
        "stored_state_contact_record_takes_no_raw_revoked_keys",
        &["E0599", "E0624"],
    ),
    ("stored_state_reload_state_has_no_default", &["E0277"]),
    ("stored_state_reload_state_has_no_literal", &["E0451"]),
    ("stored_state_reload_state_takes_a_charter", &["E0061"]),
    ("stored_state_revocations_have_no_default", &["E0277"]),
    ("stored_state_revocations_have_no_literal", &["E0451"]),
    ("stored_state_revocations_take_a_charter", &["E0061"]),
    (
        "stored_state_trusted_revocations_take_no_raw_set",
        &["E0308"],
    ),
    ("verified_join_of_a_trusted_revocation_list", &["E0308"]),
];

/// The file name prefixes of the family: a case on disk with one of them is
/// in [`STORED_STATE_CASES`].
const STORED_STATE_PREFIXES: &[&str] = &["store_charter_", "stored_state_"];

/// Each case of the R3 promotion (ADR 0011 section 2.6.5), as
/// [`STORED_STATE_CASES`] pins the stored state.
const R3_CASES: &[(&str, &[&str])] = &[
    (
        "directory_charter_is_not_a_dependency_of_the_sdk",
        &["E0433"],
    ),
    ("directory_charter_is_not_made_by_inference", &["E0277"]),
    (
        "directory_charter_is_not_reached_by_extern_crate",
        &["E0463"],
    ),
    ("fetched_answers_drop_no_answer", &["E0599"]),
    ("fetched_answers_take_a_charter", &["E0061"]),
    ("fetched_device_list_takes_a_charter", &["E0061"]),
    (
        "outbound_confirm_takes_a_confirmation_not_a_peer",
        &["E0308"],
    ),
    ("send_ready_confirmation_has_no_default", &["E0599"]),
    ("send_ready_confirmation_has_no_literal", &["E0451"]),
    ("send_ready_confirmation_is_not_clone", &["E0599"]),
    (
        "send_ready_confirmation_is_not_made_from_a_verified_list",
        &["E0277"],
    ),
    (
        "send_ready_confirmation_is_spent_by_one_promotion",
        &["E0382"],
    ),
];

/// The file name prefixes of the R3 family.
const R3_PREFIXES: &[&str] = &[
    "directory_charter_",
    "fetched_answers_",
    "fetched_device_list_",
    "outbound_confirm_",
    "send_ready_confirmation_",
];

/// Each case of the open of an account, as [`STORED_STATE_CASES`] pins the stored state.
const OPENED_ACCOUNT_CASES: &[(&str, &[&str])] = &[
    ("opened_account_confirmed_is_spent_by_one_start", &["E0382"]),
    ("opened_account_confirmed_made_by_hand", &["E0451"]),
    ("opened_account_lends_no_profile", &["E0624"]),
    ("opened_account_profile_does_not_start", &["E0308"]),
    ("opened_account_types_have_no_clone", &["E0277"]),
    ("opened_account_types_print_nothing", &["E0277"]),
    ("opened_account_unfinished_does_not_start", &["E0308"]),
];

/// The file name prefix of the open of an account.
const OPENED_ACCOUNT_PREFIXES: &[&str] = &["opened_account_"];

/// The directory of the compile-fail cases, relative to the crate root.
const FAIL_DIR: &str = "tests/ui/fail";

#[test]
fn every_stored_state_case_fails_only_with_its_listed_error_codes() {
    check_family("stored state", STORED_STATE_CASES, STORED_STATE_PREFIXES);
}

#[test]
fn every_r3_case_fails_only_with_its_listed_error_codes() {
    check_family("R3 promotion", R3_CASES, R3_PREFIXES);
}

#[test]
fn every_opened_account_case_fails_only_with_its_listed_error_codes() {
    check_family(
        "open of an account",
        OPENED_ACCOUNT_CASES,
        OPENED_ACCOUNT_PREFIXES,
    );
}

/// The cases of one family on disk are exactly `cases`, each with its `.rs`,
/// its `.stderr` and its licence sidecar, and each `.stderr` carries only the
/// error codes listed for it.
fn check_family(family: &str, cases: &[(&str, &[&str])], prefixes: &[&str]) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FAIL_DIR);
    let listed: Vec<&str> = cases.iter().map(|(name, _)| *name).collect();
    let mut unlisted: Vec<String> = std::fs::read_dir(&root)
        .unwrap_or_else(|error| panic!("{}: {error}", root.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}: {error}", root.display()))
                .file_name()
        })
        .filter_map(|name| name.to_str().map(str::to_owned))
        .filter_map(|name| name.strip_suffix(".rs").map(str::to_owned))
        .filter(|name| prefixes.iter().any(|prefix| name.starts_with(prefix)))
        .filter(|name| !listed.contains(&name.as_str()))
        .collect();
    unlisted.sort();
    assert!(
        unlisted.is_empty(),
        "cases of the family not in the table: {unlisted:?}"
    );
    let mut broken = Vec::new();
    for (name, allowed) in cases {
        if !root.join(format!("{name}.rs")).is_file() {
            broken.push(format!("{name}: no .rs"));
        }
        let Ok(stderr) = std::fs::read_to_string(root.join(format!("{name}.stderr"))) else {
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
        "{family} cases off their rule:\n{}",
        broken.join("\n")
    );
}
