// SPDX-License-Identifier: AGPL-3.0-only
//! `recover` and the check letters of a seed (spec §3.13.1): a seed typed with
//! its letters that fails them is refused, with the groups to retype named,
//! before any node is asked and before anything is made.
//!
//! The node address is not an address, so a recovery that got past the seed
//! would fail with another error: these tests prove the refusal comes first.
//! The seed is vector 1 of `crates/crypto/tests/vectors/seed_check_letters.txt`
//! in its 80-character form (the groups 1 and 10 hold the same four characters
//! and different letters).

use pigeon_crypto::error::SeedError;
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_platform::error_chain::chain_text;
use pigeon_sdk::RecoveryError;
use zeroize::Zeroizing;

use super::super::{CommandError, recover};
use crate::args::{ProfileArgs, RecoverArgs, RecoverMode};

/// Vector 1 with its check letters: 16 groups of 4 characters and a letter.
const CHECKED_SEED: &str =
    "abcdpefghwijkl1mnopqqrstmuvwxzyz01v2345n6789labcdhefgh5ijklsmnopgqrstcuvwxayz012";

/// Characters of one group with its letter.
const GROUP_WITH_LETTER: usize = 5;

fn refusal_of(typed: &str) -> (CommandError, usize) {
    let directory = tempfile::tempdir().unwrap();
    let args = RecoverArgs {
        third_party: pigeon_sdk::node_address::ThirdPartyAddresses::PublicOnly,
        profile: ProfileArgs {
            profile: directory.path().join("phone.db"),
            password_file: None,
        },
        node: "not an address".to_owned(),
        one_time_prekeys: 1,
        mode: RecoverMode::Recover,
        accept_data_loss: false,
        first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut notes = Vec::new();

    let error = runtime
        .block_on(recover(
            &args,
            b"password",
            Zeroizing::new(typed.as_bytes().to_vec()),
            &mut notes,
        ))
        .unwrap_err();

    assert!(notes.is_empty(), "no account was found, so none is shown");
    let files = std::fs::read_dir(directory.path()).unwrap().count();
    (error, files)
}

/// The text of the cause for which the seed of `error` was refused.
fn seed_cause(error: &CommandError) -> String {
    let CommandError::SeedRefused(RecoveryError::Seed(cause)) = error else {
        panic!("not a refused seed: {error}");
    };
    cause.to_string()
}

/// That text when the check letters of `groups`, counted from 1, do not match.
fn mismatch_in(groups: &str) -> String {
    format!("the check letter does not match in the seed groups {groups} (counted from 1)")
}

/// `typed` with the character at `index` replaced by the next one of the seed
/// alphabet.
fn with_a_substitution_at(typed: &str, index: usize) -> String {
    let mut bytes = typed.as_bytes().to_vec();
    bytes[index] = match bytes[index] {
        b'9' => b'a',
        b'z' => b'0',
        other => other + 1,
    };
    String::from_utf8(bytes).unwrap()
}

#[test]
fn the_seed_with_its_check_letters_passes_the_seed_check() {
    // Past the check, the unusable address is what stops the recovery.
    let (error, files) = refusal_of(CHECKED_SEED);

    assert!(!matches!(error, CommandError::SeedRefused(_)), "{error}");
    assert_eq!(files, 0);
}

#[test]
fn a_single_substituted_character_names_its_group_and_nothing_is_made() {
    // A character of group 6 (characters 26 to 30 of the typed seed).
    let typed = with_a_substitution_at(CHECKED_SEED, 5 * GROUP_WITH_LETTER + 1);

    let (error, files) = refusal_of(&typed);

    assert_eq!(seed_cause(&error), mismatch_in("6"));
    assert!(chain_text(&error).contains("groups 6 (counted from 1)"));
    assert_eq!(files, 0, "no profile was made");
}

#[test]
fn a_substituted_check_letter_names_its_group() {
    let typed = with_a_substitution_at(CHECKED_SEED, 16 * GROUP_WITH_LETTER - 1);

    let (error, _) = refusal_of(&typed);

    assert_eq!(seed_cause(&error), mismatch_in("16"));
}

#[test]
fn two_groups_swapped_with_their_letters_are_both_named() {
    // Groups 1 and 10 hold `abcd` with different letters: each letter fits
    // only the slot it was made for, so the swap is caught by the slot alone.
    let mut groups: Vec<&str> = (0..16)
        .map(|group| &CHECKED_SEED[group * GROUP_WITH_LETTER..(group + 1) * GROUP_WITH_LETTER])
        .collect();
    groups.swap(0, 9);
    let typed = groups.concat();

    let (error, files) = refusal_of(&typed);

    assert_eq!(seed_cause(&error), mismatch_in("1, 10"));
    assert!(chain_text(&error).contains("groups 1, 10 (counted from 1)"));
    assert_eq!(files, 0, "no profile was made");
}

#[test]
fn a_seed_with_some_letters_but_not_all_is_refused_as_between_the_forms() {
    let typed = &CHECKED_SEED[..CHECKED_SEED.len() - 1];

    let (error, files) = refusal_of(typed);

    assert_eq!(seed_cause(&error), SeedError::BetweenForms.to_string());
    assert!(error.to_string().contains("64 characters, or 80"));
    assert_eq!(files, 0);
}

#[test]
fn the_refusal_names_groups_and_never_a_character_of_the_seed() {
    let typed = with_a_substitution_at(CHECKED_SEED, 5 * GROUP_WITH_LETTER + 1);

    let (error, _) = refusal_of(&typed);

    let shown = chain_text(&error);
    for group in 0..16 {
        let characters = &CHECKED_SEED[group * GROUP_WITH_LETTER..(group + 1) * GROUP_WITH_LETTER];
        log_forms::assert_no_leaks(&shown, &[Watched::text("a group of the seed", characters)]);
    }
}
