// SPDX-License-Identifier: AGPL-3.0-only
//! The typed seed parsed apart from the lookup, and the kinds of its refusal.
//! Seeds, keys and records are real; only the transport is a double.

use super::{leftover::recovery_profile, *};
use crate::{
    error::SeedRefusalKind, linking_code::MAX_CODE_INPUT_BYTES,
    profile::environment::ProfileEnvironment,
};

const NODE: &str = "unused: the double needs no address";

/// The kind of the refusal of `typed` and the texts the refusal prints.
fn refusal_of(typed: &str) -> (SeedRefusalKind, String) {
    match RecoverySeed::parse(typed) {
        Err(RecoveryError::Seed(cause)) => {
            let kind = cause.kind();
            let printed = format!("{kind:?} {cause:?} {cause}");
            (kind, printed)
        }
        Err(other) => panic!("not a refusal of the seed: {other:?}"),
        Ok(_) => panic!("the text was taken for a seed"),
    }
}

#[tokio::test]
async fn a_typed_seed_gives_its_account_with_no_connection_made() {
    let (doc, list) = records(SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);

    let seed = RecoverySeed::parse(SEED).unwrap();

    assert_eq!(
        seed.account_id().to_crypto(),
        account_of(SEED).account_id().unwrap()
    );
    assert_eq!(node.connections(), 0);
    let found = seed
        .find(&node, NODE, ProfileEnvironment::for_open())
        .await
        .ok()
        .unwrap();
    assert_eq!(node.connections(), 1, "the lookup is what connects");
    assert_eq!(
        found.account_id().to_crypto(),
        account_of(SEED).account_id().unwrap()
    );
}

#[test]
fn the_number_of_a_parsed_seed_is_the_number_of_the_profile_it_restores() {
    let directory = tempfile::tempdir().unwrap();
    let (_path, profile) = recovery_profile(&directory);

    let parsed = RecoverySeed::parse(SEED).unwrap();
    let other = RecoverySeed::parse(OTHER_SEED).unwrap();

    assert_eq!(parsed.account_id().to_crypto(), *profile.account_id());
    assert_ne!(other.account_id().to_crypto(), *profile.account_id());
}

#[tokio::test]
async fn a_find_that_fails_gives_the_seed_back_and_a_second_find_at_another_node_succeeds() {
    let empty = OneNode::answering(vec![DirectoryResponse::error(ErrorCode::NotFound)]);
    let (doc, list) = records(SEED, 1, &[1]);
    let holding = OneNode::answering(vec![record(doc), record(list)]);

    let refused = RecoverySeed::parse(SEED)
        .unwrap()
        .find(&empty, NODE, ProfileEnvironment::for_open())
        .await
        .err()
        .unwrap();

    assert!(matches!(refused.error, RecoveryError::NoIdentity));
    let account = account_of(SEED).account_id().unwrap();
    assert_eq!(refused.seed.account_id().to_crypto(), account);
    let found = refused
        .seed
        .find(&holding, "the other node", ProfileEnvironment::for_open())
        .await
        .ok()
        .unwrap();
    assert_eq!(found.account_id().to_crypto(), account);
    assert_eq!(found.node_address(), "the other node");
}

/// The first character is one a seed cannot hold, so a text that was read
/// answers with that character and a text over the cap does not.
#[test]
fn a_text_over_the_input_cap_is_refused_before_it_is_read() {
    let at_the_cap = "!".repeat(MAX_CODE_INPUT_BYTES);
    let over = "!".repeat(MAX_CODE_INPUT_BYTES + 1);

    assert_eq!(
        refusal_of(&at_the_cap).0,
        SeedRefusalKind::Character { index: 0 }
    );
    assert_eq!(refusal_of(&over).0, SeedRefusalKind::TooLong);
}

#[test]
fn every_seed_refusal_has_its_kind_and_no_kind_prints_a_character() {
    // Vector 1 of `tests/vectors/seed_check_letters.txt`, with the check letters
    // of groups 1 and 16 wrong.
    let checked =
        "abcdpefghwijkl1mnopqqrstmuvwxzyz01v2345n6789labcdhefgh5ijklsmnopgqrstcuvwxayz012";
    let wrong_letters = format!("abcdq{}3", &checked[5..79]);
    let cases = [
        ("z".repeat(63), SeedRefusalKind::TooShort),
        ("z".repeat(81), SeedRefusalKind::TooLong),
        ("z".repeat(70), SeedRefusalKind::BetweenForms),
        (
            format!("zz zz-{}", '\u{e9}'),
            SeedRefusalKind::Character { index: 6 },
        ),
        (wrong_letters, SeedRefusalKind::Groups(vec![1, 16])),
    ];

    assert!(RecoverySeed::parse(checked).is_ok(), "the control parses");
    for (typed, expected) in cases {
        let (kind, printed) = refusal_of(&typed);
        assert_eq!(kind, expected);
        assert!(!printed.contains('\u{e9}'), "{printed}");
        assert!(!printed.contains("zz"), "{printed}");
        assert!(!printed.contains("abcd"), "{printed}");
    }
    assert_eq!(
        SeedCause(SeedError::WrongLength).kind(),
        SeedRefusalKind::Other
    );
}
