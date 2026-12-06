// SPDX-License-Identifier: AGPL-3.0-only
//! The question and the result lines of `revoke-device`: what is shown for a
//! sibling and for this device, and the words a revocation must not use because
//! it cannot promise them.

use super::{id, keys, listed, rows_of};
use crate::{
    commands::{
        publish_device_list::Publication,
        revoke_device::{question::question, report, resolve::resolve},
    },
    notices::REMOVED_NOTE,
};

const BANNED: [&str; 5] = [
    "refus",
    "reject",
    "no longer accepted",
    "every message",
    "all messages",
];

fn assert_no_banned_word(text: &str) {
    let lower = text.to_lowercase();
    for word in BANNED {
        assert!(!lower.contains(word), "`{word}` in: {text}");
    }
}

/// The question of this device's own key says it is the device in use, shows
/// the removed-device sentence of the notice and the seed sentence, and the
/// last-device line exactly when no other row is active. Kills: a missing line,
/// a last-device line that is always or never shown, a banned word.
#[test]
fn the_own_key_question_names_the_device_the_seed_and_the_last_device() {
    let [own, sibling] = keys();
    let two = rows_of(&listed(&[(1, own), (2, sibling)]), &own);
    let alone = rows_of(&listed(&[(1, own)]), &own);

    let with_sibling = question(&resolve(&two, id(1)).unwrap());
    let last = question(&resolve(&alone, id(1)).unwrap());

    for text in [&with_sibling, &last] {
        assert!(text.contains("(this device)"), "{text}");
        assert!(
            text.contains("This is the device you are using now."),
            "{text}"
        );
        assert!(text.contains(REMOVED_NOTE), "{text}");
        assert!(
            text.contains("keeps the recovery seed under the password"),
            "{text}"
        );
        assert!(text.ends_with("Type yes to revoke device 1:\n"), "{text}");
        assert_no_banned_word(text);
    }
    assert!(!with_sibling.contains("No other device of the account is active"));
    assert!(last.contains(
        "No other device of the account is active: after this, only pigeon-cli recover with \
         the recovery seed gives the account a device again."
    ));
}

/// The question of another device does not carry the lines about this device, and
/// lists the other live key of the id with the id it takes. Kills: the own lines
/// shown for a sibling, a standby key missing from the question.
#[test]
fn the_sibling_question_shows_the_standby_key_and_none_of_the_own_lines() {
    let [own, small, large] = keys();
    let held = listed(&[(1, own), (2, small)])
        .merge(&listed(&[(2, large)]))
        .unwrap();
    let rows = rows_of(&held, &own);

    let text = question(&resolve(&rows, id(2)).unwrap());

    assert!(
        text.contains(&format!(
            "  device 2  fingerprint {}  standby, takes id 2 after this\n",
            super::fingerprint(&small)
        )),
        "{text}"
    );
    assert!(
        !text.contains("This is the device you are using now."),
        "{text}"
    );
    assert!(!text.contains(REMOVED_NOTE), "{text}");
    assert_no_banned_word(&text);
}

/// After this device revoked its own key the result goes to standard output
/// and the line that says what the device does now goes to the notes; a sibling
/// revocation prints no such line, and an already-revoked key says so. Kills: a
/// missing removed line, one printed for a sibling, the two result words swapped.
#[test]
fn the_own_success_says_the_device_is_removed_and_a_sibling_success_does_not() {
    let [own, sibling] = keys();
    let rows = rows_of(&listed(&[(1, own), (2, sibling)]), &own);

    let mut out = Vec::new();
    let mut notes = Vec::new();
    report(
        &resolve(&rows, id(1)).unwrap(),
        3,
        Publication::Published,
        &mut out,
        &mut notes,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "device 1 revoked: list version 3\n"
    );
    assert_eq!(
        String::from_utf8(notes).unwrap(),
        "pigeon-cli: this device is now removed: it signs and sends nothing for the account.\n"
    );

    let (mut out, mut notes) = (Vec::new(), Vec::new());
    report(
        &resolve(&rows, id(2)).unwrap(),
        4,
        Publication::AlreadyInPlace,
        &mut out,
        &mut notes,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "device 2 was already revoked: list version 4\n"
    );
    assert_eq!(notes.len(), 0, "no line for a sibling");
}
