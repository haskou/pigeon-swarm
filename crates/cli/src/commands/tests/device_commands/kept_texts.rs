// SPDX-License-Identifier: AGPL-3.0-only
//! KC5 of holder SL-HOLD-1438 (card PS-1439, a T card of PS-1438): the four
//! failure texts of `revoke-device` after the password, chosen by the key that
//! was revoked (another device's, or this device's own) and by the kept fact
//! of the SDK (spec section 3.2, "A revocation that no node confirmed"). They
//! replace the texts 3A and 3B of holder SL-HOLD-1266. `<PROFILE>` and `<NODE>`
//! are literal placeholders, as in the hand-off lines of `answer-change`.

use crate::commands::CommandError;

/// What `main` prints for an error: the program name, a colon, the text.
fn printed(error: &CommandError) -> String {
    format!("pigeon-cli: {error}")
}

/// The words the revocation texts never use (holder SL-HOLD-1266 1f).
const BANNED_WORDS: [&str; 5] = [
    "refus",
    "reject",
    "no longer accepted",
    "every message",
    "all messages",
];

fn assert_no_banned_word(text: &str) {
    for word in BANNED_WORDS {
        assert!(!text.contains(word), "banned word {word:?} in: {text}");
    }
}

/// A sibling's revocation that was kept and that no node confirmed names the
/// command that publishes it. Kills: the old text (no command), a swap of the
/// `kept` branches.
#[test]
fn a_kept_revocation_of_a_sibling_names_publish_device_list() {
    let text = printed(&CommandError::RevocationNotPublished {
        device: 2,
        kept: true,
    });

    assert_eq!(
        text,
        "pigeon-cli: the revocation of device 2 is kept on this device and no node confirmed it: \
         devices shows it revoked here, and nodes and contacts learn it only when a list that \
         revokes it reaches them; run pigeon-cli publish-device-list --profile <PROFILE> \
         --node <NODE> to publish it."
    );
    assert_no_banned_word(&text);
}

/// A sibling's revocation that was not kept says so and names `revoke-device`
/// again. Kills: the kept text for a call that kept nothing, a swap of the
/// `kept` branches.
#[test]
fn an_unkept_revocation_of_a_sibling_says_nothing_was_kept_and_to_run_it_again() {
    let text = printed(&CommandError::RevocationNotPublished {
        device: 2,
        kept: false,
    });

    assert_eq!(
        text,
        "pigeon-cli: the revocation of device 2 was not published and nothing was kept; run \
         revoke-device again."
    );
    assert_no_banned_word(&text);
}

/// This device's own revocation that was kept names another device and the
/// recovery from the seed, never `publish-device-list` (a removed device
/// publishes nothing, ADR 0027 section 2.4). Kills: the old text, the sibling
/// command in the own text, a swap of the `own` branches.
#[test]
fn a_kept_own_revocation_names_another_device_and_the_recovery() {
    let text = printed(&CommandError::OwnRevocationNotPublished {
        device: 1,
        kept: true,
    });

    assert_eq!(
        text,
        "pigeon-cli: the revocation of this device is kept here and no node confirmed it; this \
         device now signs and sends nothing for the account, so revoke device 1 from another \
         device of the account, or, if no other device is active, recover the account on \
         another device with the recovery seed and revoke device 1 there."
    );
    assert!(
        !text.contains("publish-device-list"),
        "a removed device publishes nothing: {text}"
    );
    assert_no_banned_word(&text);
}

/// This device's own revocation that was not kept says so and names
/// `revoke-device` again. Kills: the kept text for a call that kept nothing, a
/// swap of the `kept` branches.
#[test]
fn an_unkept_own_revocation_says_nothing_was_kept_and_to_run_it_again() {
    let text = printed(&CommandError::OwnRevocationNotPublished {
        device: 1,
        kept: false,
    });

    assert_eq!(
        text,
        "pigeon-cli: the revocation of this device was not published and nothing was kept; run \
         revoke-device again."
    );
    assert_no_banned_word(&text);
}

/// The longest run of hexadecimal digits in `text`.
fn longest_hex_run(text: &str) -> usize {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0)
}

/// The id in the texts that name one is the id the command was given, and no
/// text carries a key or a fingerprint (a key is 66 hexadecimal digits, a
/// fingerprint 16). Kills: a constant id, a key or fingerprint in the text.
#[test]
fn the_texts_name_the_given_id_and_carry_no_key_bytes() {
    let sibling_kept = printed(&CommandError::RevocationNotPublished {
        device: 7,
        kept: true,
    });
    let sibling_unkept = printed(&CommandError::RevocationNotPublished {
        device: 7,
        kept: false,
    });
    let own_kept = printed(&CommandError::OwnRevocationNotPublished {
        device: 7,
        kept: true,
    });

    assert!(
        sibling_kept.contains("revocation of device 7 "),
        "{sibling_kept}"
    );
    assert!(
        sibling_unkept.contains("revocation of device 7 "),
        "{sibling_unkept}"
    );
    assert!(own_kept.contains("revoke device 7 from"), "{own_kept}");
    assert!(own_kept.contains("revoke device 7 there"), "{own_kept}");
    for text in [sibling_kept, sibling_unkept, own_kept] {
        assert!(
            longest_hex_run(&text) < 16,
            "a key or a fingerprint: {text}"
        );
    }
}
