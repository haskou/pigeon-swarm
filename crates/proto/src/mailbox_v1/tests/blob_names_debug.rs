// SPDX-License-Identifier: AGPL-3.0-only
//! `Debug` of an intro blob name and of a mailbox blob digest: the first four
//! bytes and no more, as the type docs say. A log line that carries either one
//! must not let a reader recover the whole value.

use super::*;

/// Thirty-two bytes that differ from each other and whose decimal forms
/// (64 to 95) do not read like the length or the hex prefix of the output.
fn distinct_bytes() -> [u8; 32] {
    std::array::from_fn(|index| 0x40 + u8::try_from(index).unwrap())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// The decimal forms a derived `Debug` would print for `bytes`: the list
/// (`[68, 69]`) and the comma-joined run (`68, 69`).
fn decimal_forms(bytes: &[u8]) -> [String; 2] {
    [
        format!("{bytes:?}"),
        bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    ]
}

/// Asserts that `shown` holds the first four bytes in hex and no form of the
/// other twenty-eight, nor of the whole value.
fn assert_first_four_bytes_only(shown: &str, bytes: &[u8; 32]) {
    assert!(shown.contains(&hex(&bytes[..4])), "{shown}");
    let rest = &bytes[4..];
    assert!(!shown.contains(&hex(rest)), "{shown}");
    assert!(!shown.contains(&hex(&bytes[4..8])), "{shown}");
    assert!(!shown.contains(&hex(bytes)), "{shown}");
    for form in decimal_forms(rest)
        .into_iter()
        .chain(decimal_forms(&bytes[4..8]))
        .chain(decimal_forms(bytes))
    {
        assert!(!shown.contains(&form), "{shown} holds {form}");
    }
}

#[test]
fn debug_of_an_intro_blob_name_shows_its_first_four_bytes_and_no_more() {
    let bytes = distinct_bytes();

    let shown = format!("{:?}", IntroBlobName::new(bytes));

    assert_eq!(shown, "IntroBlobName(40414243..)");
    assert_first_four_bytes_only(&shown, &bytes);
}

#[test]
fn debug_of_a_mailbox_blob_digest_shows_its_first_four_bytes_and_no_more() {
    let bytes = distinct_bytes();

    let shown = format!("{:?}", MailboxBlobDigest::new(bytes));

    assert_eq!(shown, "MailboxBlobDigest(40414243..)");
    assert_first_four_bytes_only(&shown, &bytes);
}
