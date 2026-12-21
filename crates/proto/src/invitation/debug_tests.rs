// SPDX-License-Identifier: AGPL-3.0-only
//! What `Debug` of an invitation shows: the number of entries and whether a
//! token is present (the token bytes are checked in `tests`).

use super::Invitation;
use crate::crockford;

/// `/ip4/1.2.3.4/tcp/4001/p2p/<Ed25519 key of RFC 8032 test 1>`.
const ENTRY: [u8; 49] = [
    0x04, 1, 2, 3, 4, 0x06, 0x0f, 0xa1, 0xa5, 0x03, 0x26, 0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xd7,
    0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e,
    0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

const NOW_MS: u64 = 1_000;

fn parsed(with_token: bool) -> Invitation {
    let mut payload = vec![0x01];
    payload.extend_from_slice(&(NOW_MS + 1).to_be_bytes());
    if with_token {
        payload.push(0x01);
        payload.extend_from_slice(&[0x42; 32]);
        payload.push(0);
    } else {
        payload.push(0x00);
    }
    payload.push(1);
    payload.push(u8::try_from(ENTRY.len()).unwrap());
    payload.extend_from_slice(&ENTRY);
    let text = format!("PIGEON://INVITE/{}", crockford::encode(&payload).as_str());
    Invitation::parse(text.as_bytes(), NOW_MS).unwrap()
}

#[test]
fn debug_shows_the_entry_count_and_a_present_token() {
    assert_eq!(
        format!("{:?}", parsed(true)),
        "Invitation { entries: 1, has_admission_token: true, .. }"
    );
}

#[test]
fn debug_shows_an_absent_token() {
    assert_eq!(
        format!("{:?}", parsed(false)),
        "Invitation { entries: 1, has_admission_token: false, .. }"
    );
}
