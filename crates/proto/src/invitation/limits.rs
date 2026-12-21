// SPDX-License-Identifier: AGPL-3.0-only
//! The caps of the public invitation, each derived from the fields of the
//! encoding and not typed twice. Every cap is checked before the field it bounds is decoded.

use super::peer_id::PEER_ID_BYTES;
use crate::crockford::symbol_count_for;
use crate::directory::handle_limits::MAX_CLOCK_SKEW_SECONDS;
use crate::mailbox_v1::limits::{ADMISSION_TOKEN_BYTES, MAX_ADMISSION_TOKEN_LIFETIME_SECONDS};

/// The prefix of the text form: `PIGEON://INVITE/`.
pub(super) const PREFIX: &str = "PIGEON://INVITE/";

/// The only version of the public invitation.
pub(super) const VERSION: u8 = 0x01;

/// `token_flag` with no token.
pub(super) const NO_TOKEN: u8 = 0x00;

/// `token_flag` with a token and the issuer index after it.
pub(super) const WITH_TOKEN: u8 = 0x01;

/// Bytes of `expires_at_ms`.
pub(super) const EXPIRES_BYTES: usize = 8;

/// Version, `expires_at_ms` and `token_flag`.
const FIXED_HEADER_BYTES: usize = 1 + EXPIRES_BYTES + 1;

/// The most entries an invitation lists.
pub const MAX_ENTRIES: usize = 8;

/// Bytes of the fixed `/p2p/<id>` suffix of an entry: the code 421 as a varint,
/// the length of the id and the id.
const PEER_BYTES: usize = P2P_PROTOCOL.len() + PEER_ID_BYTES;

/// The bytes of `/p2p` (code 421 as a varint) and the length of the id that
/// follows it.
pub(super) const P2P_PROTOCOL: [u8; 3] = [0xa5, 0x03, 0x26];

/// Bytes of the IPv6 part of an entry: the `/ip6` code and the address.
const IP6_PART_BYTES: usize = 1 + 16;

/// Bytes of the `/udp/<port>/quic-v1` part of an entry: the UDP code (2), the
/// port (2) and the `quic-v1` code (2).
const UDP_QUIC_PART_BYTES: usize = 6;

/// Bytes of the longest entry, `/ip6/<a>/udp/<port>/quic-v1/p2p/<id>`.
pub const MAX_ENTRY_BYTES: usize = IP6_PART_BYTES + UDP_QUIC_PART_BYTES + PEER_BYTES;

/// Bytes of one entry in the payload: its length byte and the entry.
const MAX_ENTRY_SLOT_BYTES: usize = 1 + MAX_ENTRY_BYTES;

/// The most bytes of a payload: the header, a token with its issuer index, the
/// count and eight longest entries.
pub const MAX_PAYLOAD_BYTES: usize =
    FIXED_HEADER_BYTES + ADMISSION_TOKEN_BYTES + 1 + 1 + MAX_ENTRIES * MAX_ENTRY_SLOT_BYTES;

/// The most symbols of the body of the text form.
pub(super) const MAX_SYMBOLS: usize = symbol_count_for(MAX_PAYLOAD_BYTES);

/// The most bytes of a raw input: the prefix, the symbols of the largest
/// payload and one trailing CRLF.
pub const MAX_TEXT_BYTES: usize = PREFIX.len() + MAX_SYMBOLS + "\r\n".len();

/// How far ahead of the reader's clock an expiry may be: the longest token
/// lifetime plus the largest accepted clock skew.
pub const MAX_EXPIRY_AHEAD_MS: u64 =
    (MAX_ADMISSION_TOKEN_LIFETIME_SECONDS + MAX_CLOCK_SKEW_SECONDS) * 1_000;

// The arithmetic the format states, so a change of a field fails the build
// here and not in a parser.
const _: () = {
    assert!(PEER_BYTES == 41);
    assert!(MAX_ENTRY_BYTES == 64);
    assert!(MAX_PAYLOAD_BYTES == 564);
    assert!(MAX_SYMBOLS == 903);
    assert!(PREFIX.len() + MAX_SYMBOLS == 919);
    assert!(MAX_TEXT_BYTES == 921);
    // 30 days and one hour of skew, in milliseconds.
    assert!(MAX_EXPIRY_AHEAD_MS == 2_595_600_000);
    // The entry length travels in one byte, the count in one byte.
    assert!(MAX_ENTRY_BYTES <= u8::MAX as usize);
    assert!(MAX_ENTRIES <= u8::MAX as usize);
    // The last byte of `P2P_PROTOCOL` is the length of the id.
    assert!(P2P_PROTOCOL[2] as usize == PEER_ID_BYTES);
};
