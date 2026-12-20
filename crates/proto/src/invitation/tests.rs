// SPDX-License-Identifier: AGPL-3.0-only
//! The public invitation reader: the caps checked before any field decode,
//! the one canonical text and payload, the entry shape and address class, the
//! expiry window, and a refusal that never shows the input. Payloads are built
//! byte by byte here, so a test names the exact bytes it sends.

use super::{
    Invitation, InvitationError, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_EXPIRY_AHEAD_MS,
    MAX_PAYLOAD_BYTES, MAX_TEXT_BYTES,
};
use crate::crockford;

/// RFC 8032 section 7.1 test 1 public key: a valid Ed25519 point.
const KEY_A: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// RFC 8032 section 7.1 test 2 public key.
const KEY_B: [u8; 32] = [
    0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
    0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
];

/// The admission token of the tests: no byte repeats, so a leak of any
/// rendering of it is visible.
const TOKEN: [u8; 32] = [
    0xd1, 0x7e, 0x3d, 0x07, 0x9b, 0x52, 0xe4, 0x18, 0x6a, 0xc9, 0x2f, 0x81, 0x44, 0xb6, 0x0d, 0xf3,
    0x5c, 0x96, 0x21, 0xa8, 0x73, 0xee, 0x30, 0x4f, 0xba, 0x15, 0x67, 0xdc, 0x02, 0x89, 0x3b, 0xc4,
];

/// The reader's clock in the tests, Unix milliseconds.
const NOW_MS: u64 = 1_800_000_000_000;
const SECOND_MS: u64 = 1_000;
const DAY_MS: u64 = 86_400_000;
const EXPIRES_MS: u64 = NOW_MS + 7 * DAY_MS;

const PREFIX: &str = "PIGEON://INVITE/";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Offsets of the fixed header (the layout of the public invitation).
const VERSION_AT: usize = 0;
const TOKEN_FLAG_AT: usize = 9;
const ISSUER_AT: usize = 42;
const COUNT_AT_WITH_TOKEN: usize = 43;
const COUNT_AT_WITHOUT_TOKEN: usize = 10;

// --- byte builders -----------------------------------------------------------

/// `/p2p/<id>`: code 421 as a minimal varint, length 38, the identity
/// multihash of the protobuf Ed25519 public key.
fn p2p(key: &[u8; 32]) -> Vec<u8> {
    let mut bytes = vec![0xa5, 0x03, 0x26, 0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    bytes.extend_from_slice(key);
    bytes
}

fn ip4(address: [u8; 4]) -> Vec<u8> {
    let mut bytes = vec![0x04];
    bytes.extend_from_slice(&address);
    bytes
}

fn ip6(address: [u8; 16]) -> Vec<u8> {
    let mut bytes = vec![0x29];
    bytes.extend_from_slice(&address);
    bytes
}

fn tcp(port: u16) -> Vec<u8> {
    let mut bytes = vec![0x06];
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes
}

/// `/udp/<port>/quic-v1`: codes 273 and 461 as minimal varints.
fn udp_quic(port: u16) -> Vec<u8> {
    let mut bytes = vec![0x91, 0x02];
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(&[0xcd, 0x03]);
    bytes
}

fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn ip4_tcp(address: [u8; 4], port: u16, key: &[u8; 32]) -> Vec<u8> {
    join(&[ip4(address), tcp(port), p2p(key)])
}

fn ip6_quic(address: [u8; 16], port: u16, key: &[u8; 32]) -> Vec<u8> {
    join(&[ip6(address), udp_quic(port), p2p(key)])
}

/// A public IPv6 address whose last byte is `last`.
fn global_ip6(last: u8) -> [u8; 16] {
    let mut address = [0x2a, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    address[15] = last;
    address
}

/// The default entry: `/ip4/1.2.3.4/tcp/4001/p2p/<A>`, 49 bytes.
fn entry_a() -> Vec<u8> {
    ip4_tcp([1, 2, 3, 4], 4001, &KEY_A)
}

/// A payload in the canonical layout, `count` = number of `entries`.
fn payload(expires_ms: u64, token: Option<u8>, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(&expires_ms.to_be_bytes());
    match token {
        Some(issuer) => {
            bytes.push(0x01);
            bytes.extend_from_slice(&TOKEN);
            bytes.push(issuer);
        }
        None => bytes.push(0x00),
    }
    bytes.push(u8::try_from(entries.len()).unwrap());
    for entry in entries {
        bytes.push(u8::try_from(entry.len()).unwrap());
        bytes.extend_from_slice(entry);
    }
    bytes
}

/// The largest invitation: a token and eight 64-byte entries, 564 bytes.
fn largest_payload() -> Vec<u8> {
    let entries: Vec<Vec<u8>> = (1..=8)
        .map(|last| ip6_quic(global_ip6(last), 4001, &KEY_A))
        .collect();
    payload(EXPIRES_MS, Some(0), &entries)
}

fn text(payload: &[u8]) -> String {
    format!("{PREFIX}{}", crockford::encode(payload).as_str())
}

fn parse(input: &str) -> Result<Invitation, InvitationError> {
    Invitation::parse(input.as_bytes(), NOW_MS)
}

fn refusal(input: &str) -> Option<InvitationError> {
    parse(input).err()
}

fn refusal_of_payload(payload: &[u8]) -> Option<InvitationError> {
    refusal(&text(payload))
}

/// The expiry of an accepted invitation, so an acceptance is checked by a
/// field and not only by `is_ok`.
fn expiry_of(parsed: Result<Invitation, InvitationError>) -> Result<u64, InvitationError> {
    parsed.map(|invitation| invitation.expires_at_ms())
}

fn entry_bytes(invitation: &Invitation) -> Vec<Vec<u8>> {
    invitation
        .entries()
        .iter()
        .map(|entry| entry.as_ref().to_vec())
        .collect()
}

// --- the exact maxima --------------------------------------------------------

#[test]
fn the_caps_are_the_exact_maxima_of_the_encoding() {
    assert_eq!(MAX_ENTRIES, 8);
    assert_eq!(MAX_ENTRY_BYTES, 64);
    assert_eq!(MAX_PAYLOAD_BYTES, 564);
    assert_eq!(MAX_TEXT_BYTES, 921);
    assert_eq!(MAX_EXPIRY_AHEAD_MS, 30 * DAY_MS + 3_600 * SECOND_MS);
    assert_eq!(largest_payload().len(), MAX_PAYLOAD_BYTES);
    assert_eq!(ip6_quic(global_ip6(1), 1, &KEY_A).len(), MAX_ENTRY_BYTES);
}

// --- a known answer ------------------------------------------------------------

#[test]
fn the_known_text_parses_to_its_fields() {
    let known = "PIGEON://INVITE/040000D37HMD800004RG80820C20C3X1MM1JC014100H486QBAC030NH1AVXAJZYTF4P81ST1VGQ5WYTMRHJBBR239MFE1TH38";
    assert_eq!(text(&payload(EXPIRES_MS, None, &[entry_a()])), known);
    let invitation = parse(known).unwrap();
    assert_eq!(invitation.expires_at_ms(), EXPIRES_MS);
    assert_eq!(entry_bytes(&invitation), vec![entry_a()]);
    assert!(invitation.admission_token().is_none());
    assert!(invitation.issuer().is_none());
}

#[test]
fn a_token_and_its_issuer_are_read() {
    let second = ip4_tcp([5, 6, 7, 8], 4001, &KEY_B);
    let invitation = parse(&text(&payload(
        EXPIRES_MS,
        Some(1),
        &[entry_a(), second.clone()],
    )))
    .unwrap();
    assert_eq!(
        invitation.admission_token().unwrap().as_wire_bytes(),
        &TOKEN
    );
    assert_eq!(
        invitation.issuer().map(|issuer| issuer.as_ref().to_vec()),
        Some(second)
    );
}

#[test]
fn into_entries_keeps_the_entries_only() {
    let invitation = parse(&text(&payload(EXPIRES_MS, Some(0), &[entry_a()]))).unwrap();
    let entries: Vec<Vec<u8>> = invitation
        .into_entries()
        .iter()
        .map(|entry| entry.as_ref().to_vec())
        .collect();
    assert_eq!(entries, vec![entry_a()]);
}

// --- raw input cap, before anything else ----------------------------------------

#[test]
fn the_largest_text_with_crlf_is_accepted_at_the_input_cap() {
    let input = format!("{}\r\n", text(&largest_payload()));
    assert_eq!(input.len(), MAX_TEXT_BYTES);
    assert_eq!(entry_bytes(&parse(&input).unwrap()).len(), 8);
}

#[test]
fn the_largest_text_with_lf_is_accepted_one_below_the_input_cap() {
    let input = format!("{}\n", text(&largest_payload()));
    assert_eq!(input.len(), MAX_TEXT_BYTES - 1);
    assert_eq!(entry_bytes(&parse(&input).unwrap()).len(), 8);
}

#[test]
fn an_input_one_byte_over_the_cap_is_refused_as_too_long() {
    let input = format!("{}\r\nZ", text(&largest_payload()));
    assert_eq!(input.len(), MAX_TEXT_BYTES + 1);
    assert_eq!(refusal(&input), Some(InvitationError::TooLong));
}

#[test]
fn an_oversized_input_is_refused_as_too_long_before_its_content_is_read() {
    let garbage = vec![0xff_u8; MAX_TEXT_BYTES + 1];
    assert_eq!(
        Invitation::parse(&garbage, NOW_MS).err(),
        Some(InvitationError::TooLong)
    );
    let huge = vec![b'0'; 16 * 1024 * 1024];
    assert_eq!(
        Invitation::parse(&huge, NOW_MS).err(),
        Some(InvitationError::TooLong)
    );
}

#[test]
fn garbage_at_the_input_cap_is_malformed_not_too_long() {
    let garbage = vec![0xff_u8; MAX_TEXT_BYTES];
    assert_eq!(
        Invitation::parse(&garbage, NOW_MS).err(),
        Some(InvitationError::Malformed)
    );
}

// --- text form ------------------------------------------------------------------

#[test]
fn the_prefix_and_the_symbols_are_read_in_either_case() {
    let upper = text(&payload(EXPIRES_MS, None, &[entry_a()]));
    let lower = upper.to_ascii_lowercase();
    assert_eq!(entry_bytes(&parse(&lower).unwrap()), vec![entry_a()]);
    let mixed = format!("pIgEoN://InViTe/{}", &upper[PREFIX.len()..]);
    assert_eq!(entry_bytes(&parse(&mixed).unwrap()), vec![entry_a()]);
}

#[test]
fn a_wrong_or_missing_prefix_is_refused() {
    let body = text(&payload(EXPIRES_MS, None, &[entry_a()]))[PREFIX.len()..].to_owned();
    for prefix in [
        "",
        "PIGEON://INVITES/",
        "PIGEON:/INVITE/",
        "PIGEON://INVITE",
        "psw1",
        "PIGEON://LINK/",
    ] {
        assert_eq!(
            refusal(&format!("{prefix}{body}")),
            Some(InvitationError::Malformed),
            "{prefix}"
        );
    }
}

#[test]
fn only_one_trailing_lf_or_crlf_is_dropped() {
    let good = text(&payload(EXPIRES_MS, None, &[entry_a()]));
    assert_eq!(expiry_of(parse(&format!("{good}\n"))), Ok(EXPIRES_MS));
    assert_eq!(expiry_of(parse(&format!("{good}\r\n"))), Ok(EXPIRES_MS));
    for tail in ["\n\n", "\r\n\r\n", "\r", " ", "\t", "\u{a0}", " \n"] {
        assert_eq!(
            refusal(&format!("{good}{tail}")),
            Some(InvitationError::Malformed),
            "{tail:?}"
        );
    }
}

#[test]
fn a_separator_or_leading_whitespace_is_refused() {
    let good = text(&payload(EXPIRES_MS, None, &[entry_a()]));
    assert_eq!(
        good.len(),
        PREFIX.len() + 98,
        "61 payload bytes are 98 symbols"
    );
    let (head, tail) = good.split_at(PREFIX.len() + 8);
    for input in [
        format!("{head} {tail}"),
        format!("{head}-{tail}"),
        format!("{head}\n{tail}"),
        format!("\n{good}"),
        format!(" {good}"),
    ] {
        assert_eq!(
            refusal(&input),
            Some(InvitationError::Malformed),
            "{input:?}"
        );
    }
}

#[test]
fn crockford_look_alikes_are_refused_not_folded() {
    let good = text(&payload(EXPIRES_MS, None, &[entry_a()]));
    assert_eq!(
        good.len(),
        PREFIX.len() + 98,
        "61 payload bytes are 98 symbols"
    );
    let at = good[PREFIX.len()..].find('0').unwrap() + PREFIX.len();
    for look_alike in ['O', 'o', 'I', 'i', 'L', 'l', 'U', 'u'] {
        let mut edited = good.clone();
        edited.replace_range(at..=at, &look_alike.to_string());
        assert_eq!(
            refusal(&edited),
            Some(InvitationError::Malformed),
            "{look_alike}"
        );
    }
}

#[test]
fn a_non_zero_padding_bit_is_refused() {
    // 61 payload bytes are 98 symbols with two padding bits; the last
    // symbol of the canonical text has them zero, so +1 sets one.
    let good = text(&payload(EXPIRES_MS, None, &[entry_a()]));
    assert_eq!(
        good.len(),
        PREFIX.len() + 98,
        "61 payload bytes are 98 symbols"
    );
    let last = good.as_bytes()[good.len() - 1];
    let value = ALPHABET.iter().position(|&symbol| symbol == last).unwrap();
    assert_eq!(value % 4, 0, "the canonical padding bits are zero");
    let mut edited = good[..good.len() - 1].to_owned();
    edited.push(char::from(ALPHABET[value + 1]));
    assert_eq!(refusal(&edited), Some(InvitationError::Malformed));
}

#[test]
fn a_whole_symbol_of_padding_is_refused() {
    let good = text(&payload(EXPIRES_MS, None, &[entry_a()]));
    assert_eq!(
        refusal(&format!("{good}0")),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn a_dropped_symbol_is_refused() {
    let good = text(&payload(EXPIRES_MS, None, &[entry_a()]));
    assert_eq!(
        refusal(&good[..good.len() - 1]),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn an_empty_body_is_refused() {
    assert_eq!(refusal(PREFIX), Some(InvitationError::Malformed));
    assert_eq!(refusal(""), Some(InvitationError::Malformed));
}

// --- payload caps, checked before any field decode --------------------------------

#[test]
fn a_payload_one_byte_over_its_cap_is_refused_as_too_long() {
    let mut bytes = largest_payload();
    bytes.push(0x00);
    assert_eq!(bytes.len(), MAX_PAYLOAD_BYTES + 1);
    assert_eq!(
        refusal_of_payload(&bytes),
        Some(InvitationError::PayloadTooLong)
    );
}

#[test]
fn a_count_of_nine_is_refused_before_the_entries_are_decoded() {
    let mut bytes = payload(EXPIRES_MS, None, &[]);
    bytes[COUNT_AT_WITHOUT_TOKEN] = 9;
    // Nine entry slots of garbage: a reader that decodes before the count
    // check reports a malformed entry instead.
    bytes.extend(std::iter::repeat_n(0xff, 40));
    assert_eq!(
        refusal_of_payload(&bytes),
        Some(InvitationError::EntryCount)
    );
}

#[test]
fn a_count_of_zero_is_refused() {
    let bytes = payload(EXPIRES_MS, None, &[]);
    assert_eq!(
        refusal_of_payload(&bytes),
        Some(InvitationError::EntryCount)
    );
}

#[test]
fn eight_entries_are_accepted_at_the_entry_cap() {
    let entries: Vec<Vec<u8>> = (1..=8)
        .map(|port| ip4_tcp([1, 2, 3, 4], port, &KEY_A))
        .collect();
    let invitation = parse(&text(&payload(EXPIRES_MS, None, &entries))).unwrap();
    assert_eq!(entry_bytes(&invitation), entries);
}

#[test]
fn an_entry_length_of_65_is_refused_before_the_entry_is_decoded() {
    let mut bytes = payload(EXPIRES_MS, None, &[]);
    bytes[COUNT_AT_WITHOUT_TOKEN] = 1;
    bytes.push(65);
    bytes.extend(std::iter::repeat_n(0xff, 65));
    assert_eq!(
        refusal_of_payload(&bytes),
        Some(InvitationError::EntryTooLong)
    );
}

#[test]
fn a_64_byte_entry_is_accepted_at_the_length_cap() {
    let entry = ip6_quic(global_ip6(9), 4001, &KEY_A);
    assert_eq!(entry.len(), 64);
    assert_eq!(
        entry_bytes(
            &parse(&text(&payload(
                EXPIRES_MS,
                None,
                std::slice::from_ref(&entry)
            )))
            .unwrap()
        ),
        vec![entry]
    );
}

#[test]
fn an_entry_length_of_zero_is_refused() {
    let mut bytes = payload(EXPIRES_MS, None, &[]);
    bytes[COUNT_AT_WITHOUT_TOKEN] = 1;
    bytes.push(0);
    assert_eq!(refusal_of_payload(&bytes), Some(InvitationError::Malformed));
}

// --- fixed fields -------------------------------------------------------------------

#[test]
fn every_version_but_one_is_refused() {
    for version in [0x00, 0x02, 0x81, 0xff] {
        let mut bytes = payload(EXPIRES_MS, None, &[entry_a()]);
        bytes[VERSION_AT] = version;
        assert_eq!(
            refusal_of_payload(&bytes),
            Some(InvitationError::Malformed),
            "{version}"
        );
    }
}

#[test]
fn a_token_flag_other_than_zero_or_one_is_refused() {
    for flag in [0x02, 0x80, 0xff] {
        let mut bytes = payload(EXPIRES_MS, None, &[entry_a()]);
        bytes[TOKEN_FLAG_AT] = flag;
        assert_eq!(
            refusal_of_payload(&bytes),
            Some(InvitationError::Malformed),
            "{flag}"
        );
    }
}

#[test]
fn an_issuer_index_equal_to_the_count_is_refused() {
    let second = ip4_tcp([5, 6, 7, 8], 4001, &KEY_B);
    let entries = [entry_a(), second];
    assert_eq!(
        expiry_of(parse(&text(&payload(EXPIRES_MS, Some(1), &entries)))),
        Ok(EXPIRES_MS)
    );
    let mut bytes = payload(EXPIRES_MS, Some(1), &entries);
    bytes[ISSUER_AT] = 2;
    assert_eq!(refusal_of_payload(&bytes), Some(InvitationError::Malformed));
    bytes[ISSUER_AT] = 0xff;
    assert_eq!(refusal_of_payload(&bytes), Some(InvitationError::Malformed));
    assert_eq!(COUNT_AT_WITH_TOKEN, ISSUER_AT + 1);
}

#[test]
fn a_trailing_byte_is_refused() {
    let mut bytes = payload(EXPIRES_MS, None, &[entry_a()]);
    bytes.push(0x00);
    assert_eq!(refusal_of_payload(&bytes), Some(InvitationError::Malformed));
}

#[test]
fn a_truncated_payload_is_refused_at_every_length() {
    let bytes = payload(EXPIRES_MS, Some(0), &[entry_a()]);
    for length in 0..bytes.len() {
        assert_eq!(
            refusal_of_payload(&bytes[..length]),
            Some(InvitationError::Malformed),
            "{length}"
        );
    }
}

// --- entry shape, canonical form and order --------------------------------------------

#[test]
fn each_of_the_four_shapes_is_accepted() {
    let entries = vec![
        ip4_tcp([1, 2, 3, 4], 4001, &KEY_A),
        join(&[ip4([1, 2, 3, 4]), udp_quic(4001), p2p(&KEY_A)]),
        join(&[ip6(global_ip6(1)), tcp(4001), p2p(&KEY_A)]),
        ip6_quic(global_ip6(1), 4001, &KEY_A),
    ];
    let invitation = parse(&text(&payload(EXPIRES_MS, None, &entries))).unwrap();
    assert_eq!(entry_bytes(&invitation), entries);
}

#[test]
fn a_shape_outside_the_four_is_refused() {
    let dns4 = join(&[
        vec![0x36, 0x0b],
        b"example.org".to_vec(),
        tcp(4001),
        p2p(&KEY_A),
    ]);
    let no_peer = join(&[ip4([1, 2, 3, 4]), tcp(4001)]);
    let circuit = join(&[ip4_tcp([1, 2, 3, 4], 4001, &KEY_A), vec![0xa2, 0x02]]);
    let websocket = join(&[ip4([1, 2, 3, 4]), tcp(4001), vec![0xdd, 0x03], p2p(&KEY_A)]);
    let old_quic = join(&[
        ip4([1, 2, 3, 4]),
        vec![0x91, 0x02, 0x0f, 0xa1, 0xcc, 0x03],
        p2p(&KEY_A),
    ]);
    let udp_only = join(&[ip4([1, 2, 3, 4]), vec![0x91, 0x02, 0x0f, 0xa1], p2p(&KEY_A)]);
    let quic_on_tcp = join(&[ip4([1, 2, 3, 4]), tcp(4001), vec![0xcd, 0x03], p2p(&KEY_A)]);
    let peer_first = join(&[p2p(&KEY_A), ip4([1, 2, 3, 4]), tcp(4001)]);
    for (name, entry) in [
        ("dns4", dns4),
        ("no /p2p", no_peer),
        ("p2p-circuit", circuit),
        ("ws", websocket),
        ("quic draft", old_quic),
        ("udp without quic-v1", udp_only),
        ("quic-v1 on tcp", quic_on_tcp),
        ("p2p first", peer_first),
    ] {
        assert_eq!(
            refusal_of_payload(&payload(EXPIRES_MS, None, &[entry])),
            Some(InvitationError::Malformed),
            "{name}"
        );
    }
}

#[test]
fn a_sha256_peer_id_is_refused() {
    let mut sha256_peer = vec![0xa5, 0x03, 0x22, 0x12, 0x20];
    sha256_peer.extend_from_slice(&[0x11; 32]);
    let entry = join(&[ip4([1, 2, 3, 4]), tcp(4001), sha256_peer]);
    assert_eq!(
        refusal_of_payload(&payload(EXPIRES_MS, None, &[entry])),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn a_non_minimal_varint_is_refused() {
    // `tcp` (6) written as 0x86 0x00 and `udp` (273) with a redundant
    // continuation byte: each decodes to the same address, but re-encodes
    // to other bytes.
    let long_tcp = join(&[ip4([1, 2, 3, 4]), vec![0x86, 0x00, 0x0f, 0xa1], p2p(&KEY_A)]);
    let long_udp = join(&[
        ip4([1, 2, 3, 4]),
        vec![0x91, 0x82, 0x00, 0x0f, 0xa1, 0xcd, 0x03],
        p2p(&KEY_A),
    ]);
    let mut long_peer_length = vec![0xa5, 0x03, 0xa6, 0x00];
    long_peer_length.extend_from_slice(&p2p(&KEY_A)[3..]);
    let long_p2p = join(&[ip4([1, 2, 3, 4]), tcp(4001), long_peer_length]);
    for (name, entry) in [
        ("tcp", long_tcp),
        ("udp", long_udp),
        ("p2p length", long_p2p),
    ] {
        assert_eq!(
            refusal_of_payload(&payload(EXPIRES_MS, None, &[entry])),
            Some(InvitationError::Malformed),
            "{name}"
        );
    }
}

#[test]
fn port_zero_is_refused_on_tcp_and_udp() {
    let tcp_zero = ip4_tcp([1, 2, 3, 4], 0, &KEY_A);
    let quic_zero = ip6_quic(global_ip6(1), 0, &KEY_A);
    for entry in [tcp_zero, quic_zero] {
        assert_eq!(
            refusal_of_payload(&payload(EXPIRES_MS, None, &[entry])),
            Some(InvitationError::Malformed)
        );
    }
}

#[test]
fn the_address_class_of_section_4_3_3_1_is_refused() {
    let mut mapped = [0_u8; 16];
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12..].copy_from_slice(&[1, 2, 3, 4]);
    let mut loopback6 = [0_u8; 16];
    loopback6[15] = 1;
    let mut link_local6 = [0_u8; 16];
    link_local6[0] = 0xfe;
    link_local6[1] = 0x80;
    link_local6[15] = 1;
    let mut multicast6 = [0_u8; 16];
    multicast6[0] = 0xff;
    multicast6[1] = 0x02;
    multicast6[15] = 1;
    for (name, address) in [
        ("0.0.0.0", ip4([0, 0, 0, 0])),
        ("127.0.0.1", ip4([127, 0, 0, 1])),
        ("127.255.255.254", ip4([127, 255, 255, 254])),
        ("224.0.0.1", ip4([224, 0, 0, 1])),
        ("239.255.255.255", ip4([239, 255, 255, 255])),
        ("255.255.255.255", ip4([255, 255, 255, 255])),
        ("169.254.1.1", ip4([169, 254, 1, 1])),
        ("::", ip6([0; 16])),
        ("::1", ip6(loopback6)),
        ("fe80::1", ip6(link_local6)),
        ("ff02::1", ip6(multicast6)),
        ("::ffff:1.2.3.4", ip6(mapped)),
    ] {
        let entry = join(&[address, tcp(4001), p2p(&KEY_A)]);
        assert_eq!(
            refusal_of_payload(&payload(EXPIRES_MS, None, &[entry])),
            Some(InvitationError::Malformed),
            "{name}"
        );
    }
}

#[test]
fn private_ranges_parse_because_the_dial_filter_judges_them() {
    let mut unique_local = global_ip6(1);
    unique_local[0] = 0xfd;
    let entries = vec![
        ip4_tcp([10, 0, 0, 1], 4001, &KEY_A),
        ip4_tcp([100, 64, 0, 1], 4001, &KEY_A),
        ip4_tcp([192, 168, 1, 1], 4001, &KEY_A),
        join(&[ip6(unique_local), tcp(4001), p2p(&KEY_A)]),
    ];
    let invitation = parse(&text(&payload(EXPIRES_MS, None, &entries))).unwrap();
    assert_eq!(entry_bytes(&invitation), entries);
}

#[test]
fn entries_out_of_order_are_refused_not_sorted() {
    let low = ip4_tcp([1, 2, 3, 4], 4001, &KEY_A);
    let high = ip4_tcp([5, 6, 7, 8], 4001, &KEY_A);
    assert_eq!(
        expiry_of(parse(&text(&payload(
            EXPIRES_MS,
            None,
            &[low.clone(), high.clone()]
        )))),
        Ok(EXPIRES_MS)
    );
    assert_eq!(
        refusal_of_payload(&payload(EXPIRES_MS, None, &[high, low])),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn a_repeated_entry_is_refused() {
    assert_eq!(
        refusal_of_payload(&payload(EXPIRES_MS, None, &[entry_a(), entry_a()])),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn a_shorter_entry_that_prefixes_a_longer_one_sorts_first() {
    // An ip4 entry (code 0x04) sorts before an ip6 entry (code 0x29) whatever
    // their lengths; the order is on the entry bytes, not on the length byte.
    let ip4_entry = ip4_tcp([200, 2, 3, 4], 4001, &KEY_A);
    let ip6_entry = ip6_quic(global_ip6(1), 4001, &KEY_A);
    assert_eq!(
        expiry_of(parse(&text(&payload(
            EXPIRES_MS,
            None,
            &[ip4_entry.clone(), ip6_entry.clone()]
        )))),
        Ok(EXPIRES_MS)
    );
    assert_eq!(
        refusal_of_payload(&payload(EXPIRES_MS, None, &[ip6_entry, ip4_entry])),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn two_entries_may_name_the_same_peer() {
    let tcp_entry = ip4_tcp([1, 2, 3, 4], 4001, &KEY_A);
    let quic_entry = join(&[ip4([1, 2, 3, 4]), udp_quic(4001), p2p(&KEY_A)]);
    let invitation = parse(&text(&payload(
        EXPIRES_MS,
        None,
        &[tcp_entry.clone(), quic_entry.clone()],
    )))
    .unwrap();
    assert_eq!(entry_bytes(&invitation), vec![tcp_entry, quic_entry]);
}

// --- expiry ---------------------------------------------------------------------------

fn parse_at(expires_ms: u64, now_ms: u64) -> Result<Invitation, InvitationError> {
    Invitation::parse(
        text(&payload(expires_ms, None, &[entry_a()])).as_bytes(),
        now_ms,
    )
}

#[test]
fn an_invitation_is_valid_one_second_before_its_expiry() {
    assert_eq!(
        expiry_of(parse_at(EXPIRES_MS, EXPIRES_MS - SECOND_MS)),
        Ok(EXPIRES_MS)
    );
    assert_eq!(
        expiry_of(parse_at(EXPIRES_MS, EXPIRES_MS - 1)),
        Ok(EXPIRES_MS)
    );
}

#[test]
fn an_invitation_is_expired_at_its_expiry() {
    assert_eq!(
        parse_at(EXPIRES_MS, EXPIRES_MS).err(),
        Some(InvitationError::Expired)
    );
}

#[test]
fn an_invitation_is_expired_one_second_after_its_expiry() {
    assert_eq!(
        parse_at(EXPIRES_MS, EXPIRES_MS + SECOND_MS).err(),
        Some(InvitationError::Expired)
    );
}

#[test]
fn an_expiry_at_zero_is_expired() {
    assert_eq!(parse_at(0, NOW_MS).err(), Some(InvitationError::Expired));
}

#[test]
fn an_expiry_at_the_far_limit_is_accepted() {
    assert_eq!(
        expiry_of(parse_at(NOW_MS + MAX_EXPIRY_AHEAD_MS, NOW_MS)),
        Ok(NOW_MS + MAX_EXPIRY_AHEAD_MS)
    );
    assert_eq!(
        expiry_of(parse_at(NOW_MS + MAX_EXPIRY_AHEAD_MS - SECOND_MS, NOW_MS)),
        Ok(NOW_MS + MAX_EXPIRY_AHEAD_MS - SECOND_MS)
    );
}

#[test]
fn an_expiry_past_the_far_limit_is_refused() {
    assert_eq!(
        parse_at(NOW_MS + MAX_EXPIRY_AHEAD_MS + 1, NOW_MS).err(),
        Some(InvitationError::ExpiresTooFar)
    );
    assert_eq!(
        parse_at(NOW_MS + MAX_EXPIRY_AHEAD_MS + SECOND_MS, NOW_MS).err(),
        Some(InvitationError::ExpiresTooFar)
    );
    assert_eq!(
        parse_at(u64::MAX, NOW_MS).err(),
        Some(InvitationError::ExpiresTooFar)
    );
}

#[test]
fn the_expiry_window_does_not_overflow_near_the_end_of_time() {
    assert_eq!(
        expiry_of(parse_at(u64::MAX, u64::MAX - SECOND_MS)),
        Ok(u64::MAX)
    );
    assert_eq!(
        parse_at(u64::MAX, u64::MAX).err(),
        Some(InvitationError::Expired)
    );
}

// --- what a refusal and a value show ----------------------------------------------------

#[test]
fn every_refusal_says_the_same_text_and_never_echoes_the_input() {
    let canary = "Z9Z9CANARY";
    let mut expired = text(&payload(NOW_MS - SECOND_MS, Some(0), &[entry_a()]));
    expired.push('\n');
    let refusals = [
        (
            format!("{PREFIX}{canary}"),
            Some(InvitationError::Malformed),
        ),
        (
            format!("{canary}{}", "0".repeat(MAX_TEXT_BYTES)),
            Some(InvitationError::TooLong),
        ),
        (expired.clone(), Some(InvitationError::Expired)),
        (
            text(&payload(
                NOW_MS + MAX_EXPIRY_AHEAD_MS + 1,
                Some(0),
                &[entry_a()],
            )),
            Some(InvitationError::ExpiresTooFar),
        ),
    ];
    for (input, expected) in refusals {
        let refused = refusal(&input);
        assert_eq!(refused, expected);
        let error = refused.unwrap_or(InvitationError::Malformed);
        assert_eq!(error.to_string(), "not a valid invitation");
        let debug = format!("{error:?}");
        assert!(!debug.contains(canary), "{debug}");
        assert!(
            !debug.contains(&input[PREFIX.len().min(input.len())..]),
            "{debug}"
        );
    }
    for error in [
        InvitationError::TooLong,
        InvitationError::PayloadTooLong,
        InvitationError::EntryCount,
        InvitationError::EntryTooLong,
        InvitationError::Malformed,
        InvitationError::Expired,
        InvitationError::ExpiresTooFar,
    ] {
        assert_eq!(error.to_string(), "not a valid invitation", "{error:?}");
    }
}

#[test]
fn debug_of_an_invitation_holds_no_token_byte() {
    let invitation = parse(&text(&payload(EXPIRES_MS, Some(0), &[entry_a()]))).unwrap();
    let debug = format!("{invitation:?} {invitation:#?}");
    let decimal = format!("{:?}", &TOKEN[..4]);
    let decimal_run = decimal
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let hex_lower = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        TOKEN[0], TOKEN[1], TOKEN[2], TOKEN[3]
    );
    let hex_upper = hex_lower.to_ascii_uppercase();
    let base32 = crockford::encode(&TOKEN);
    assert_eq!(base32.len(), 52, "32 bytes are 52 symbols");
    for rendering in [decimal_run.as_str(), &hex_lower, &hex_upper, &base32[..8]] {
        assert!(
            !debug.contains(rendering),
            "Debug shows {rendering}: {debug}"
        );
    }
}

/// Fails to build when `$type` implements `$trait` (the technique of
/// `static_assertions::assert_not_impl_any`): with the trait both blanket
/// implementations apply and the path is ambiguous.
macro_rules! assert_not_impl {
    ($type:ty, $trait:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn probe() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::probe;
        };
    };
}

assert_not_impl!(Invitation, Clone);
assert_not_impl!(Invitation, Copy);
assert_not_impl!(Invitation, PartialEq);
assert_not_impl!(Invitation, Default);
assert_not_impl!(Invitation, std::fmt::Display);
