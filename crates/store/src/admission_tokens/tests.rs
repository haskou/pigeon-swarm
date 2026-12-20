// SPDX-License-Identifier: AGPL-3.0-only
//! The record of an admission token this device holds (ADR 0021 section 2.3.1,
//! "Registration (values and rules)"), on a real `SQLCipher` file: the exact
//! name and layout, every shape that is refused whole, the 594-byte bound, the
//! replace in one transaction, the expiry sweep and the bounds of the held
//! type.
//!
//! Expected API of `crate::admission_tokens` (module doc of the product file):
//! - `pub const MAX_RECORD_BYTES: usize` (594).
//! - `pub struct HeldAdmission` (no `Clone`, `Debug`, `Display`):
//!   `new(expires_at_ms: u64, token: AdmissionToken, entries:
//!   Vec<InvitationEntry>) -> Result<Self, StoreError>`, `issuer(&self) ->
//!   &[u8]` (the 38 `PeerId` bytes all entries end in), `expires_at_ms(&self)
//!   -> u64`, `token(&self) -> &AdmissionToken`, `entries(&self) ->
//!   &[InvitationEntry]`.
//! - `keep_in(&Transaction<'_>, &NetworkId, &HeldAdmission) -> Result<(),
//!   StoreError>`: writes or replaces the record of (network, issuer).
//! - `load(&Database, &NetworkId, issuer: &[u8]) ->
//!   Result<Option<HeldAdmission>, StoreError>`.
//! - `discard_in(&Transaction<'_>, &NetworkId, issuer: &[u8]) -> Result<bool,
//!   StoreError>`.
//! - `discard_expired(&Database, now_ms: u64) -> Result<usize, StoreError>`:
//!   deletes every record with `expires_at_ms <= now_ms`.
//! - Every refusal is `StoreError::Mailbox(MailboxError::AdmissionTokenMalformed)`.
//!
//! The crate has no `serde` edge, so `Serialize` cannot be implemented here;
//! the `pigeon-sdk` tests of the entry probe it.

use pigeon_crypto::admission_token::AdmissionToken;
use pigeon_crypto::hex;
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::invitation::InvitationEntry;

use super::{HeldAdmission, MAX_RECORD_BYTES, discard_expired, discard_in, keep_in, load};
use crate::database::Database;
use crate::error::{MailboxError, StoreError};
use crate::test_fixture::Profile;

pub(super) const TOKEN_A: &str = "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978";
pub(super) const TOKEN_B: &str = "f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba98765432100123456789abcdef";
/// The expiry of the records of these tests, Unix milliseconds.
pub(super) const EXPIRES_MS: u64 = 1_800_000_000_000;
/// The header of the bytes of an Ed25519 `PeerId`: identity multihash, 36
/// bytes, protobuf key type 1, 32 key bytes.
pub(super) const PEER_ID_HEADER: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
/// `/p2p` (421 as a varint) and the multihash length 38.
pub(super) const P2P_PREFIX: [u8; 3] = [0xa5, 0x03, 0x26];
/// Key byte of the issuer of these tests, and of another node.
pub(super) const ISSUER_KEY: u8 = 0x11;
pub(super) const OTHER_KEY: u8 = 0x22;

pub(super) fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

/// The 38 bytes of the `PeerId` of the node whose key is 32 bytes of `key`.
pub(super) fn peer_id(key: u8) -> Vec<u8> {
    let mut id = PEER_ID_HEADER.to_vec();
    id.extend([key; 32]);
    id
}

/// `/ip4/192.0.2.<last>/tcp/4001/p2p/<id of key>`: 49 bytes.
pub(super) fn tcp4(last: u8, key: u8) -> Vec<u8> {
    tcp4_at([192, 0, 2, last], 4001, key)
}

pub(super) fn tcp4_at(octets: [u8; 4], port: u16, key: u8) -> Vec<u8> {
    let mut entry = vec![0x04];
    entry.extend(octets);
    entry.push(0x06);
    entry.extend(port.to_be_bytes());
    entry.extend(P2P_PREFIX);
    entry.extend(peer_id(key));
    entry
}

/// `/ip6/2001:db8::<last>/udp/4001/quic-v1/p2p/<id of key>`: 64 bytes, the
/// longest entry.
pub(super) fn quic6(last: u8, key: u8) -> Vec<u8> {
    let mut entry = vec![0x29, 0x20, 0x01, 0x0d, 0xb8];
    entry.extend([0; 11]);
    entry.push(last);
    entry.extend([0x91, 0x02]);
    entry.extend(4001_u16.to_be_bytes());
    entry.extend([0xcd, 0x03]);
    entry.extend(P2P_PREFIX);
    entry.extend(peer_id(key));
    entry
}

pub(super) fn entry(bytes: &[u8]) -> InvitationEntry {
    InvitationEntry::from_bytes(bytes).unwrap()
}

pub(super) fn token(printed: &str) -> AdmissionToken {
    AdmissionToken::from_printed(printed).unwrap()
}

/// The held token `printed` of the issuer, with two `tcp4` entries.
fn held(printed: &str, expires_at_ms: u64) -> HeldAdmission {
    HeldAdmission::new(
        expires_at_ms,
        token(printed),
        vec![entry(&tcp4(1, ISSUER_KEY)), entry(&tcp4(2, ISSUER_KEY))],
    )
    .unwrap()
}

/// The record name, written out from ADR 0021 section 2.3.1.
fn record_name(network: &NetworkId, issuer: &[u8]) -> String {
    format!(
        "admission.token.v1.{}.{}",
        hex::encode(network.as_bytes()),
        hex::encode(issuer)
    )
}

/// The exact value the module writes for `entries`.
fn value(expires_at_ms: u64, printed: &str, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![1];
    out.extend(expires_at_ms.to_be_bytes());
    out.extend(printed.as_bytes());
    out.push(u8::try_from(entries.len()).unwrap());
    for entry in entries {
        out.push(u8::try_from(entry.len()).unwrap());
        out.extend(entry);
    }
    out
}

/// The value of [`held`] for `TOKEN_A`, byte for byte.
fn valid_value() -> Vec<u8> {
    value(
        EXPIRES_MS,
        TOKEN_A,
        &[tcp4(1, ISSUER_KEY), tcp4(2, ISSUER_KEY)],
    )
}

fn keep(database: &Database, network: &NetworkId, held: &HeldAdmission) {
    database
        .transaction(|transaction| keep_in(transaction, network, held))
        .unwrap();
}

fn malformed() -> StoreError {
    StoreError::Mailbox(MailboxError::AdmissionTokenMalformed)
}

/// Plants `bytes` as the record of the issuer in `public` and reads it.
fn read_planted(bytes: &[u8]) -> Result<Option<HeldAdmission>, StoreError> {
    let profile = Profile::new();
    let public = network(b"public");
    profile
        .database
        .put(&record_name(&public, &peer_id(ISSUER_KEY)), bytes)
        .unwrap();
    load(&profile.database, &public, &peer_id(ISSUER_KEY))
}

fn assert_refused(case: &str, bytes: &[u8]) {
    match read_planted(bytes) {
        Err(error) => assert_eq!(error, malformed(), "{case}"),
        Ok(_) => panic!("{case}: a malformed record was read"),
    }
}

/// `valid_value` with the byte at `index` set to `byte`.
fn with_byte(index: usize, byte: u8) -> Vec<u8> {
    let mut bytes = valid_value();
    bytes[index] = byte;
    bytes
}

/// Offset of the count byte: format, expiry, token.
const COUNT_AT: usize = 1 + 8 + 64;
/// Offset of the first token digit.
const TOKEN_AT: usize = 1 + 8;

#[test]
fn a_kept_token_reads_back_with_its_expiry_and_its_issuer_entries() {
    let profile = Profile::new();
    let public = network(b"public");
    keep(&profile.database, &public, &held(TOKEN_A, EXPIRES_MS));

    let read = load(&profile.database, &public, &peer_id(ISSUER_KEY))
        .unwrap()
        .expect("the record is held");

    assert_eq!(read.expires_at_ms(), EXPIRES_MS);
    assert_eq!(read.token().to_printed().as_str(), TOKEN_A);
    assert_eq!(read.issuer(), peer_id(ISSUER_KEY).as_slice());
    let entries: Vec<&[u8]> = read.entries().iter().map(AsRef::as_ref).collect();
    assert_eq!(
        entries,
        vec![
            tcp4(1, ISSUER_KEY).as_slice(),
            tcp4(2, ISSUER_KEY).as_slice()
        ]
    );
}

#[test]
fn the_record_has_the_name_and_the_exact_layout_of_the_adr() {
    let profile = Profile::new();
    let public = network(b"public");
    keep(&profile.database, &public, &held(TOKEN_A, EXPIRES_MS));

    let name = record_name(&public, &peer_id(ISSUER_KEY));
    assert_eq!(
        profile
            .database
            .names_with_prefix("admission.token.v1.")
            .unwrap(),
        vec![name.clone()]
    );
    let stored = profile.database.get(&name).unwrap().expect("a value");
    assert_eq!(stored.as_slice(), valid_value().as_slice());
}

#[test]
fn the_largest_record_is_594_bytes_and_reads_back() {
    assert_eq!(MAX_RECORD_BYTES, 594);
    let entries: Vec<Vec<u8>> = (1..=8).map(|last| quic6(last, ISSUER_KEY)).collect();
    let largest = HeldAdmission::new(
        EXPIRES_MS,
        token(TOKEN_A),
        entries.iter().map(|bytes| entry(bytes)).collect(),
    )
    .unwrap();
    let profile = Profile::new();
    let public = network(b"public");
    keep(&profile.database, &public, &largest);

    let name = record_name(&public, &peer_id(ISSUER_KEY));
    let stored = profile.database.get(&name).unwrap().expect("a value");
    assert_eq!(stored.len(), 594);
    assert_eq!(
        stored.as_slice(),
        value(EXPIRES_MS, TOKEN_A, &entries).as_slice()
    );
    let read = load(&profile.database, &public, &peer_id(ISSUER_KEY))
        .unwrap()
        .expect("the record is held");
    assert_eq!(read.entries().len(), 8);
}

#[test]
fn a_missing_record_and_another_issuer_read_as_none() {
    let profile = Profile::new();
    let public = network(b"public");
    assert!(
        load(&profile.database, &public, &peer_id(ISSUER_KEY))
            .unwrap()
            .is_none()
    );
    keep(&profile.database, &public, &held(TOKEN_A, EXPIRES_MS));
    assert!(
        load(&profile.database, &public, &peer_id(OTHER_KEY))
            .unwrap()
            .is_none()
    );
    assert!(
        load(
            &profile.database,
            &network(b"private"),
            &peer_id(ISSUER_KEY)
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn a_record_with_another_format_byte_is_refused() {
    assert_refused("format 0", &with_byte(0, 0));
    assert_refused("format 2", &with_byte(0, 2));
}

#[test]
fn a_record_cut_short_or_with_a_byte_more_is_refused() {
    let valid = valid_value();
    assert_refused("empty", &[]);
    assert_refused("format byte only", &valid[..1]);
    assert_refused("no count", &valid[..COUNT_AT]);
    assert_refused("one byte short", &valid[..valid.len() - 1]);
    let mut longer = valid.clone();
    longer.push(0);
    assert_refused("one trailing byte", &longer);
}

#[test]
fn a_count_outside_one_to_eight_or_unlike_the_entries_is_refused() {
    let mut no_entry = valid_value()[..COUNT_AT].to_vec();
    no_entry.push(0);
    assert_refused("count 0", &no_entry);
    let nine: Vec<Vec<u8>> = (1..=9).map(|last| tcp4(last, ISSUER_KEY)).collect();
    assert_refused("count 9", &value(EXPIRES_MS, TOKEN_A, &nine));
    assert_refused("count 3 over 2 entries", &with_byte(COUNT_AT, 3));
    assert_refused("count 1 over 2 entries", &with_byte(COUNT_AT, 1));
}

#[test]
fn an_entry_length_of_zero_or_over_64_is_refused() {
    let mut empty_entry = valid_value()[..COUNT_AT].to_vec();
    empty_entry.extend([1, 0]);
    assert_refused("entry len 0", &empty_entry);
    let mut long = quic6(1, ISSUER_KEY);
    long.push(0);
    assert_eq!(long.len(), 65);
    assert_refused("entry len 65", &value(EXPIRES_MS, TOKEN_A, &[long]));
    let mut past_end = valid_value()[..COUNT_AT].to_vec();
    past_end.extend([1, 60]);
    past_end.extend(tcp4(1, ISSUER_KEY));
    assert_refused("entry len past the end", &past_end);
}

#[test]
fn an_entry_the_invitation_reader_refuses_is_refused() {
    let mut trailing = tcp4(1, ISSUER_KEY);
    trailing.push(0);
    let mut unknown_code = tcp4(1, ISSUER_KEY);
    unknown_code[0] = 0x05;
    let cases: [(&str, Vec<u8>); 4] = [
        ("a byte after the peer id", trailing),
        ("an unknown address code", unknown_code),
        (
            "a loopback address",
            tcp4_at([127, 0, 0, 1], 4001, ISSUER_KEY),
        ),
        ("port 0", tcp4_at([192, 0, 2, 1], 0, ISSUER_KEY)),
    ];
    for (case, bytes) in cases {
        assert_refused(case, &value(EXPIRES_MS, TOKEN_A, &[bytes]));
    }
}

#[test]
fn an_entry_of_another_peer_id_than_the_record_name_is_refused() {
    assert_refused(
        "every entry of another node",
        &value(EXPIRES_MS, TOKEN_A, &[tcp4(1, OTHER_KEY)]),
    );
    assert_refused(
        "one entry of another node",
        &value(
            EXPIRES_MS,
            TOKEN_A,
            &[tcp4(1, ISSUER_KEY), tcp4(2, OTHER_KEY)],
        ),
    );
}

#[test]
fn entries_out_of_the_invitation_order_or_repeated_are_refused() {
    assert_refused(
        "descending",
        &value(
            EXPIRES_MS,
            TOKEN_A,
            &[tcp4(2, ISSUER_KEY), tcp4(1, ISSUER_KEY)],
        ),
    );
    assert_refused(
        "repeated",
        &value(
            EXPIRES_MS,
            TOKEN_A,
            &[tcp4(1, ISSUER_KEY), tcp4(1, ISSUER_KEY)],
        ),
    );
}

#[test]
fn a_token_that_is_not_64_lower_case_hex_digits_is_refused() {
    assert_refused("upper case digit", &with_byte(TOKEN_AT + 20, b'A'));
    assert_refused("not a hex digit", &with_byte(TOKEN_AT, b'g'));
    assert_refused("not UTF-8", &with_byte(TOKEN_AT + 63, 0xff));
    assert_refused("a space", &with_byte(TOKEN_AT + 1, b' '));
}

#[test]
fn the_refusal_names_no_record_name_value_network_or_peer_id() {
    let Err(error) = read_planted(&with_byte(0, 2)) else {
        panic!("the record is malformed");
    };
    let public = network(b"public");
    let printed = format!("{error} {error:?}");
    log_forms::assert_no_leaks(
        &printed,
        &[
            Watched::text(
                "the record name",
                &record_name(&public, &peer_id(ISSUER_KEY)),
            ),
            Watched::text("the token", TOKEN_A),
            Watched::bytes("the network", public.as_bytes()),
            Watched::bytes("the issuer peer id", &peer_id(ISSUER_KEY)),
            Watched::bytes("the entry", &tcp4(1, ISSUER_KEY)),
        ],
    );
}

#[test]
fn a_new_token_for_the_same_network_and_issuer_replaces_the_old_one() {
    let profile = Profile::new();
    let public = network(b"public");
    keep(&profile.database, &public, &held(TOKEN_A, EXPIRES_MS));
    keep(&profile.database, &public, &held(TOKEN_B, EXPIRES_MS + 1));

    let names = profile
        .database
        .names_with_prefix("admission.token.v1.")
        .unwrap();
    assert_eq!(names.len(), 1);
    let stored = profile.database.get(&names[0]).unwrap().expect("a value");
    assert!(
        !stored
            .windows(TOKEN_A.len())
            .any(|window| window == TOKEN_A.as_bytes()),
        "the replaced token is gone"
    );
    let read = load(&profile.database, &public, &peer_id(ISSUER_KEY))
        .unwrap()
        .expect("the record is held");
    assert_eq!(read.token().to_printed().as_str(), TOKEN_B);
    assert_eq!(read.expires_at_ms(), EXPIRES_MS + 1);
}

#[test]
fn a_replace_is_written_with_its_transaction_or_not_at_all() {
    let profile = Profile::new();
    let public = network(b"public");
    keep(&profile.database, &public, &held(TOKEN_A, EXPIRES_MS));

    let refused = StoreError::Mailbox(MailboxError::OwnMailboxChanged);
    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        keep_in(transaction, &public, &held(TOKEN_B, EXPIRES_MS))?;
        Err(refused)
    });

    assert_eq!(outcome, Err(refused));
    let read = load(&profile.database, &public, &peer_id(ISSUER_KEY))
        .unwrap()
        .expect("the old record is held");
    assert_eq!(read.token().to_printed().as_str(), TOKEN_A);
}

#[test]
fn records_of_two_networks_are_two_records() {
    let profile = Profile::new();
    keep(
        &profile.database,
        &network(b"public"),
        &held(TOKEN_A, EXPIRES_MS),
    );
    keep(
        &profile.database,
        &network(b"private"),
        &held(TOKEN_B, EXPIRES_MS),
    );

    assert_eq!(
        profile
            .database
            .names_with_prefix("admission.token.v1.")
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_discard_removes_the_record_once() {
    let profile = Profile::new();
    let public = network(b"public");
    keep(&profile.database, &public, &held(TOKEN_A, EXPIRES_MS));
    let discard = |database: &Database| {
        database
            .transaction(|transaction| discard_in(transaction, &public, &peer_id(ISSUER_KEY)))
            .unwrap()
    };

    assert!(discard(&profile.database));
    assert!(!discard(&profile.database));
    assert!(
        load(&profile.database, &public, &peer_id(ISSUER_KEY))
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_sweep_deletes_a_record_from_its_expiry_on_and_keeps_the_others() {
    let profile = Profile::new();
    let (first, second) = (network(b"first"), network(b"second"));
    keep(&profile.database, &first, &held(TOKEN_A, 1_000));
    keep(&profile.database, &second, &held(TOKEN_B, 2_000));
    let held_in = |network: &NetworkId| {
        load(&profile.database, network, &peer_id(ISSUER_KEY))
            .unwrap()
            .is_some()
    };

    assert_eq!(discard_expired(&profile.database, 999).unwrap(), 0);
    assert!(held_in(&first) && held_in(&second));
    assert_eq!(discard_expired(&profile.database, 1_000).unwrap(), 1);
    assert!(!held_in(&first) && held_in(&second));
    assert_eq!(discard_expired(&profile.database, 1_999).unwrap(), 0);
    assert_eq!(discard_expired(&profile.database, 2_000).unwrap(), 1);
    assert!(!held_in(&second));
}

#[test]
fn a_held_value_needs_one_to_eight_entries_of_one_peer_id_in_ascending_order() {
    let make = |entries: Vec<Vec<u8>>| {
        HeldAdmission::new(
            EXPIRES_MS,
            token(TOKEN_A),
            entries.iter().map(|bytes| entry(bytes)).collect(),
        )
    };
    let refused = |case: &str, entries: Vec<Vec<u8>>| match make(entries) {
        Err(error) => assert_eq!(error, malformed(), "{case}"),
        Ok(_) => panic!("{case}: accepted"),
    };
    refused("no entry", vec![]);
    refused(
        "nine entries",
        (1..=9).map(|last| tcp4(last, ISSUER_KEY)).collect(),
    );
    refused(
        "two peer ids",
        vec![tcp4(1, ISSUER_KEY), tcp4(2, OTHER_KEY)],
    );
    refused("descending", vec![tcp4(2, ISSUER_KEY), tcp4(1, ISSUER_KEY)]);
    refused("repeated", vec![tcp4(1, ISSUER_KEY), tcp4(1, ISSUER_KEY)]);
    assert!(make((1..=8).map(|last| tcp4(last, ISSUER_KEY)).collect()).is_ok());
}

#[test]
fn the_held_value_cannot_be_copied_or_printed_and_its_token_is_wiped_on_drop() {
    // Bound to the type the accessor returns, not to a hand-written marker.
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_field: &T) {}
    assert!(!implements!(HeldAdmission: Clone));
    assert!(!implements!(HeldAdmission: std::fmt::Debug));
    assert!(!implements!(HeldAdmission: std::fmt::Display));
    let value = held(TOKEN_A, EXPIRES_MS);
    wiped_on_drop(value.token());
}
