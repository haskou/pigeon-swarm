// SPDX-License-Identifier: AGPL-3.0-only
//! The strict decoder of `own.rotation_mark.v1` (ADR 0021 section 2.6): it
//! accepts what the encoder writes and refuses every other byte string.

use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_NETWORK_ID_BYTES, MAX_NETWORKS};

use super::{KEY_LEN, RotationMark, mark_of, network, round, schedule, sorted_keys};
use crate::error::{OwnDeviceError, StoreError};

const MALFORMED: StoreError = StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed);

/// A round as bytes, field by field, so a test can write a shape the encoder
/// never would.
struct RoundBytes {
    written_at: u64,
    deadline: u64,
    sealed: u8,
    count: u16,
    keys: Vec<[u8; KEY_LEN]>,
}

impl RoundBytes {
    fn of(keys: &[[u8; KEY_LEN]]) -> Self {
        Self {
            written_at: 10,
            deadline: 20,
            sealed: 0,
            count: u16::try_from(keys.len()).unwrap(),
            keys: keys.to_vec(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = self.written_at.to_be_bytes().to_vec();
        out.extend_from_slice(&self.deadline.to_be_bytes());
        out.push(self.sealed);
        out.extend_from_slice(&self.count.to_be_bytes());
        self.keys
            .iter()
            .for_each(|bytes| out.extend_from_slice(bytes));
        out
    }
}

fn mailbox(network_bytes: &[u8], rotated: &[[u8; KEY_LEN]], rounds: &[RoundBytes]) -> Vec<u8> {
    let mut out = vec![u8::try_from(network_bytes.len()).unwrap()];
    out.extend_from_slice(network_bytes);
    out.extend_from_slice(&u16::try_from(rotated.len()).unwrap().to_be_bytes());
    for bytes in rotated {
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&u16::try_from(rounds.len()).unwrap().to_be_bytes());
    for round in rounds {
        out.extend_from_slice(&round.encode());
    }
    out
}

fn record(format: u8, count: u8, mailboxes: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![format, count];
    for bytes in mailboxes {
        out.extend_from_slice(bytes);
    }
    out
}

fn one(mailbox: Vec<u8>) -> Vec<u8> {
    record(1, 1, &[mailbox])
}

fn serialized(count: usize) -> Vec<[u8; KEY_LEN]> {
    sorted_keys(count)
        .iter()
        .map(pigeon_crypto::device_auth::DeviceAuthPublicKey::serialize)
        .collect()
}

fn refused(bytes: &[u8]) {
    assert_eq!(RotationMark::decode(bytes), Err(MALFORMED));
}

#[test]
fn a_schedule_decodes_to_what_was_encoded() {
    let keys = sorted_keys(5);
    let mark = mark_of(vec![
        (
            network(b"private"),
            schedule(
                &keys[..1],
                vec![
                    round(10, 20, true, &keys[1..2]),
                    round(30, 40, false, &keys[2..3]),
                ],
            ),
        ),
        (network(b"public"), schedule(&keys[3..], Vec::new())),
    ]);
    assert_eq!(RotationMark::decode(&mark.encode()).unwrap(), mark);
}

#[test]
fn a_record_that_decodes_is_encoded_to_the_same_bytes() {
    let keys = serialized(3);
    let bytes = one(mailbox(
        b"public",
        &keys[..1],
        &[
            RoundBytes {
                sealed: 1,
                ..RoundBytes::of(&keys[1..2])
            },
            RoundBytes::of(&keys[2..]),
        ],
    ));
    assert_eq!(RotationMark::decode(&bytes).unwrap().encode(), bytes);
}

#[test]
fn another_format_byte_is_refused() {
    let keys = serialized(1);
    refused(&record(2, 1, &[mailbox(b"public", &keys, &[])]));
}

#[test]
fn no_mailbox_is_never_a_stored_record() {
    refused(&record(1, 0, &[]));
}

/// `count` mailboxes with one key each, network ids ascending (`[1]`, `[2]`, ...).
fn mailboxes_of(count: usize) -> Vec<Vec<u8>> {
    let keys = serialized(1);
    (1..=count)
        .map(|id| mailbox(&[u8::try_from(id).unwrap()], &keys, &[]))
        .collect()
}

#[test]
fn a_record_of_the_most_mailboxes_decodes_and_is_encoded_to_the_same_bytes() {
    let bytes = record(
        1,
        u8::try_from(MAX_NETWORKS).unwrap(),
        &mailboxes_of(MAX_NETWORKS),
    );
    assert_eq!(RotationMark::decode(&bytes).unwrap().encode(), bytes);
}

#[test]
fn a_record_of_one_mailbox_over_the_cap_is_refused_with_every_mailbox_complete() {
    let over = MAX_NETWORKS + 1;
    refused(&record(1, u8::try_from(over).unwrap(), &mailboxes_of(over)));
}

#[test]
fn a_mailbox_with_no_round_and_no_rotated_for_key_is_refused() {
    refused(&one(mailbox(b"public", &[], &[])));
}

#[test]
fn network_ids_out_of_order_or_repeated_are_refused() {
    let keys = serialized(2);
    let (first, second) = (
        mailbox(b"b", &keys[..1], &[]),
        mailbox(b"a", &keys[1..], &[]),
    );
    refused(&record(1, 2, &[first.clone(), second]));
    refused(&record(1, 2, &[first.clone(), first]));
}

#[test]
fn an_empty_network_id_is_refused() {
    let keys = serialized(1);
    let mut empty = vec![0_u8];
    empty.extend_from_slice(&1_u16.to_be_bytes());
    empty.extend_from_slice(&keys[0]);
    empty.extend_from_slice(&0_u16.to_be_bytes());
    refused(&one(empty));
}

#[test]
fn a_network_id_of_the_most_bytes_decodes() {
    let keys = serialized(1);
    let bytes = one(mailbox(&[b'x'; MAX_NETWORK_ID_BYTES], &keys, &[]));
    assert_eq!(RotationMark::decode(&bytes).unwrap().encode(), bytes);
}

#[test]
fn a_rotated_for_set_of_the_most_keys_decodes() {
    let keys = serialized(MAX_DEVICE_ENTRIES);
    let bytes = one(mailbox(b"n", &keys, &[]));
    assert_eq!(RotationMark::decode(&bytes).unwrap().encode(), bytes);
}

#[test]
fn a_rotated_for_set_of_one_key_over_the_cap_is_refused_with_every_key_present() {
    refused(&one(mailbox(
        b"n",
        &serialized(MAX_DEVICE_ENTRIES + 1),
        &[],
    )));
}

#[test]
fn a_rotated_for_set_that_leaves_room_for_one_key_takes_a_round_of_one_key() {
    let keys = serialized(MAX_DEVICE_ENTRIES);
    let (rotated, pending) = keys.split_at(MAX_DEVICE_ENTRIES - 1);
    let bytes = one(mailbox(b"n", rotated, &[RoundBytes::of(pending)]));
    assert_eq!(RotationMark::decode(&bytes).unwrap().encode(), bytes);
}

#[test]
fn a_round_count_over_the_room_is_refused_with_every_round_complete() {
    // One rotated-for key and one round of one key each for the rest: the
    // last round has no room left.
    let keys = serialized(MAX_DEVICE_ENTRIES + 1);
    let rounds: Vec<RoundBytes> = keys[1..]
        .iter()
        .enumerate()
        .map(|(index, key)| RoundBytes {
            sealed: u8::from(index + 1 < MAX_DEVICE_ENTRIES),
            ..RoundBytes::of(std::slice::from_ref(key))
        })
        .collect();
    assert_eq!(rounds.len(), MAX_DEVICE_ENTRIES);
    refused(&one(mailbox(b"n", &keys[..1], &rounds)));
}

#[test]
fn a_round_with_no_key_is_refused() {
    let keys = serialized(1);
    refused(&one(mailbox(b"n", &keys, &[RoundBytes::of(&[])])));
}

#[test]
fn a_round_that_takes_the_mailbox_over_the_cap_of_keys_is_refused_with_every_key_present() {
    let keys = serialized(MAX_DEVICE_ENTRIES + 1);
    // A rotated-for key and a round of the most keys.
    refused(&one(mailbox(
        b"n",
        &keys[..1],
        &[RoundBytes::of(&keys[1..])],
    )));
    // A sealed round of one key and then a round of the most keys.
    refused(&one(mailbox(
        b"n",
        &[],
        &[
            RoundBytes {
                sealed: 1,
                ..RoundBytes::of(&keys[..1])
            },
            RoundBytes::of(&keys[1..]),
        ],
    )));
}

#[test]
fn keys_out_of_order_or_repeated_inside_a_set_are_refused() {
    let keys = serialized(2);
    let descending = [keys[1], keys[0]];
    let repeated = [keys[0], keys[0]];
    for set in [descending, repeated] {
        refused(&one(mailbox(b"n", &set, &[])));
        refused(&one(mailbox(b"n", &keys[..1], &[RoundBytes::of(&set)])));
    }
}

#[test]
fn a_key_in_the_rotated_for_set_and_in_a_round_is_refused() {
    let keys = serialized(1);
    refused(&one(mailbox(b"n", &keys, &[RoundBytes::of(&keys)])));
}

#[test]
fn a_key_in_two_rounds_is_refused() {
    let keys = serialized(1);
    let sealed = RoundBytes {
        sealed: 1,
        ..RoundBytes::of(&keys)
    };
    refused(&one(mailbox(b"n", &[], &[sealed, RoundBytes::of(&keys)])));
}

#[test]
fn a_key_that_is_not_canonical_is_refused() {
    let mut bytes = serialized(1)[0];
    bytes[0] = 0x04;
    refused(&one(mailbox(b"n", &[bytes], &[])));
    refused(&one(mailbox(
        b"n",
        &serialized(1),
        &[RoundBytes::of(&[bytes])],
    )));
}

#[test]
fn a_round_written_at_or_after_its_deadline_is_refused() {
    let keys = serialized(1);
    for (written_at, deadline) in [(20, 20), (21, 20)] {
        let round = RoundBytes {
            written_at,
            deadline,
            ..RoundBytes::of(&keys)
        };
        refused(&one(mailbox(b"n", &[], &[round])));
    }
}

#[test]
fn a_sealed_byte_that_is_not_zero_or_one_is_refused() {
    let keys = serialized(1);
    let round = RoundBytes {
        sealed: 2,
        ..RoundBytes::of(&keys)
    };
    refused(&one(mailbox(b"n", &[], &[round])));
}

#[test]
fn only_the_last_round_of_a_mailbox_may_be_unsealed() {
    let keys = serialized(2);
    let open = RoundBytes::of(&keys[..1]);
    let sealed = RoundBytes {
        sealed: 1,
        ..RoundBytes::of(&keys[1..])
    };
    refused(&one(mailbox(b"n", &[], &[open, sealed])));
}

#[test]
fn rounds_that_go_back_in_time_are_refused() {
    let keys = serialized(2);
    let first = RoundBytes {
        sealed: 1,
        written_at: 30,
        deadline: 40,
        ..RoundBytes::of(&keys[..1])
    };
    let second = RoundBytes {
        written_at: 29,
        deadline: 40,
        ..RoundBytes::of(&keys[1..])
    };
    refused(&one(mailbox(b"n", &[], &[first, second])));
}

#[test]
fn rounds_written_in_the_same_second_are_canonical() {
    // A clamp (`rules`) can give two rounds the same `written_at`.
    let keys = serialized(2);
    let first = RoundBytes {
        sealed: 1,
        ..RoundBytes::of(&keys[..1])
    };
    assert!(
        RotationMark::decode(&one(mailbox(
            b"n",
            &[],
            &[first, RoundBytes::of(&keys[1..])]
        )))
        .is_ok()
    );
}

#[test]
fn missing_and_trailing_bytes_are_refused() {
    let keys = sorted_keys(2);
    let mark = mark_of(vec![(
        network(b"n"),
        schedule(&keys[..1], vec![round(1, 2, false, &keys[1..])]),
    )]);
    let mut short = mark.encode();
    short.pop();
    let mut long = mark.encode();
    long.push(0);
    for bytes in [short, long, vec![1], Vec::new()] {
        refused(&bytes);
    }
}

#[test]
fn the_largest_mailbox_decodes() {
    // One mailbox at the cap of keys: the rotated-for set and one round fill it.
    let keys = serialized(MAX_DEVICE_ENTRIES);
    let (rotated, pending) = keys.split_at(MAX_DEVICE_ENTRIES - 3);
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, keys, "control: the keys are in byte order");
    // The two sets must each be ascending, which they are as slices of one.
    let bytes = one(mailbox(b"n", rotated, &[RoundBytes::of(pending)]));
    assert_eq!(RotationMark::decode(&bytes).unwrap().encode(), bytes);
}
