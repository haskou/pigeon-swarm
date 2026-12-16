// SPDX-License-Identifier: AGPL-3.0-only
//! The padded provisioning plaintext (ADR 0025 §2.8.1, value LV8): the writer
//! and the unpad with the floor at the largest size, with a real seed and a
//! real write key. The path through real libsignal sessions is in
//! `session::linking::tests`.

use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

use super::*;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::seed::Seed;
use crate::test_support::assert_zeroize_on_drop;
use crate::write_grant::GrantNode;

/// The four padded sizes of `pigeon-core`'s padding (`PADDED_PLAINTEXT_BYTES`):
/// the 4, 16, 64 and 256 KiB buckets minus the 4 KiB ciphertext reserve.
const CORE_PADDED_SIZES: [usize; 4] = [1024, 13 * 1024, 61 * 1024, 252 * 1024];

const SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

fn padded(frame: &[u8]) -> Vec<u8> {
    let mut plaintext = ProvisioningPlaintext::new(frame.len()).expect("fits");
    plaintext.extend_from_slice(frame).expect("declared");
    plaintext
        .into_padded()
        .expect("complete")
        .plaintext_for_tests()
        .to_vec()
}

/// A padded plaintext in core's layout of any size, for the refusal tests.
fn core_layout(size: usize, frame_length: u32) -> Vec<u8> {
    let mut bytes = vec![0; size];
    bytes[0] = 1;
    bytes[1..5].copy_from_slice(&frame_length.to_be_bytes());
    bytes
}

fn grant() -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().expect("write key");
    let network = NetworkId::new(b"public".to_vec()).expect("network id");
    WriteGrant::new(
        network,
        MailboxId::new([7; 32]),
        &key,
        3,
        GrantNode::new(b"node-a").expect("node"),
    )
}

#[test]
fn the_plaintext_is_the_core_header_the_frame_zeros_and_the_empty_seed_slot() {
    let bytes = padded(b"frame");
    assert_eq!(bytes.len(), PROVISIONING_PLAINTEXT_BYTES);
    assert_eq!(&bytes[..5], &[1, 0, 0, 0, 5]);
    assert_eq!(&bytes[5..10], b"frame");
    assert!(bytes[10..].iter().all(|byte| *byte == 0));
}

#[test]
fn the_largest_frame_fills_the_plaintext_without_padding() {
    let frame = vec![0xAB; MAX_PROVISIONING_FRAME_BYTES];
    let bytes = padded(&frame);
    assert_eq!(bytes.len(), PROVISIONING_PLAINTEXT_BYTES);
    assert_eq!(&bytes[1..5], &257_979_u32.to_be_bytes());
    assert_eq!(bytes[SEED_SLOT_START - 1], 0xAB);
    assert!(bytes[SEED_SLOT_START..].iter().all(|byte| *byte == 0));
}

#[test]
fn a_frame_past_the_largest_is_refused() {
    assert_eq!(
        ProvisioningPlaintext::new(MAX_PROVISIONING_FRAME_BYTES + 1).err(),
        Some(ProvisioningError::FrameTooLarge)
    );
}

#[test]
fn a_write_past_the_declared_frame_is_refused_and_writes_nothing() {
    let mut plaintext = ProvisioningPlaintext::new(4).expect("fits");
    plaintext.extend_from_slice(b"ab").expect("room");
    assert_eq!(
        plaintext.extend_from_slice(b"cde"),
        Err(ProvisioningError::FrameLengthMismatch)
    );
    assert_eq!(plaintext.remaining_frame_bytes(), 2);
}

#[test]
fn a_grant_past_the_declared_frame_is_refused_and_writes_nothing() {
    let grant = grant();
    let mut plaintext = ProvisioningPlaintext::new(grant.encoded_len() - 1).expect("fits");
    assert_eq!(
        plaintext.append_grant(&grant),
        Err(ProvisioningError::FrameLengthMismatch)
    );
    assert_eq!(plaintext.remaining_frame_bytes(), grant.encoded_len() - 1);
}

#[test]
fn a_grant_is_written_as_its_record_and_parses_back() {
    let grant = grant();
    let mut plaintext = ProvisioningPlaintext::new(grant.encoded_len()).expect("fits");
    plaintext.append_grant(&grant).expect("room");
    let bytes = plaintext
        .into_padded()
        .expect("complete")
        .plaintext_for_tests()
        .to_vec();
    let (parsed, used) = WriteGrant::parse_prefix(&bytes[5..]).expect("record");
    assert_eq!(used, grant.encoded_len());
    assert_eq!(parsed.mailbox_id(), grant.mailbox_id());
    let mut record = SecretPayload::with_capacity(grant.encoded_len()).expect("payload");
    grant.append_to(&mut record).expect("room");
    assert_eq!(
        bytes[5..5 + used],
        *record.plaintext_for_tests(),
        "the same private bytes"
    );
    assert_eq!(parsed.encoded_len(), grant.encoded_len());
}

/// A key this account received goes on through the same frame,
/// as the record it was read from.
#[test]
fn a_received_grant_is_written_as_the_record_it_was_read_from() {
    let own = grant();
    let mut record = SecretPayload::with_capacity(own.encoded_len()).expect("payload");
    own.append_to(&mut record).expect("room");
    let (received, _) = WriteGrant::parse_prefix(record.plaintext_for_tests()).expect("record");
    let mut plaintext = ProvisioningPlaintext::new(received.encoded_len()).expect("fits");
    plaintext.append_received_grant(&received).expect("room");
    let bytes = plaintext
        .into_padded()
        .expect("complete")
        .plaintext_for_tests()
        .to_vec();
    assert_eq!(
        bytes[5..5 + received.encoded_len()],
        *record.plaintext_for_tests()
    );
}

#[test]
fn a_received_grant_that_passes_the_frame_is_refused_and_writes_nothing() {
    let own = grant();
    let mut record = SecretPayload::with_capacity(own.encoded_len()).expect("payload");
    own.append_to(&mut record).expect("room");
    let (received, _) = WriteGrant::parse_prefix(record.plaintext_for_tests()).expect("record");
    let mut plaintext = ProvisioningPlaintext::new(received.encoded_len() - 1).expect("fits");
    assert_eq!(
        plaintext.append_received_grant(&received),
        Err(ProvisioningError::FrameLengthMismatch)
    );
    assert_eq!(
        plaintext.remaining_frame_bytes(),
        received.encoded_len() - 1
    );
}

#[test]
fn the_seed_exit_writes_the_64_canonical_bytes_into_the_slot_at_the_end() {
    let seed = Seed::from_provisioning(SEED).expect("seed");
    let mut plaintext = ProvisioningPlaintext::new(1).expect("fits");
    plaintext.extend_from_slice(&[1]).expect("room");
    seed.provision_into(&mut plaintext).expect("slot");
    let bytes = plaintext
        .into_padded()
        .expect("complete")
        .plaintext_for_tests()
        .to_vec();
    assert_eq!(bytes.len(), PROVISIONING_PLAINTEXT_BYTES);
    assert_eq!(&bytes[SEED_SLOT_START..], SEED);
    assert_eq!(&bytes[5..6], &[1], "the frame does not hold the seed");
    assert!(bytes[6..SEED_SLOT_START].iter().all(|byte| *byte == 0));
}

#[test]
fn the_seed_exit_needs_no_room_in_the_frame_and_writes_in_any_order() {
    let seed = Seed::from_provisioning(SEED).expect("seed");
    let mut plaintext = ProvisioningPlaintext::new(3).expect("fits");
    seed.provision_into(&mut plaintext).expect("slot");
    assert_eq!(plaintext.remaining_frame_bytes(), 3);
    plaintext.extend_from_slice(b"abc").expect("room");
    let bytes = plaintext
        .into_padded()
        .expect("complete")
        .plaintext_for_tests()
        .to_vec();
    assert_eq!(&bytes[5..8], b"abc");
    assert_eq!(&bytes[SEED_SLOT_START..], SEED);
}

#[test]
fn a_second_seed_exit_is_refused_and_the_first_seed_stays() {
    let first = Seed::from_provisioning(SEED).expect("seed");
    let second = Seed::from_provisioning(&[b'7'; 64]).expect("seed");
    let mut plaintext = ProvisioningPlaintext::new(0).expect("fits");
    first.provision_into(&mut plaintext).expect("slot");
    assert_eq!(
        second.provision_into(&mut plaintext),
        Err(ProvisioningError::SeedAlreadyWritten)
    );
    let bytes = plaintext
        .into_padded()
        .expect("complete")
        .plaintext_for_tests()
        .to_vec();
    assert_eq!(&bytes[SEED_SLOT_START..], SEED);
}

#[test]
fn a_frame_shorter_than_declared_is_not_padded() {
    let mut plaintext = ProvisioningPlaintext::new(4).expect("fits");
    plaintext.extend_from_slice(b"abc").expect("room");
    assert_eq!(
        plaintext.into_padded().err(),
        Some(ProvisioningError::FrameLengthMismatch)
    );
}

#[test]
fn the_unpad_returns_the_frame_the_writer_put_in() {
    let bytes = padded(b"the frame");
    let range = frame_range(&bytes).expect("canonical");
    assert_eq!(&bytes[range], b"the frame");
}

#[test]
fn every_smaller_padded_size_of_core_is_under_the_floor_and_refused() {
    for size in &CORE_PADDED_SIZES[..3] {
        assert_eq!(
            frame_range(&core_layout(*size, 0)),
            Err(ProvisioningError::WrongPlaintextSize),
            "size {size}"
        );
    }
}

#[test]
fn a_plaintext_one_byte_off_the_full_size_is_refused() {
    for size in [
        PROVISIONING_PLAINTEXT_BYTES - 1,
        PROVISIONING_PLAINTEXT_BYTES + 1,
    ] {
        assert_eq!(
            frame_range(&core_layout(size, 0)),
            Err(ProvisioningError::WrongPlaintextSize),
            "size {size}"
        );
    }
}

#[test]
fn an_unknown_padding_version_is_refused() {
    let mut bytes = core_layout(PROVISIONING_PLAINTEXT_BYTES, 0);
    bytes[0] = 2;
    assert_eq!(
        frame_range(&bytes),
        Err(ProvisioningError::UnknownPaddingVersion)
    );
}

#[test]
fn a_declared_length_into_the_seed_slot_is_refused() {
    let bytes = core_layout(PROVISIONING_PLAINTEXT_BYTES, 257_980);
    assert_eq!(
        frame_range(&bytes),
        Err(ProvisioningError::PaddingLengthOutOfRange)
    );
}

#[test]
fn a_declared_length_past_the_end_is_refused() {
    let bytes = core_layout(PROVISIONING_PLAINTEXT_BYTES, 258_044);
    assert_eq!(
        frame_range(&bytes),
        Err(ProvisioningError::PaddingLengthOutOfRange)
    );
}

#[test]
fn a_declared_length_that_ends_at_the_seed_slot_is_accepted() {
    let bytes = core_layout(PROVISIONING_PLAINTEXT_BYTES, 257_979);
    assert_eq!(frame_range(&bytes), Ok(5..SEED_SLOT_START));
}

#[test]
fn a_non_zero_byte_in_the_padding_is_refused() {
    let mut bytes = padded(b"frame");
    bytes[SEED_SLOT_START - 1] = 1;
    assert_eq!(frame_range(&bytes), Err(ProvisioningError::NonZeroPadding));
}

#[test]
fn the_seed_slot_is_outside_the_frame_and_the_padding_check() {
    let mut bytes = padded(b"frame");
    bytes[SEED_SLOT_START..].fill(b'a');
    assert_eq!(frame_range(&bytes), Ok(5..10));
}

/// Binds the field types: a field that stops being wiped does not compile.
#[test]
fn the_provisioning_plaintext_is_held_in_wiped_memory() {
    #[allow(
        clippy::type_complexity,
        reason = "binds the field types of the plaintext"
    )]
    fn fields(
        plaintext: ProvisioningPlaintext,
    ) -> (SecretPayload, usize, Zeroizing<[u8; 64]>, bool) {
        let ProvisioningPlaintext {
            payload,
            frame_end,
            seed_slot,
            seed_written,
        } = plaintext;
        (payload, frame_end, seed_slot, seed_written)
    }
    assert_zeroize_on_drop::<Zeroizing<[u8; 64]>>();
    assert_zeroize_on_drop::<SecretPayload>();
    assert_zeroize_on_drop::<ProvisioningPlaintext>();
    let _ = fields;
}
