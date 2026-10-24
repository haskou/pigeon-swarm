// SPDX-License-Identifier: AGPL-3.0-only
//! One-time prekey generation and the node-bound batch (ADR 0014 section 2.6
//! rules 3 and 4) with real libsignal keys and real device signatures.

use std::collections::BTreeSet;

use super::*;
use crate::curve_key::tests::with_group_order_added;
use crate::identity_records::device_list::DeviceSet;
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device, set_of};

const NODE: &[u8] = b"\x00\x24\x08\x01\x12\x20node-a-peer-id-bytes-for-tests!!";
const OTHER_NODE: &[u8] = b"\x00\x24\x08\x01\x12\x20node-b-peer-id-bytes-for-tests!!";

struct Fixture {
    alice: TestAccount,
    device_key: DeviceAuthKey,
    devices: DeviceSet,
}

impl Fixture {
    fn new() -> Self {
        let device_key = DeviceAuthKey::generate().expect("random");
        let devices = set_of(&[(1, &device_key)]);
        Self {
            alice: TestAccount::of(SEED_V1),
            device_key,
            devices,
        }
    }

    fn batch(&self, sequence: u64, count: usize) -> PrekeyBatch {
        let (keys, _) = generate_one_time_prekeys(count, &|_| false).expect("generated");
        let account_id = *self.alice.keys().account_id();
        sign_prekey_batch(
            &self.device_key,
            NODE,
            PrekeyBatchContent {
                account_id: &account_id,
                device_id: device(1),
                sequence,
                one_time_prekeys: keys,
            },
        )
        .expect("signed")
    }

    fn active(&self) -> RemoteDevice {
        self.alice.active_device(&self.devices, 1)
    }

    fn re_signed(&self, mut batch: PrekeyBatch) -> PrekeyBatch {
        let message = batch.signed_message(NODE).expect("valid");
        batch.signature = *self.device_key.sign(&message).expect("sign").as_bytes();
        batch
    }
}

// Generation (rule 4).

#[test]
fn one_time_prekey_ids_are_random_distinct_and_in_the_24_bit_range() {
    let (keys, private) = generate_one_time_prekeys(100, &|_| false).expect("generated");
    let ids: BTreeSet<u32> = keys.iter().map(|key| key.id).collect();
    assert_eq!(ids.len(), 100, "distinct");
    assert!(ids.iter().all(|id| (1..=MAX_PREKEY_ID).contains(id)));
    // 100 sequential ids span 99. 100 uniform draws over 2^24 all fall in one
    // window of 2^20 with odds of about 100 * (2^-4)^99 (below 2^-389).
    let span = ids.last().expect("max") - ids.first().expect("min");
    assert!(span > 1 << 20, "ids look sequential: span {span}");
    assert_eq!(private.0.len(), 100);
    let (again, _) = generate_one_time_prekeys(100, &|_| false).expect("generated");
    assert_ne!(keys, again);
}

#[test]
fn an_id_the_device_marks_as_used_is_never_drawn() {
    let (keys, _) = generate_one_time_prekeys(100, &|id| id % 2 == 0).expect("generated");
    assert!(keys.iter().all(|key| key.id % 2 == 1));
}

#[test]
fn generation_gives_up_when_every_id_is_used() {
    assert_eq!(
        generate_one_time_prekeys(1, &|_| true).err(),
        Some(DirectoryError::PrekeyIdsExhausted)
    );
    assert!(generate_one_time_prekeys(0, &|_| true).is_ok());
}

#[test]
fn more_than_one_batch_of_keys_is_refused() {
    assert_eq!(
        generate_one_time_prekeys(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1, &|_| false).err(),
        Some(DirectoryError::Encoding(
            DirectoryEncodingError::TooManyPrekeys {
                count: MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1,
                max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH
            }
        ))
    );
}

#[test]
fn each_published_key_is_the_public_half_of_its_private_record() {
    let (keys, private) = generate_one_time_prekeys(3, &|_| false).expect("generated");
    for (key, record) in keys.iter().zip(&private.0) {
        assert_eq!(u32::from(record.id().expect("id")), key.id);
        let public = record.public_key().expect("public").serialize();
        assert_eq!(&*public, key.public_key.as_slice());
    }
}

// The batch (rule 3).

#[test]
fn a_signed_batch_verifies_at_its_node_and_survives_its_encoding() {
    let fixture = Fixture::new();
    let batch = fixture.batch(5, 10);
    let decoded = PrekeyBatch::decode(&batch.encode().expect("encodes")).expect("decodes");
    let verified = VerifiedPrekeyBatch::verify(&decoded, NODE, &fixture.active()).expect("ok");
    assert_eq!(verified.sequence(), 5);
    assert_eq!(
        verified.one_time_prekeys(),
        batch.one_time_prekeys.as_slice()
    );
    assert_eq!(verified.device(), &fixture.active());
}

#[test]
fn a_batch_of_zero_keys_is_a_valid_status_query() {
    let fixture = Fixture::new();
    let batch = fixture.batch(1, 0);
    let verified = VerifiedPrekeyBatch::verify(&batch, NODE, &fixture.active()).expect("ok");
    assert_eq!(verified.one_time_prekeys(), []);
}

#[test]
fn a_batch_replayed_to_another_node_is_refused() {
    let fixture = Fixture::new();
    assert_eq!(
        VerifiedPrekeyBatch::verify(&fixture.batch(1, 2), OTHER_NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_batch_signed_by_a_key_that_is_not_the_active_holder_is_refused() {
    let fixture = Fixture::new();
    let new_holder = DeviceAuthKey::generate().expect("random");
    let mut devices = fixture.devices.clone();
    devices
        .revoke(&fixture.device_key.public_key().expect("public"))
        .expect("revoked");
    devices
        .add(device(1), new_holder.public_key().expect("public"))
        .expect("id reused");
    let active = fixture.alice.active_device(&devices, 1);
    assert_eq!(
        VerifiedPrekeyBatch::verify(&fixture.batch(1, 2), NODE, &active).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_batch_for_another_device_or_account_is_refused() {
    let fixture = Fixture::new();
    let mut other_device = fixture.batch(1, 1);
    other_device.device_id = 2;
    assert_eq!(
        VerifiedPrekeyBatch::verify(&fixture.re_signed(other_device), NODE, &fixture.active())
            .err(),
        Some(DirectoryError::DeviceNotActive)
    );
    let bobs_device = TestAccount::of(SEED_V2).active_device(&fixture.devices, 1);
    assert_eq!(
        VerifiedPrekeyBatch::verify(&fixture.batch(1, 1), NODE, &bobs_device).err(),
        Some(DirectoryError::WrongAccount)
    );
}

#[test]
fn every_signed_field_is_covered_by_the_signature() {
    type Change = fn(&mut PrekeyBatch);
    let fixture = Fixture::new();
    let changes: [(&str, Change); 4] = [
        ("sequence", |b| b.sequence += 1),
        ("a key id", |b| b.one_time_prekeys[0].id ^= 1),
        ("a key dropped", |b| {
            b.one_time_prekeys.pop();
        }),
        ("a key added", |b| {
            let first = b.one_time_prekeys[0];
            b.one_time_prekeys.push(first);
        }),
    ];
    for (name, change) in changes {
        let mut batch = fixture.batch(1, 2);
        change(&mut batch);
        assert_eq!(
            VerifiedPrekeyBatch::verify(&batch, NODE, &fixture.active()).err(),
            Some(DirectoryError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn a_swapped_key_is_refused() {
    // A canonical key from another batch in place of the signed one.
    let fixture = Fixture::new();
    let mut batch = fixture.batch(1, 2);
    let (other, _) = generate_one_time_prekeys(1, &|_| false).expect("generated");
    batch.one_time_prekeys[1].public_key = other[0].public_key;
    assert_eq!(
        VerifiedPrekeyBatch::verify(&batch, NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let fixture = Fixture::new();
    let mut batch = fixture.batch(1, 1);
    batch.signature = with_group_order_added(&batch.signature);
    assert_eq!(
        VerifiedPrekeyBatch::verify(&batch, NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_one_time_key_that_is_not_canonical_is_refused_by_the_signer_and_the_verifier() {
    let fixture = Fixture::new();
    let mut batch = fixture.batch(1, 1);
    batch.one_time_prekeys[0].public_key[32] |= 0x80;
    let batch = fixture.re_signed(batch);
    assert_eq!(
        VerifiedPrekeyBatch::verify(&batch, NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidKey)
    );
    let account_id = *fixture.alice.keys().account_id();
    assert_eq!(
        sign_prekey_batch(
            &fixture.device_key,
            NODE,
            PrekeyBatchContent {
                account_id: &account_id,
                device_id: device(1),
                sequence: 1,
                one_time_prekeys: batch.one_time_prekeys,
            },
        )
        .err(),
        Some(DirectoryError::InvalidKey)
    );
}

#[test]
fn an_empty_node_peer_id_is_refused_on_both_sides() {
    let fixture = Fixture::new();
    let account_id = *fixture.alice.keys().account_id();
    let content = PrekeyBatchContent {
        account_id: &account_id,
        device_id: device(1),
        sequence: 1,
        one_time_prekeys: Vec::new(),
    };
    assert!(matches!(
        sign_prekey_batch(&fixture.device_key, b"", content),
        Err(DirectoryError::Encoding(
            DirectoryEncodingError::FieldLength { .. }
        ))
    ));
    assert!(matches!(
        VerifiedPrekeyBatch::verify(&fixture.batch(1, 1), b"", &fixture.active()),
        Err(DirectoryError::Encoding(
            DirectoryEncodingError::FieldLength { .. }
        ))
    ));
}

#[test]
fn the_body_digest_is_the_sha256_of_the_received_bytes() {
    let fixture = Fixture::new();
    let batch = fixture.batch(1, 3);
    let body = batch.encode().expect("encodes");
    let decoded = PrekeyBatch::decode(&body).expect("decodes");
    let verified = VerifiedPrekeyBatch::verify(&decoded, NODE, &fixture.active()).expect("ok");
    let expected: [u8; 32] = Sha256::digest(&body).into();
    assert_eq!(verified.body_digest(), &expected);
    // A signature is randomized: the same keys signed again are another body.
    let again = fixture.re_signed(batch);
    let other = VerifiedPrekeyBatch::verify(&again, NODE, &fixture.active()).expect("ok");
    assert_ne!(other.body_digest(), verified.body_digest());
}
