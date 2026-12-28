// SPDX-License-Identifier: AGPL-3.0-only
//! One-time prekey generation and the node-bound batch (ADR 0014 section 2.6
//! rules 3 and 4) with real libsignal keys and real device signatures.

use std::collections::BTreeSet;

use super::*;
use crate::identity_records::device_list::DeviceSet;
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device, set_of};
use pigeon_keys::test_support::with_group_order_added;

const NODE: &[u8] = b"\x00\x24\x08\x01\x12\x20node-a-peer-id-bytes-for-tests!!";
const OTHER_NODE: &[u8] = b"\x00\x24\x08\x01\x12\x20node-b-peer-id-bytes-for-tests!!";

struct Fixture {
    alice: TestAccount,
    device_key: DeviceAuthKey,
    devices: DeviceSet,
}

impl Fixture {
    fn new() -> Self {
        let device_key = DeviceAuthKey::generate_for_tests().expect("random");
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
        let fields = batch.signed_fields(NODE).expect("valid");
        batch.signature = *self
            .device_key
            .sign(PREKEY_BATCH_DOMAIN, &fields)
            .expect("sign")
            .as_bytes();
        batch
    }
}

/// Both steps in the node's order, with nothing between them.
fn verify_all(
    batch: &PrekeyBatch,
    node: &[u8],
    device: &RemoteDevice,
) -> Result<VerifiedPrekeyBatch, DirectoryError> {
    VerifiedPrekeyBatch::verify_signature(batch, node, device)?.check_key_forms()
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
        assert_eq!(u32::from(record.id()), key.id);
        assert_eq!(
            record.public_key().as_bytes().as_slice(),
            key.public_key.as_slice()
        );
    }
}

// The batch (rule 3).

#[test]
fn a_signed_batch_verifies_at_its_node_and_survives_its_encoding() {
    let fixture = Fixture::new();
    let batch = fixture.batch(5, 10);
    let decoded = PrekeyBatch::decode(&batch.encode().expect("encodes")).expect("decodes");
    let verified = verify_all(&decoded, NODE, &fixture.active()).expect("ok");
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
    let verified = verify_all(&batch, NODE, &fixture.active()).expect("ok");
    assert_eq!(verified.one_time_prekeys(), []);
}

#[test]
fn a_batch_replayed_to_another_node_is_refused() {
    let fixture = Fixture::new();
    assert_eq!(
        verify_all(&fixture.batch(1, 2), OTHER_NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_batch_signed_by_a_key_that_is_not_the_active_holder_is_refused() {
    let fixture = Fixture::new();
    let new_holder = DeviceAuthKey::generate_for_tests().expect("random");
    let mut devices = fixture.devices.clone();
    devices
        .revoke(&fixture.device_key.public_key().expect("public"))
        .expect("revoked");
    devices
        .add(device(1), new_holder.public_key().expect("public"))
        .expect("id reused");
    let active = fixture.alice.active_device(&devices, 1);
    assert_eq!(
        verify_all(&fixture.batch(1, 2), NODE, &active).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_batch_for_another_device_or_account_is_refused() {
    let fixture = Fixture::new();
    let mut other_device = fixture.batch(1, 1);
    other_device.device_id = 2;
    assert_eq!(
        verify_all(&fixture.re_signed(other_device), NODE, &fixture.active()).err(),
        Some(DirectoryError::DeviceNotActive)
    );
    let bobs_device = TestAccount::of(SEED_V2).active_device(&fixture.devices, 1);
    assert_eq!(
        verify_all(&fixture.batch(1, 1), NODE, &bobs_device).err(),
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
            verify_all(&batch, NODE, &fixture.active()).err(),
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
        verify_all(&batch, NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let fixture = Fixture::new();
    let mut batch = fixture.batch(1, 1);
    batch.signature = with_group_order_added(&batch.signature).expect("s < L");
    assert_eq!(
        verify_all(&batch, NODE, &fixture.active()).err(),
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
        verify_all(&batch, NODE, &fixture.active()).err(),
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

/// Alice's content with `ids` as the one-time prekey ids, over real keys.
fn content_with_ids<'keys>(account_id: &'keys AccountId, ids: &[u32]) -> PrekeyBatchContent<'keys> {
    let (mut keys, _) = generate_one_time_prekeys(ids.len(), &|_| false).expect("generated");
    for (key, id) in keys.iter_mut().zip(ids) {
        key.id = *id;
    }
    PrekeyBatchContent {
        account_id,
        device_id: device(1),
        sequence: 1,
        one_time_prekeys: keys,
    }
}

/// A batch signed over `ids` as they are, which `sign_prekey_batch` refuses to
/// do: the signature is good and only an id is wrong.
fn batch_with_ids(fixture: &Fixture, ids: &[u32]) -> PrekeyBatch {
    let account_id = *fixture.alice.keys().account_id();
    let content = content_with_ids(&account_id, ids);
    fixture.re_signed(PrekeyBatch {
        account_id: *account_id.as_bytes(),
        device_id: 1,
        sequence: 1,
        one_time_prekeys: content.one_time_prekeys,
        signature: [0; pigeon_keys::curve::SIGNATURE_LEN],
    })
}

const IDS_OUT_OF_RANGE: [u32; 4] = [0, MAX_PREKEY_ID + 1, 0x0100_0001, u32::MAX];

#[test]
fn the_signer_refuses_an_id_outside_the_24_bit_range() {
    let fixture = Fixture::new();
    let account_id = *fixture.alice.keys().account_id();
    for bad in IDS_OUT_OF_RANGE {
        // The bad id comes after a good one: the whole batch is refused.
        let content = content_with_ids(&account_id, &[5, bad]);
        assert_eq!(
            sign_prekey_batch(&fixture.device_key, NODE, content).err(),
            Some(DirectoryError::InvalidKey),
            "id {bad:#x}"
        );
    }
}

#[test]
fn the_signer_accepts_the_lowest_and_the_highest_id() {
    let fixture = Fixture::new();
    let account_id = *fixture.alice.keys().account_id();
    let content = content_with_ids(&account_id, &[1, MAX_PREKEY_ID]);
    let batch = sign_prekey_batch(&fixture.device_key, NODE, content).expect("signed");
    let verified = verify_all(&batch, NODE, &fixture.active()).expect("verified");
    let ids: Vec<u32> = verified
        .one_time_prekeys()
        .iter()
        .map(|key| key.id)
        .collect();
    assert_eq!(ids, vec![1, MAX_PREKEY_ID]);
}

#[test]
fn the_verifier_refuses_an_id_outside_the_24_bit_range_under_a_good_signature() {
    let fixture = Fixture::new();
    for bad in IDS_OUT_OF_RANGE {
        let batch = batch_with_ids(&fixture, &[5, bad]);
        // The signature step does not look at ids; the step for a batch to be
        // stored refuses them.
        let signed = VerifiedPrekeyBatch::verify_signature(&batch, NODE, &fixture.active())
            .expect("the signature is good");
        assert_eq!(
            signed.check_key_forms().err(),
            Some(DirectoryError::InvalidKey),
            "id {bad:#x}"
        );
    }
}

#[test]
fn the_verifier_refuses_a_bad_id_before_it_decompresses_any_key() {
    let fixture = Fixture::new();
    let batch = batch_with_ids(&fixture, &[5, 0, 7]);
    let signed = VerifiedPrekeyBatch::verify_signature(&batch, NODE, &fixture.active())
        .expect("the signature is good");
    let before = decompressions::count();
    assert_eq!(
        signed.check_key_forms().err(),
        Some(DirectoryError::InvalidKey)
    );
    assert_eq!(decompressions::count(), before);
}

#[test]
fn the_verifier_decompresses_every_key_of_a_batch_with_good_ids() {
    // Positive control of the counter above: it does move for a good batch.
    let fixture = Fixture::new();
    let batch = fixture.batch(1, 3);
    let signed = VerifiedPrekeyBatch::verify_signature(&batch, NODE, &fixture.active())
        .expect("the signature is good");
    let before = decompressions::count();
    signed.check_key_forms().expect("keys");
    assert_eq!(decompressions::count(), before + 3);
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
        verify_all(&fixture.batch(1, 1), b"", &fixture.active()),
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
    let verified = verify_all(&decoded, NODE, &fixture.active()).expect("ok");
    let expected: [u8; 32] = Sha256::digest(&body).into();
    assert_eq!(verified.body_digest(), &expected);
    // A signature is randomized: the same keys signed again are another body.
    let again = fixture.re_signed(batch);
    let other = verify_all(&again, NODE, &fixture.active()).expect("ok");
    assert_ne!(other.body_digest(), verified.body_digest());
}

// The order of the checks (ADR 0014 section 2.5, "Order for a prekey batch").

/// A batch with a key whose curve point is not canonical, signed over those
/// bytes, so the signature is good and only the key form is wrong.
fn batch_with_a_bad_key(fixture: &Fixture) -> PrekeyBatch {
    let mut batch = fixture.batch(1, 2);
    batch.one_time_prekeys[1].public_key[32] |= 0x80;
    fixture.re_signed(batch)
}

#[test]
fn a_bad_key_and_a_bad_signature_give_the_signature_error() {
    let fixture = Fixture::new();
    let mut batch = batch_with_a_bad_key(&fixture);
    batch.signature[0] ^= 1;
    assert_eq!(
        verify_all(&batch, NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_bad_key_and_a_good_signature_give_the_key_error() {
    let fixture = Fixture::new();
    let batch = batch_with_a_bad_key(&fixture);
    assert_eq!(
        verify_all(&batch, NODE, &fixture.active()).err(),
        Some(DirectoryError::InvalidKey)
    );
}

#[test]
fn a_bad_key_and_another_device_give_device_not_active() {
    let fixture = Fixture::new();
    let mut batch = batch_with_a_bad_key(&fixture);
    batch.device_id = 2;
    assert_eq!(
        verify_all(&fixture.re_signed(batch), NODE, &fixture.active()).err(),
        Some(DirectoryError::DeviceNotActive)
    );
}

#[test]
fn a_bad_key_and_another_account_give_wrong_account() {
    let fixture = Fixture::new();
    let batch = batch_with_a_bad_key(&fixture);
    let bobs_device = TestAccount::of(SEED_V2).active_device(&fixture.devices, 1);
    assert_eq!(
        verify_all(&batch, NODE, &bobs_device).err(),
        Some(DirectoryError::WrongAccount)
    );
}

#[test]
fn the_signature_step_alone_answers_for_a_bad_key_without_checking_it() {
    // A node that stops here (a stale batch or a byte-identical retry) gets
    // the sequence and the digest and never pays for a key form: step one
    // succeeds on a batch that step two refuses.
    let fixture = Fixture::new();
    let batch = batch_with_a_bad_key(&fixture);
    let signed = VerifiedPrekeyBatch::verify_signature(&batch, NODE, &fixture.active())
        .expect("the signature is good and no key form is checked");
    assert_eq!(signed.sequence(), 1);
    let expected: [u8; 32] = Sha256::digest(batch.encode().expect("encodes")).into();
    assert_eq!(signed.body_digest(), &expected);
    assert_eq!(signed.device(), &fixture.active());
    assert_eq!(
        signed.check_key_forms().err(),
        Some(DirectoryError::InvalidKey)
    );
}

#[test]
fn the_key_step_returns_the_batch_unchanged_for_good_keys() {
    let fixture = Fixture::new();
    let batch = fixture.batch(7, 3);
    let signed =
        VerifiedPrekeyBatch::verify_signature(&batch, NODE, &fixture.active()).expect("signature");
    let digest = *signed.body_digest();
    let verified = signed.check_key_forms().expect("keys");
    assert_eq!(verified.sequence(), 7);
    assert_eq!(verified.body_digest(), &digest);
    assert_eq!(
        verified.one_time_prekeys(),
        batch.one_time_prekeys.as_slice()
    );
}
