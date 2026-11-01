// SPDX-License-Identifier: AGPL-3.0-only
//! Every way a node can serve a broken record or bundle, and the refusal each
//! one gets from the real verifiers. A refusal at a record also asks for no
//! bundle, so no one-time prekey is spent on it.

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    error::{DirectoryError, RecordError},
    prekeys::MAX_PREKEY_ID,
};
use pigeon_proto::{
    directory::OneTimePrekey,
    identity_records::{DeviceList, IdentityDoc, NetworkId, Signed},
};

use super::fixture::{
    ALICE_SEED, BOB_SEED, MALLORY_SEED, Part, Person, device, device_list_with_broken,
    identity_doc_with_broken, re_signed,
};
use crate::{error::SdkError, peer::PeerPins};

const INVALID_SIGNATURE: Option<&SdkError> =
    Some(&SdkError::PeerRecord(RecordError::InvalidSignature));
const WRONG_ACCOUNT: Option<&SdkError> = Some(&SdkError::PeerRecord(RecordError::WrongAccount));
const BUNDLE_SIGNATURE: Option<&SdkError> =
    Some(&SdkError::PeerBundle(DirectoryError::InvalidSignature));
const BUNDLE_ACCOUNT: Option<&SdkError> = Some(&SdkError::PeerBundle(DirectoryError::WrongAccount));
const NOT_ACTIVE: Option<&SdkError> = Some(&SdkError::PeerBundle(DirectoryError::DeviceNotActive));

// IdentityDoc

#[tokio::test]
async fn an_identity_doc_with_a_broken_classical_signature_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.identity_doc = identity_doc_with_broken(&served.identity_doc, Part::Classical);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), INVALID_SIGNATURE);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn an_identity_doc_with_a_broken_post_quantum_signature_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.identity_doc = identity_doc_with_broken(&served.identity_doc, Part::PostQuantum);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), INVALID_SIGNATURE);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn an_identity_doc_whose_content_changed_after_signing_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    let mut signed = Signed::<IdentityDoc>::decode(&served.identity_doc).unwrap();
    signed.fields.network_ids = vec![NetworkId::new(b"added later".to_vec()).unwrap()];
    served.identity_doc = signed.encode().unwrap();
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), INVALID_SIGNATURE);
}

#[tokio::test]
async fn the_identity_doc_of_another_account_is_refused() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let mut served = alice.served();
    served.identity_doc = bob.served().identity_doc;
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), WRONG_ACCOUNT);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn an_identity_doc_with_another_pq_key_than_the_pinned_one_is_refused() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let bobs_pq_key = bob.identity_pq();
    let pins = PeerPins {
        identity_pq: Some(&bobs_pq_key),
        ..PeerPins::default()
    };
    let outcome = alice
        .served()
        .resolve_with(&alice.account_id(), 1, &pins)
        .await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerRecord(RecordError::PinnedKeyChanged))
    );
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn an_identity_doc_with_a_trailing_byte_is_not_canonical() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.identity_doc.push(0);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert!(matches!(
        outcome.error(),
        Some(SdkError::PeerRecord(RecordError::Encoding(_)))
    ));
}

#[tokio::test]
async fn an_identity_doc_over_the_size_cap_is_refused_before_it_is_read() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.identity_doc = vec![0; 64 * 1024 + 1];
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert!(matches!(
        outcome.error(),
        Some(SdkError::PeerRecord(RecordError::Encoding(_)))
    ));
}

// DeviceList

#[tokio::test]
async fn a_device_list_with_a_broken_classical_signature_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.device_list = device_list_with_broken(&served.device_list, Part::Classical);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), INVALID_SIGNATURE);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn a_device_list_with_a_broken_post_quantum_signature_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.device_list = device_list_with_broken(&served.device_list, Part::PostQuantum);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), INVALID_SIGNATURE);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn a_device_list_whose_version_changed_after_signing_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    let mut signed = Signed::<DeviceList>::decode(&served.device_list).unwrap();
    signed.fields.version += 1;
    served.device_list = signed.encode().unwrap();
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), INVALID_SIGNATURE);
}

#[tokio::test]
async fn the_device_list_of_another_account_is_refused() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let mut served = alice.served();
    served.device_list = bob.served().device_list;
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), WRONG_ACCOUNT);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn a_device_list_that_names_alice_but_is_signed_by_mallory_is_refused() {
    let (alice, mallory) = (Person::new(ALICE_SEED), Person::new(MALLORY_SEED));
    let mut served = alice.served();
    let mut signed = Signed::<DeviceList>::decode(&mallory.served().device_list).unwrap();
    signed.fields.account_id = *alice.account_id().as_bytes();
    served.device_list = signed.encode().unwrap();
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), INVALID_SIGNATURE);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn a_device_list_with_a_trailing_byte_is_not_canonical() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.device_list.push(0);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert!(matches!(
        outcome.error(),
        Some(SdkError::PeerRecord(RecordError::Encoding(_)))
    ));
}

#[tokio::test]
async fn a_device_the_list_does_not_name_is_not_resolved() {
    let alice = Person::new(ALICE_SEED);
    let outcome = alice.served().resolve(&alice.account_id(), 2).await;
    assert_eq!(outcome.error(), NOT_ACTIVE);
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn a_revoked_device_is_not_resolved_even_with_its_old_bundle() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    let second = DeviceAuthKey::generate_for_tests().unwrap();
    let mut devices = alice.two_devices(&second);
    devices
        .revoke(&alice.device_key.public_key().unwrap())
        .unwrap();
    served.device_list = alice.device_list(2, &devices);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), NOT_ACTIVE);
    assert!(!outcome.asked_for_the_bundle());
}

// DeviceBundle

#[tokio::test]
async fn a_bundle_with_a_broken_device_signature_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.bundle.signature[0] ^= 1;
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_SIGNATURE);
}

#[tokio::test]
async fn a_bundle_signed_by_another_device_key_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    let mallory = DeviceAuthKey::generate_for_tests().unwrap();
    served.bundle = re_signed(served.bundle, &mallory);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_SIGNATURE);
}

#[tokio::test]
async fn a_bundle_with_a_broken_signed_prekey_signature_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.bundle.signed_prekey.signature[0] ^= 1;
    served.bundle = re_signed(served.bundle, &alice.device_key);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_SIGNATURE);
}

#[tokio::test]
async fn a_bundle_with_a_broken_kyber_prekey_signature_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.bundle.kyber_prekey.signature[0] ^= 1;
    served.bundle = re_signed(served.bundle, &alice.device_key);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_SIGNATURE);
}

#[tokio::test]
async fn a_bundle_whose_content_changed_after_signing_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.bundle.registration_id ^= 1;
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_SIGNATURE);
}

#[tokio::test]
async fn the_bundle_of_another_account_is_refused() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let mut served = alice.served();
    served.bundle = bob.served().bundle;
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_ACCOUNT);
}

#[tokio::test]
async fn a_bundle_that_names_another_account_under_a_valid_signature_is_refused() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let mut served = alice.served();
    served.bundle.account_id = *bob.account_id().as_bytes();
    served.bundle = re_signed(served.bundle, &alice.device_key);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_ACCOUNT);
}

#[tokio::test]
async fn a_bundle_with_another_identity_key_than_the_account_is_refused() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let mut served = alice.served();
    served.bundle.identity_public_key = bob.served().bundle.identity_public_key;
    served.bundle = re_signed(served.bundle, &alice.device_key);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), BUNDLE_ACCOUNT);
}

#[tokio::test]
async fn the_bundle_of_another_device_than_asked_for_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let second = DeviceAuthKey::generate_for_tests().unwrap();
    let mut served = alice.served();
    served.device_list = alice.device_list(2, &alice.two_devices(&second));
    served.bundle = alice.bundle_of(2, &second);
    // Both devices are listed; the node answers the request for device 1 with
    // the bundle of device 2.
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), NOT_ACTIVE);
}

#[tokio::test]
async fn the_bundle_of_a_second_listed_device_resolves_for_that_device() {
    let alice = Person::new(ALICE_SEED);
    let second = DeviceAuthKey::generate_for_tests().unwrap();
    let mut served = alice.served();
    served.device_list = alice.device_list(2, &alice.two_devices(&second));
    served.bundle = alice.bundle_of(2, &second);
    let peer = served.resolve(&alice.account_id(), 2).await.result.unwrap();
    assert_eq!(peer.device().device_id(), device(2));
    assert_eq!(*peer.device().key(), second.public_key().unwrap());
}

#[tokio::test]
async fn a_bundle_under_a_device_key_the_list_does_not_make_active_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mallory = DeviceAuthKey::generate_for_tests().unwrap();
    let mut served = alice.served();
    served.bundle.device_auth_public_key = mallory.public_key().unwrap().serialize();
    served.bundle = re_signed(served.bundle, &mallory);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), NOT_ACTIVE);
}

#[tokio::test]
async fn the_bundle_of_the_revoked_holder_of_a_reused_id_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    let new_holder = DeviceAuthKey::generate_for_tests().unwrap();
    let mut devices = pigeon_crypto::identity_records::device_list::DeviceSet::new();
    devices
        .add(device(1), alice.device_key.public_key().unwrap())
        .unwrap();
    devices
        .revoke(&alice.device_key.public_key().unwrap())
        .unwrap();
    devices
        .add(device(1), new_holder.public_key().unwrap())
        .unwrap();
    served.device_list = alice.device_list(2, &devices);
    // The old bundle is still signed by the old holder.
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(outcome.error(), NOT_ACTIVE);
}

#[tokio::test]
async fn a_bundle_that_breaks_a_structural_rule_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.bundle.device_id = 0;
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert!(matches!(
        outcome.error(),
        Some(SdkError::PeerBundle(DirectoryError::Encoding(_)))
    ));
}

#[tokio::test]
async fn a_signed_prekey_that_is_not_a_canonical_key_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.bundle.signed_prekey.public_key = [0; 33];
    served.bundle = re_signed(served.bundle, &alice.device_key);
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerBundle(DirectoryError::InvalidKey))
    );
}

// One-time prekey

#[tokio::test]
async fn a_one_time_prekey_that_is_not_a_canonical_key_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.one_time_prekey = Some(OneTimePrekey {
        id: 7,
        public_key: [0; 33],
    });
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerBundle(DirectoryError::InvalidKey))
    );
}

#[tokio::test]
async fn a_one_time_prekey_id_outside_the_24_bit_range_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    let good = served.one_time_prekey.unwrap();
    served.one_time_prekey = Some(OneTimePrekey {
        id: 0,
        public_key: good.public_key,
    });
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerBundle(DirectoryError::InvalidKey))
    );
}

#[tokio::test]
async fn a_one_time_prekey_id_just_above_the_24_bit_maximum_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    let good = served.one_time_prekey.unwrap();
    served.one_time_prekey = Some(OneTimePrekey {
        id: MAX_PREKEY_ID + 1,
        public_key: good.public_key,
    });
    let outcome = served.resolve(&alice.account_id(), 1).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerBundle(DirectoryError::InvalidKey))
    );
}
