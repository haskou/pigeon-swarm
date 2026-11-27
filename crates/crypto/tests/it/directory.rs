// SPDX-License-Identifier: AGPL-3.0-only
//! The directory path of ADR 0014 through the public API: a
//! device publishes a signed bundle and a batch of one-time prekeys, a node
//! verifies both against its join of the `DeviceList`s, and a sender starts a
//! PQXDH session from the verified bundle, with a one-time prekey or without
//! one. Real libsignal, `XEdDSA` and ML-DSA-87 keys; no doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use pigeon_crypto::error::{CryptoError, DirectoryError, RecordError};
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_join::{AcceptOutcome, DeviceListJoin};
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::prekey_batch::{
    PrekeyBatchContent, VerifiedPrekeyBatch, generate_one_time_prekeys, sign_prekey_batch,
};
use pigeon_crypto::prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::binding::BindingError;
use pigeon_proto::directory::{DeviceBundle, OneTimePrekey, PrekeyBatch};
use support::{SEED_V1, SEED_V2, clock, open_first_with, payload_of, seal_first_with};

/// The node's libp2p peer id bytes (any 1 to 255 bytes; the batch binds them).
const NODE_PEER_ID: &[u8] = b"\x00\x24\x08\x01\x12\x20pigeon-node-for-the-directory-test";

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

/// An account with one device, id 1.
struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
    device_key: DeviceAuthKey,
}

impl Account {
    fn of(seed: &[u8; 64]) -> Self {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        Self {
            identity: seed.identity().expect("identity"),
            identity_pq: seed.identity_pq().expect("pq identity"),
            device_key: DeviceAuthKey::generate_for_tests().expect("random"),
        }
    }

    fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).expect("signer")
    }

    fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    fn devices(&self) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices
            .add(device(1), self.device_key.public_key().expect("public"))
            .expect("added");
        devices
    }

    fn device_list(&self) -> Vec<u8> {
        self.signer()
            .device_list(1, &self.devices(), &[])
            .expect("signed")
    }

    /// The account's own held `DeviceList`, which a sending device is checked
    /// against before it signs a binding (ADR 0011 section 2.6, I2).
    fn own_list(&self) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(&self.device_list(), &self.keys(), None).expect("verifies")
    }

    /// The account's device 1 as a contact sees it.
    fn as_contact(&self) -> RemoteDevice {
        self.own_list().active_device(device(1)).expect("active")
    }

    /// This device seals the first message of `session`, with the CB1 binding.
    fn seal_first(&self, session: &mut Session, payload: &[u8]) -> Vec<u8> {
        seal_first_with(session, &self.device_key, &self.own_list(), payload)
    }

    /// This device opens a session-starting message from `initiator`, holding
    /// `held` sessions and `prekeys`, and binds it.
    fn open_first(
        &self,
        initiator: &Self,
        prekeys: &PrivatePrekeys,
        ciphertext: &[u8],
    ) -> Result<pigeon_crypto::session::first_message::BoundFirstMessage, BindingError> {
        open_first_with(
            &self.identity,
            &self.keys(),
            self.device_key.public_key().expect("public"),
            prekeys,
            &initiator.keys(),
            &initiator.as_contact(),
            &Vec::new(),
            ciphertext,
        )
    }
}

/// What Bob's device publishes, and what it keeps.
struct Published {
    bundle: DeviceBundle,
    batch: PrekeyBatch,
    private: PrivatePrekeys,
}

fn publish(bob: &Account, one_time_count: usize, keep_one_time: bool) -> Published {
    let (static_bundle, mut private) = generate_static_prekeys_with_registration_id(
        &bob.identity,
        device(1),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("prekeys");
    let (one_time, private_one_time) =
        generate_one_time_prekeys(one_time_count, &|_| false).expect("one-time");
    if keep_one_time {
        private
            .add_one_time_prekeys(private_one_time)
            .expect("merged");
    }
    let bundle =
        sign_device_bundle(&bob.device_key, &bob.keys(), 1, &static_bundle).expect("bundle");
    let account_id = *bob.keys().account_id();
    let batch = sign_prekey_batch(
        &bob.device_key,
        NODE_PEER_ID,
        PrekeyBatchContent {
            account_id: &account_id,
            device_id: device(1),
            sequence: 1,
            one_time_prekeys: one_time,
        },
    )
    .expect("batch");
    Published {
        bundle,
        batch,
        private,
    }
}

/// The join of a list the node accepted; a refused list fails the test.
fn accepted(outcome: Result<AcceptOutcome, RecordError>) -> DeviceListJoin {
    match outcome {
        Ok(AcceptOutcome::Accepted(join)) => join,
        other => panic!("the list is accepted, got {other:?}"),
    }
}

/// The node: decodes both messages from their bytes and verifies them
/// against its join of Bob's `DeviceList`; returns the one-time prekeys it
/// would store.
fn node_accepts(bob: &Account, published: &Published) -> Vec<OneTimePrekey> {
    let join = accepted(DeviceListJoin::accept(
        &bob.device_list(),
        &bob.keys(),
        None,
    ));
    let writer = join.active_device(device(1)).expect("active writer");
    let bundle = DeviceBundle::decode(&published.bundle.encode().expect("encodes")).expect("ok");
    VerifiedDeviceBundle::verify(&bundle, &bob.keys(), &writer).expect("bundle verifies");
    let batch = PrekeyBatch::decode(&published.batch.encode().expect("encodes")).expect("ok");
    let verified = VerifiedPrekeyBatch::verify_signature(&batch, NODE_PEER_ID, &writer)
        .expect("batch signature")
        .check_key_forms()
        .expect("batch keys");
    verified.one_time_prekeys().to_vec()
}

/// Alice fetched Bob's bundle (and maybe one one-time prekey) and starts a
/// session; Bob answers; both directions decrypt.
fn session_round_trip(
    alice: &Account,
    bob: &Account,
    published: &Published,
    bundle: &VerifiedDeviceBundle,
    one_time: Option<&OneTimePrekey>,
) {
    let mut alice_session = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        &alice.keys(),
        device(1),
        RegistrationId::generate(),
        &bob.as_contact(),
        bundle,
        one_time,
        clock(),
    )
    .expect("initiate");
    let first = alice.seal_first(&mut alice_session, b"hello bob");
    let bound = bob
        .open_first(alice, &published.private, &first)
        .expect("opens and binds");
    assert_eq!(payload_of(&bound), b"hello bob");
    let mut bob_session = bound.session;
    let reply = bob_session.encrypt(b"hello alice").expect("encrypt");
    assert_eq!(
        &*alice_session.decrypt(&reply).expect("decrypts"),
        b"hello alice"
    );
}

/// Alice's side: verify the fetched bundle for Bob's active device.
fn fetched(bob: &Account, bundle: &DeviceBundle) -> VerifiedDeviceBundle {
    VerifiedDeviceBundle::verify(bundle, &bob.keys(), &bob.as_contact()).expect("verifies")
}

#[test]
fn a_session_starts_from_a_verified_bundle_with_a_one_time_prekey() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let published = publish(&bob, 5, true);
    let stored = node_accepts(&bob, &published);
    assert_eq!(stored.len(), 5);
    let bundle = fetched(&bob, &published.bundle);
    let one_time = stored.get(2);
    assert!(
        bundle
            .public_bundle(one_time)
            .expect("assembled")
            .has_one_time_prekey()
    );
    session_round_trip(&alice, &bob, &published, &bundle, one_time);
}

#[test]
fn a_session_starts_from_a_verified_bundle_without_a_one_time_prekey() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    // An empty pool: the node serves the bundle alone (ADR 0014 section 2.7).
    let published = publish(&bob, 0, true);
    assert_eq!(node_accepts(&bob, &published), Vec::new());
    let bundle = fetched(&bob, &published.bundle);
    assert!(
        !bundle
            .public_bundle(None)
            .expect("assembled")
            .has_one_time_prekey()
    );
    session_round_trip(&alice, &bob, &published, &bundle, None);
}

#[test]
fn the_first_message_uses_the_one_time_prekey_it_names() {
    // Control for the test above: when Bob does not hold the one-time prekey
    // the node handed out, the first message cannot be decrypted (ADR 0014
    // section 1, last libsignal fact), so the key was really used.
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let published = publish(&bob, 1, false);
    let stored = node_accepts(&bob, &published);
    let bundle = fetched(&bob, &published.bundle);
    let mut alice_session = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        &alice.keys(),
        device(1),
        RegistrationId::generate(),
        &bob.as_contact(),
        &bundle,
        stored.first(),
        clock(),
    )
    .expect("initiate");
    let first = alice.seal_first(&mut alice_session, b"hello bob");
    assert_eq!(
        bob.open_first(&alice, &published.private, &first).err(),
        Some(BindingError::Crypto(CryptoError::DecryptionFailed))
    );
}

#[test]
fn a_bundle_verified_for_one_holder_of_an_id_is_refused_for_the_next_holder() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let published = publish(&bob, 0, true);
    let bundle = fetched(&bob, &published.bundle);
    // Bob revokes device 1 and links a new key under the same id.
    let new_key = DeviceAuthKey::generate_for_tests().expect("random");
    let mut devices = bob.devices();
    devices
        .revoke(&bob.device_key.public_key().expect("public"))
        .expect("revoked");
    devices
        .add(device(1), new_key.public_key().expect("public"))
        .expect("id reused");
    let list = bob.signer().device_list(2, &devices, &[]).expect("signed");
    let new_holder = VerifiedDeviceList::verify(&list, &bob.keys(), None)
        .expect("verifies")
        .active_device(device(1))
        .expect("active");
    assert_eq!(
        Session::initiate_to_device_with_registration_id(
            &alice.identity,
            &alice.keys(),
            device(1),
            RegistrationId::generate(),
            &new_holder,
            &bundle,
            None,
            clock()
        )
        .err(),
        Some(CryptoError::InvalidBundle)
    );
    // And the old bundle no longer verifies for the new holder.
    assert_eq!(
        VerifiedDeviceBundle::verify(&published.bundle, &bob.keys(), &new_holder).err(),
        Some(DirectoryError::DeviceNotActive)
    );
}

#[test]
fn the_node_join_refuses_a_list_that_brings_back_a_revoked_writer() {
    let bob = Account::of(SEED_V2);
    let published = publish(&bob, 2, true);
    let first = accepted(DeviceListJoin::accept(
        &bob.device_list(),
        &bob.keys(),
        None,
    ));
    let mut revoked = bob.devices();
    revoked
        .revoke(&bob.device_key.public_key().expect("public"))
        .expect("revoked");
    let v2 = bob.signer().device_list(2, &revoked, &[]).expect("signed");
    let join = accepted(DeviceListJoin::accept(&v2, &bob.keys(), Some(&first)));
    // The stored state survives a restart of the node.
    let join = DeviceListJoin::from_bytes(&join.to_bytes(), bob.keys().account_id()).expect("ok");
    assert_eq!(join.active_device(device(1)), None, "no writer for id 1");
    let stale_owner = bob
        .signer()
        .device_list(3, &bob.devices(), &[])
        .expect("signed");
    assert_eq!(
        DeviceListJoin::accept(&stale_owner, &bob.keys(), Some(&join)),
        Ok(AcceptOutcome::Conflict)
    );
    // The revoked key's bundle has no writer to be verified against.
    let old_writer = first.active_device(device(1)).expect("was active");
    assert!(VerifiedDeviceBundle::verify(&published.bundle, &bob.keys(), &old_writer).is_ok());
    assert_eq!(
        join.no_longer_active(&first),
        vec![(device(1), bob.device_key.public_key().expect("public"))]
    );
}
