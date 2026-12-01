// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures shared by the unit tests of `device_bundle`, `prekey_batch` and
//! `identity_records::device_join` (compiled only under `cfg(test)`): real
//! accounts from test seeds, real device keys, real signed `DeviceList`s. No
//! doubles.

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use pigeon_proto::directory::OneTimePrekey;
use pigeon_proto::identity_records::{DeviceList, RecordSignature, Signed};

use crate::account::IdentityPqKeyHash;
use crate::account::claim::ClaimedPqKeyHash;
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use crate::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use crate::error::CryptoError;
use crate::identity::IdentityPrivateKey;
use crate::identity_pq::IdentityPqKey;
use crate::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use crate::identity_records::{AccountKeys, RecordSigner};
use crate::prekey_batch::generate_one_time_prekeys;
use crate::prekeys::{PrivatePrekeys, PublicBundle, generate_static_prekeys_with_registration_id};
use crate::registration_id::RegistrationId;
use crate::seed::Seed;
use crate::session::Session;
use crate::session::binding::{BindingError, SessionBinding};
use crate::session::first_message::{
    BoundFirstMessage, HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage,
};
use crate::session::peer::SessionPeer;
use crate::session::seen_base_key::{SeenBaseKey, SeenBaseKeys};

/// The same signed `DeviceList` with one bit of its `XEdDSA` signature
/// flipped.
pub(crate) fn corrupt_classical(bytes: &[u8]) -> Vec<u8> {
    let signed = Signed::<DeviceList>::decode(bytes).expect("decodes");
    let mut classical = *signed.signature.classical();
    classical[0] ^= 1;
    let post_quantum = Box::new(*signed.signature.post_quantum());
    let corrupted = Signed {
        fields: signed.fields,
        signature: RecordSignature::new(classical, post_quantum),
    };
    corrupted.encode().expect("encodes")
}

/// The same signed `DeviceList` with one bit of its ML-DSA-87 signature
/// flipped.
pub(crate) fn corrupt_post_quantum(bytes: &[u8]) -> Vec<u8> {
    let signed = Signed::<DeviceList>::decode(bytes).expect("decodes");
    let mut post_quantum = Box::new(*signed.signature.post_quantum());
    post_quantum[0] ^= 1;
    let corrupted = Signed {
        fields: signed.fields,
        signature: RecordSignature::new(*signed.signature.classical(), post_quantum),
    };
    corrupted.encode().expect("encodes")
}

/// ADR 0001 section 2.4 vector 1 seed. A test string, not an account.
pub(crate) const SEED_V1: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
/// ADR 0001 section 2.4 vector 2 seed.
pub(crate) const SEED_V2: &[u8; 64] =
    b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// A seen-base-key port over a list the test fills with what a caller
/// committed, as the sdk's store answers after its commits. It counts the
/// questions it is asked.
#[derive(Default)]
pub(crate) struct SeenSet {
    committed: RefCell<Vec<SeenBaseKey>>,
    asks: Cell<usize>,
}

impl SeenSet {
    /// What a commit of `key` leaves behind.
    pub(crate) fn commit(&self, key: SeenBaseKey) {
        self.committed.borrow_mut().push(key);
    }

    /// How many lookups this port answered.
    pub(crate) fn asks(&self) -> usize {
        self.asks.get()
    }
}

impl SeenBaseKeys for SeenSet {
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        self.asks.set(self.asks.get() + 1);
        Ok(self.committed.borrow().contains(base_key))
    }
}

/// The private keys of a test account.
pub(crate) struct TestAccount {
    pub(crate) identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl TestAccount {
    pub(crate) fn of(seed: &[u8; 64]) -> Self {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        Self {
            identity: seed.identity().expect("identity"),
            identity_pq: seed.identity_pq().expect("pq identity"),
        }
    }

    pub(crate) fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).expect("signer")
    }

    pub(crate) fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    /// A signed `DeviceList` of `version` with `devices`.
    pub(crate) fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signer()
            .device_list(version, devices, &[])
            .expect("signed device list")
    }

    /// The active holder of `device_id` in a fresh verified list of `devices`.
    pub(crate) fn active_device(&self, devices: &DeviceSet, device_id: u8) -> RemoteDevice {
        let list = VerifiedDeviceList::verify(&self.device_list(1, devices), &self.keys(), None)
            .expect("verifies");
        list.active_device(device(device_id)).expect("active")
    }
}

pub(crate) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

pub(crate) fn public(key: &DeviceAuthKey) -> DeviceAuthPublicKey {
    key.public_key().expect("public key")
}

/// A set with `keys` added under their ids, in order.
pub(crate) fn set_of(keys: &[(u8, &DeviceAuthKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (id, key) in keys {
        set.add(device(*id), public(key)).expect("added");
    }
    set
}

/// One device of a test account as a contact knows it: a test account, a
/// random device authentication key and the `RemoteDevice` a contact gets
/// from verifying the signed `DeviceList` that lists it. It builds the two
/// device-bound ends of a session (decision S2, ADR 0011 section 2.6) from
/// real keys and real signatures.
pub(crate) struct DevicePeer {
    pub(crate) account: TestAccount,
    device_key: DeviceAuthKey,
    keys: AccountKeys,
    contact: RemoteDevice,
    /// The account's own held `DeviceList`, which a sending device is checked
    /// against before it signs a binding (ADR 0011 section 2.6, I2).
    list: VerifiedDeviceList,
    /// The base keys this device committed as a receiver.
    seen_base_keys: SeenSet,
}

impl DevicePeer {
    /// The account of `seed` with one device, `device_id`.
    pub(crate) fn of(seed: &[u8; 64], device_id: u8) -> Self {
        let account = TestAccount::of(seed);
        let device_key = DeviceAuthKey::generate_for_tests().expect("random");
        let devices = set_of(&[(device_id, &device_key)]);
        let keys = account.keys();
        let list = VerifiedDeviceList::verify(&account.device_list(1, &devices), &keys, None)
            .expect("verifies");
        let contact = list.active_device(device(device_id)).expect("active");
        Self {
            account,
            device_key,
            keys,
            contact,
            list,
            seen_base_keys: SeenSet::default(),
        }
    }

    /// The bundle `public` signed by this device and verified, as a sender
    /// that fetched it holds it.
    fn verified_bundle(&self, public: &PublicBundle) -> VerifiedDeviceBundle {
        let wire =
            sign_device_bundle(&self.device_key, &self.keys, 1, public).expect("signed bundle");
        VerifiedDeviceBundle::verify(&wire, &self.keys, &self.contact).expect("verifies")
    }

    /// This device starts a session with `responder`, whose static bundle is
    /// `public` and whose node handed out `one_time_prekey`.
    pub(crate) fn initiate_to(
        &self,
        registration_id: RegistrationId,
        responder: &Self,
        public: &PublicBundle,
        one_time_prekey: Option<&OneTimePrekey>,
        clock: Arc<dyn Clock>,
    ) -> Session {
        Session::initiate_to_device_with_registration_id(
            &self.account.identity,
            &self.keys,
            self.contact.device_id(),
            registration_id,
            &responder.contact,
            &responder.verified_bundle(public),
            one_time_prekey,
            clock,
        )
        .expect("initiate")
    }

    /// The first message of `session`, which this device started: the CB1
    /// binding followed by `payload`, the shape of core's frame without the
    /// records. A plain `Session::encrypt` refuses a session-starting state.
    pub(crate) fn seal_first(&self, session: &mut Session, payload: &[u8]) -> Vec<u8> {
        let pending = session
            .session_binding(&self.device_key, &self.list)
            .expect("binding for a session-starting state");
        let mut frame = pending.binding().as_bytes().to_vec();
        frame.extend_from_slice(payload);
        pending.seal(&frame).expect("seal")
    }

    /// This device, holding `prekeys` and `held` sessions, opens a
    /// session-starting message from `initiator` and binds it. The plaintext
    /// of the result starts with the 64 binding bytes.
    pub(crate) fn open_first(
        &self,
        initiator: &Self,
        prekeys: &PrivatePrekeys,
        held: &Vec<Session>,
        ciphertext: &[u8],
        clock: Arc<dyn Clock>,
    ) -> Result<BoundFirstMessage, BindingError> {
        let unbound = UnboundFirstMessage::open(
            ReceiverDevice::new(
                &self.account.identity,
                &self.keys,
                public(&self.device_key),
                prekeys,
                &self.seen_base_keys,
            )?,
            &ProvisionalSender::held(
                &initiator.contact,
                initiator.keys.identity_public_key(),
                &initiator.claim(),
            )?,
            held as &dyn HeldSessions,
            ciphertext,
            clock,
        )?;
        let binding = SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64])?;
        unbound.bind(&initiator.peer(), &binding)
    }

    /// This device with its account's classical key, as a verified peer.
    pub(crate) fn peer(&self) -> SessionPeer {
        SessionPeer::new(&self.keys, &self.contact).expect("same account")
    }

    /// The `pq_key_hash` claim an honest envelope of this account carries.
    pub(crate) fn claim(&self) -> ClaimedPqKeyHash {
        ClaimedPqKeyHash::from_bytes(
            *IdentityPqKeyHash::of(self.keys.identity_pq_public_key()).as_bytes(),
        )
    }

    /// The verified keys of this device's account.
    pub(crate) const fn keys(&self) -> &AccountKeys {
        &self.keys
    }
}

/// What a device publishes for a sender: its static bundle and the one
/// one-time prekey the node hands out with it.
pub(crate) struct Offer {
    pub(crate) public: PublicBundle,
    pub(crate) one_time: OneTimePrekey,
}

/// The offer of a device and its private prekeys, which hold the offered
/// one-time prekey and `extra` more.
pub(crate) fn offer_holding(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    registration_id: RegistrationId,
    clock: &dyn Clock,
    extra: usize,
) -> (Offer, PrivatePrekeys) {
    let (public, mut private) =
        generate_static_prekeys_with_registration_id(identity, device_id, registration_id, clock)
            .expect("prekeys");
    let (offered, secrets) = generate_one_time_prekeys(1, &|_| false).expect("offered prekey");
    private.add_one_time_prekeys(secrets).expect("merged");
    let held = private.one_time_prekey_ids();
    let (_, more) = generate_one_time_prekeys(extra, &|id| held.contains(&id)).expect("batch");
    private.add_one_time_prekeys(more).expect("merged");
    let one_time = *offered.first().expect("one prekey");
    (Offer { public, one_time }, private)
}
