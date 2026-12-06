// SPDX-License-Identifier: AGPL-3.0-only
//! Real parties for the unit tests of the CB1 binding and the first-message
//! open: real seeds, device keys, signed device lists, signed
//! bundles and libsignal sessions; no doubles. The integration counterpart is
//! `tests/support/mod.rs`.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libsignal_protocol::{KyberPreKeyStore as _, SessionStore};
use pigeon_proto::directory::OneTimePrekey;

use super::binding::{BindingError, SessionBinding};
use super::first_message::{
    BoundFirstMessage, HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage,
};
use super::peer::SessionPeer;
use super::*;
use crate::account::claim::ClaimedPqKeyHash;
use crate::account::{AccountId, IdentityPqKeyHash};
use crate::address::protocol_address;
use crate::clock::tests::clock_at_millis;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthKey;
use crate::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_pq::IdentityPqKey;
use crate::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use crate::identity_records::{AccountKeys, RecordSigner};
use crate::prekey_batch::generate_one_time_prekeys;
use crate::prekeys::{PrivatePrekeys, PublicBundle, generate_static_prekeys_with_registration_id};
use crate::registration_id::RegistrationId;
use crate::seed::Seed;
use crate::test_directory::SeenSet;

/// A clock the test moves (the injected `now` of the stale-start boundary).
pub(super) struct MovableClock(AtomicU64);

impl MovableClock {
    pub(super) fn at_millis(millis: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(millis)))
    }

    pub(super) fn set_millis(&self, millis: u64) {
        self.0.store(millis, Ordering::SeqCst);
    }
}

impl Clock for MovableClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

/// The clock of most tests: a fixed instant in 2023.
pub(super) fn clock() -> Arc<dyn Clock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

pub(super) const SEED_A: &[u8; 64] =
    b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(super) const SEED_B: &[u8; 64] =
    b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub(super) const SEED_C: &[u8; 64] =
    b"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// One device of an account: its keys and the `RemoteDevice` a contact gets by
/// verifying the `DeviceList` the account signed.
pub(crate) struct Party {
    pub(crate) identity: IdentityPrivateKey,
    pub(super) device_key: DeviceAuthKey,
    pub(super) device_id: DeviceId,
    pub(crate) keys: AccountKeys,
    pub(super) list: VerifiedDeviceList,
    pub(crate) contact: RemoteDevice,
    /// The base keys this party committed as a receiver; empty until a test
    /// commits one.
    pub(super) seen: SeenSet,
}

/// What a party publishes and keeps: the verified bundle, the one-time prekey
/// the node hands out and the private halves.
pub(super) struct Published {
    pub(super) bundle: VerifiedDeviceBundle,
    pub(super) one_time: Option<OneTimePrekey>,
    pub(super) private: PrivatePrekeys,
}

impl Party {
    /// Device `device_id` of the account of `seed`, under a fresh device key.
    /// Two parties of one seed and id are two holders of the same id.
    pub(crate) fn of(seed: &[u8; 64], device_id: u8) -> Self {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        let identity = seed.identity().expect("identity");
        let identity_pq = seed.identity_pq().expect("pq identity");
        let device_key = DeviceAuthKey::generate_for_tests().expect("random");
        let device_id = DeviceId::new(device_id).expect("valid device id");
        let devices = Self::devices(device_id, &device_key);
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(1, &devices, &[]).expect("signed list");
        let keys = signer.keys().clone();
        Self::from_signed_list(identity, device_key, device_id, keys, &bytes)
    }

    /// Device `device_id` of the account that shares the classical identity
    /// key of `seed` and has the PQ key of `pq_seed`: another account with the
    /// same classical key (the conflicting signer's mode (b), ADR 0012 section
    /// 2.8). No product path mints one; a seed holder can.
    pub(crate) fn sharing_the_classical_key_of(
        seed: &[u8; 64],
        pq_seed: &[u8; 64],
        device_id: u8,
    ) -> Self {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        let identity = seed.identity().expect("identity");
        let foreign_pq: IdentityPqKey = Seed::from_provisioning(pq_seed)
            .expect("canonical test seed")
            .identity_pq()
            .expect("pq identity");
        let device_key = DeviceAuthKey::generate_for_tests().expect("random");
        let device_id = DeviceId::new(device_id).expect("valid device id");
        let devices = Self::devices(device_id, &device_key);
        let doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
            &identity,
            &foreign_pq,
            1,
            Vec::new(),
        )
        .expect("signed doc");
        let public = identity.public_key().expect("public key");
        let account = AccountId::of(
            &public,
            &IdentityPqKeyHash::of(&foreign_pq.public_key().expect("pq public")),
        );
        let keys = crate::identity_records::identity_doc::VerifiedIdentityDoc::verify(
            &doc, &account, None, None,
        )
        .expect("a self-consistent doc")
        .keys()
        .clone();
        let bytes = RecordSigner::shared_classical_key_device_list_for_tests(
            &identity,
            &foreign_pq,
            1,
            &devices,
        )
        .expect("signed list");
        Self::from_signed_list(identity, device_key, device_id, keys, &bytes)
    }

    /// The device set with one device.
    fn devices(device_id: DeviceId, device_key: &DeviceAuthKey) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices
            .add(device_id, device_key.public_key().expect("public key"))
            .expect("free id");
        devices
    }

    /// The party of a signed `DeviceList` of the account of `keys`.
    fn from_signed_list(
        identity: IdentityPrivateKey,
        device_key: DeviceAuthKey,
        device_id: DeviceId,
        keys: AccountKeys,
        bytes: &[u8],
    ) -> Self {
        let list = VerifiedDeviceList::verify(bytes, &keys, None).expect("verifies");
        let contact = list.active_device(device_id).expect("active");
        Self {
            identity,
            device_key,
            device_id,
            keys,
            list,
            contact,
            seen: SeenSet::default(),
        }
    }

    /// This device with its account's verified identity key.
    pub(crate) fn peer(&self) -> SessionPeer {
        SessionPeer::new(&self.keys, &self.contact).expect("same account")
    }

    /// The classical identity key of the account.
    pub(crate) fn public(&self) -> IdentityPublicKey {
        *self.keys.identity_public_key()
    }

    /// The `pq_key_hash` claim an honest envelope of this account carries.
    pub(crate) fn claim(&self) -> ClaimedPqKeyHash {
        ClaimedPqKeyHash::from_bytes(
            *IdentityPqKeyHash::of(self.keys.identity_pq_public_key()).as_bytes(),
        )
    }

    /// The provisional sender an envelope of this device names when the
    /// receiver holds it as the holder of its id.
    pub(super) fn held_sender(&self) -> ProvisionalSender {
        ProvisionalSender::held(&self.contact, &self.public(), &self.claim()).expect("own claim")
    }

    /// The provisional sender an envelope of this device names when the
    /// receiver holds no list of it.
    pub(super) fn unknown_sender(&self) -> ProvisionalSender {
        ProvisionalSender::unknown(&self.public(), &self.claim(), self.device_id)
    }

    /// Fresh static prekeys and one one-time prekey, signed into a bundle that a
    /// contact verifies for this device.
    pub(super) fn publish(&self) -> Published {
        let (public, mut private) = generate_static_prekeys_with_registration_id(
            &self.identity,
            self.device_id,
            RegistrationId::generate(),
            clock().as_ref(),
        )
        .expect("prekeys");
        let (offered, secrets) = generate_one_time_prekeys(1, &|_| false).expect("one-time");
        private.add_one_time_prekeys(secrets).expect("merged");
        let wire =
            sign_device_bundle(&self.device_key, &self.keys, 1, &public).expect("signed bundle");
        let bundle =
            VerifiedDeviceBundle::verify(&wire, &self.keys, &self.contact).expect("verifies");
        Published {
            bundle,
            one_time: offered.first().copied(),
            private,
        }
    }

    /// This device starts a session with `responder` from its published bundle.
    pub(super) fn initiate(
        &self,
        responder: &Self,
        published: &Published,
        clock: Arc<dyn Clock>,
    ) -> Session {
        Session::initiate_to_device_with_registration_id(
            &self.identity,
            &self.keys,
            self.device_id,
            RegistrationId::generate(),
            &responder.contact,
            &published.bundle,
            published.one_time.as_ref(),
            clock,
        )
        .expect("initiate")
    }

    /// This device as the receiver of a first message, with the prekeys it
    /// holds and the base keys it committed.
    pub(super) fn receiver<'a>(&'a self, private: &'a PrivatePrekeys) -> ReceiverDevice<'a> {
        ReceiverDevice::new(
            &self.identity,
            &self.keys,
            self.device_key.public_key().expect("public key"),
            private,
            &self.seen,
        )
        .expect("own keys")
    }

    /// This device's session at the address of `initiator`'s device before any
    /// first message: the responder step alone. It holds no record and no
    /// Kyber prekey, as the copy that the open of a first message starts from.
    pub(super) fn accepted_from(&self, initiator: &Self, private: &PrivatePrekeys) -> Session {
        let peer = initiator.peer();
        Session::accept_at(
            &self.identity,
            private,
            protocol_address(self.keys.account_id(), self.device_id).expect("address"),
            peer.address().expect("address"),
            *peer.identity_key(),
            clock(),
        )
        .expect("accept")
    }

    /// The first message of `session` (started by this party): the 64-byte
    /// binding followed by `text`, the shape core's frame has in this test.
    pub(super) fn send_first(&self, session: &mut Session, text: &[u8]) -> Vec<u8> {
        self.send_first_with(session, |binding| binding.to_vec(), text)
    }

    /// As [`Party::send_first`], with the binding field replaced by
    /// `field(honest binding)`: a forged or altered binding inside a genuine
    /// session-starting message.
    pub(super) fn send_first_with(
        &self,
        session: &mut Session,
        field: impl FnOnce(&[u8; 64]) -> Vec<u8>,
        text: &[u8],
    ) -> Vec<u8> {
        let pending = session
            .session_binding(&self.device_key, &self.list)
            .expect("binding");
        let mut frame = field(pending.binding().as_bytes());
        frame.extend_from_slice(text);
        pending.seal(&frame).expect("seal")
    }
}

/// The text after the 64-byte binding field of an unbound first message.
pub(super) fn text_of(unbound: &UnboundFirstMessage<'_>) -> Vec<u8> {
    unbound.untrusted_plaintext()[64..].to_vec()
}

/// The binding field of an unbound first message.
pub(super) fn binding_of(unbound: &UnboundFirstMessage<'_>) -> SessionBinding {
    SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64]).expect("64 bytes")
}

/// What the receiver does with a first message from `sender` (the holder the
/// held list names) when the attached list agrees: open, read the binding, bind.
pub(super) fn receive_first(
    receiver: &Party,
    private: &PrivatePrekeys,
    sender: &Party,
    held: &Vec<Session>,
    ciphertext: &[u8],
) -> Result<BoundFirstMessage, BindingError> {
    let unbound = UnboundFirstMessage::open(
        receiver.receiver(private),
        &sender.held_sender(),
        held as &dyn HeldSessions,
        ciphertext,
        clock(),
    )?;
    let binding = binding_of(&unbound);
    unbound.bind(&sender.peer(), &binding)
}

/// The exported record of the session's remote device: to prove it unchanged.
pub(super) fn record_bytes(session: &Session) -> Vec<u8> {
    run_ready(session.sessions.load_session(&session.remote))
        .expect("ready")
        .expect("store works")
        .expect("a record")
        .serialize()
        .expect("serializes")
}

/// Bytes of a hex string; panics on malformed test data.
pub(super) fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even number of hex digits");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(digits, 16).expect("hex digit")
        })
        .collect()
}

/// The account-only libsignal address of the 32 id bytes `id`: the form the
/// unbound test sessions use, which no product constructor builds.
fn id_only_address(id: &[u8; 32], device: DeviceId) -> libsignal_protocol::ProtocolAddress {
    let mut name = String::with_capacity(2 * id.len());
    for byte in id {
        write!(name, "{byte:02x}").expect("writing to a string cannot fail");
    }
    libsignal_protocol::ProtocolAddress::new(name, device.to_libsignal().expect("device"))
}

/// Sessions of the unit tests that name the remote device by account and device id alone, as
/// libsignal does and no product constructor does. They are the controls that show what a refusal
/// protects: a session-starting message that left with no binding.
impl Session {
    /// The initiator steps with the account-only address of the 32 id bytes
    /// `remote_id` (an account or a linking temporary id). Not a product
    /// constructor: the session it returns is bound to no device key. The own
    /// account is `own_keys`'.
    pub(crate) fn initiate_unbound_for_test(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote_id: &[u8; 32],
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let remote_address = id_only_address(remote_id, remote.device_id());
        let local = protocol_address(own_keys.account_id(), own_device_id).expect("address");
        Self::initiate_at(own, registration_id, local, remote_address, remote, clock)
            .expect("initiate")
    }

    /// The responder steps with the account-only address of the sender, and
    /// the Kyber prekey in the session's plain libsignal store, which no
    /// product session holds: what the removed exemption opened a first
    /// message with. The own address is the account-only address of the 32
    /// id bytes `own_id` (an account or a linking temporary id).
    pub(crate) fn accept_unbound_for_test(
        own: &IdentityPrivateKey,
        own_id: &[u8; 32],
        prekeys: &PrivatePrekeys,
        remote: &AccountKeys,
        remote_device: DeviceId,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let local = id_only_address(own_id, prekeys.device_id);
        let remote_address = protocol_address(remote.account_id(), remote_device).expect("address");
        let mut session = Self::accept_at(
            own,
            prekeys,
            local,
            remote_address,
            *remote.identity_public_key(),
            clock,
        )
        .expect("accept");
        let record = prekeys.kyber.to_record().expect("kyber record");
        run_ready(
            session
                .kyber_pre_keys
                .save_kyber_pre_key(prekeys.kyber.id(), &record),
        )
        .expect("ready")
        .expect("saved");
        session
    }

    /// Opens `ciphertext` on the current state without the refusal of
    /// [`Session::decrypt`] for a session-starting message: what the account-only
    /// responder of the removed exemption did, for the control of a test that a
    /// message is opened by the one flow it was sealed for.
    pub(crate) fn decrypt_unguarded_for_test(&mut self, ciphertext: &[u8]) -> Vec<u8> {
        let message = framing::unframe(ciphertext).expect("unframes");
        let plaintext = run_ready(decrypt_wrapped(&message, self, KyberPreKeys::Own))
            .expect("ready")
            .expect("decrypts");
        plaintext.to_vec()
    }

    /// Seals `plaintext` on the current state without the refusal of
    /// [`Session::encrypt`]: the first message of an unbound start, as the
    /// removed exemption sealed it.
    pub(crate) fn encrypt_unguarded_for_test(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut rng = AbortingRng;
        let now = self.clock.now();
        let message = run_ready(message_encrypt(
            plaintext,
            &self.remote,
            &self.local,
            &mut self.sessions,
            &mut self.identity,
            now,
            &mut rng,
        ))
        .expect("ready")
        .expect("encrypts");
        framing::frame(&message).expect("frames")
    }
}
