// SPDX-License-Identifier: AGPL-3.0-only
//! Real parties for the unit tests of the CB1 binding and the first-message
//! open (card PS-481): real seeds, device keys, signed device lists, signed
//! bundles and libsignal sessions; no doubles. The integration counterpart is
//! `tests/support/mod.rs`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libsignal_protocol::{KyberPreKeyStore as _, SessionStore};
use pigeon_proto::directory::OneTimePrekey;

use super::binding::{BindingError, SessionBinding};
use super::first_message::{
    BoundFirstMessage, HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage,
};
use super::*;
use crate::account::AccountId;
use crate::clock::tests::clock_at_millis;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthKey;
use crate::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use crate::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use crate::identity_records::{AccountKeys, RecordSigner};
use crate::prekey_batch::generate_one_time_prekeys;
use crate::prekeys::{PublicBundle, generate_static_prekeys_with_registration_id};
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
pub(super) struct Party {
    pub(super) identity: IdentityPrivateKey,
    pub(super) device_key: DeviceAuthKey,
    pub(super) device_id: DeviceId,
    pub(super) keys: AccountKeys,
    pub(super) list: VerifiedDeviceList,
    pub(super) contact: RemoteDevice,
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
    pub(super) fn of(seed: &[u8; 64], device_id: u8) -> Self {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        let identity = seed.identity().expect("identity");
        let identity_pq = seed.identity_pq().expect("pq identity");
        let device_key = DeviceAuthKey::generate_for_tests().expect("random");
        let device_id = DeviceId::new(device_id).expect("valid device id");
        let mut devices = DeviceSet::new();
        devices
            .add(device_id, device_key.public_key().expect("public key"))
            .expect("free id");
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(1, &devices).expect("signed list");
        let keys = signer.keys().clone();
        let list = VerifiedDeviceList::verify(&bytes, &keys, None).expect("verifies");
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
        private.add_one_time_prekeys(secrets);
        let wire = sign_device_bundle(&self.device_key, 1, &public).expect("signed bundle");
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
            self.device_key.public_key().expect("public key"),
            private,
            &self.seen,
        )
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
        &ProvisionalSender::held(&sender.contact),
        held as &dyn HeldSessions,
        ciphertext,
        clock(),
    )?;
    let binding = binding_of(&unbound);
    unbound.bind(&sender.contact, &binding)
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

/// Sessions of the unit tests that name the remote device by account and
/// device id alone, as libsignal does and no product constructor does since
/// the account-only forms went (card PS-438). They are the controls that show
/// what a refusal protects: a session-starting message that left with no
/// binding.
impl Session {
    /// The initiator steps with the account-only address of `remote`. Not a
    /// product constructor: the session it returns is bound to no device key.
    pub(crate) fn initiate_unbound_for_test(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote_account: &AccountId,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let remote_address = protocol_address(remote_account, remote.device_id()).expect("address");
        Self::initiate_at(
            own,
            own_device_id,
            registration_id,
            remote_account,
            remote_address,
            remote,
            clock,
        )
        .expect("initiate")
    }

    /// The responder steps with the account-only address of the sender, and
    /// the Kyber prekey in the session's plain libsignal store, which no
    /// product session holds: what the removed exemption opened a first
    /// message with.
    pub(crate) fn accept_unbound_for_test(
        own: &IdentityPrivateKey,
        prekeys: &PrivatePrekeys,
        remote_account: &AccountId,
        remote_device: DeviceId,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let remote = protocol_address(remote_account, remote_device).expect("address");
        let mut session = Self::accept_at(own, prekeys, remote, clock).expect("accept");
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
        let mut rng = AbortingRng;
        let plaintext = run_ready(decrypt_wrapped(&message, self, &mut rng))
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
