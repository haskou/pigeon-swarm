// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the integration tests. Each test file uses a different
//! subset, hence the `dead_code` allowance.
#![allow(dead_code, reason = "each integration test uses a different subset")]

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use pigeon_crypto::error::{CryptoError, DirectoryError, RecordError};
use pigeon_crypto::identity::{IdentityPrivateKey, IdentityPublicKey};
use pigeon_crypto::identity_records::device_list::reload::{StoredReloadState, StoredRevocations};
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::identity_records::fetched::FetchedDeviceList;
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::mothers;
use pigeon_crypto::mothers::doubles::{MemorySeen, MemorySessions};
use pigeon_crypto::prekey_batch::generate_one_time_prekeys;
use pigeon_crypto::prekeys::{
    PrivatePrekeys, PublicBundle, generate_static_prekeys_with_registration_id,
};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::binding::{BindingError, SessionBinding};
use pigeon_crypto::session::first_message::{
    BoundFirstMessage, HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage,
};
use pigeon_crypto::session::peer::SessionPeer;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordError};
use pigeon_crypto::session::send_ready::{R3Outcome, SendReadyConfirmation};
use pigeon_directory_charter::DirectoryCharter;
use pigeon_platform::clock::FixedClock;
use pigeon_proto::directory::{DeviceBundle, OneTimePrekey};
use pigeon_store_charter::StoreCharter;

/// A device id with the key it holds, as the stored sets take them.
pub type StoredPair = (DeviceId, DeviceAuthPublicKey);

/// `pairs` in the stored order (ascending by key).
pub fn in_stored_order(pairs: &[StoredPair]) -> Vec<StoredPair> {
    let mut sorted = pairs.to_vec();
    sorted.sort_by_key(|(_, key)| key.serialize());
    sorted
}

/// The revoked set of `list`'s account as the store would read it from its rows: `revoked` in
/// the stored order.
pub fn stored_revocations(
    list: &VerifiedDeviceList,
    revoked: &[StoredPair],
) -> Result<StoredRevocations, RecordError> {
    StoredRevocations::from_store(
        list.account_id(),
        in_stored_order(revoked),
        &StoreCharter::mint(),
    )
}

/// The reload state of `list`'s account as the store would read it from its rows: the three
/// sets in the stored order and the checkpoint of `list` (its floor and count), with the
/// `added_at` that `list` gives each key (none, where it does not hold the key, which no floor
/// covers).
pub fn stored_state(
    list: &VerifiedDeviceList,
    allowed: &[StoredPair],
    pinned: &[StoredPair],
    revoked: &[StoredPair],
) -> Result<StoredReloadState, RecordError> {
    let devices = list.devices();
    let added_at = allowed
        .iter()
        .chain(pinned)
        .chain(revoked)
        .map(|(_, key)| (*key, devices.added_at(key).unwrap_or(u64::MAX)))
        .collect();
    StoredReloadState::from_store(
        list.account_id(),
        in_stored_order(revoked),
        Some((in_stored_order(allowed), in_stored_order(pinned))),
        devices.floor(),
        devices.compacted_count(),
        added_at,
        &StoreCharter::mint(),
    )
}

/// A set with each `(id, key)` added as a listed device.
pub fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key) in entries {
        set.add(DeviceId::new(*number).expect("valid id"), *key)
            .expect("free id");
    }
    set
}

/// A set built by the owner's own operations: each `(id, key, revoked)` is
/// added and, if revoked, revoked at once (an id whose holder was revoked can
/// be given again).
pub fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key, revoked) in entries {
        set.add(DeviceId::new(*number).expect("valid id"), *key)
            .expect("free id");
        if *revoked {
            set.revoke(key).expect("listed");
        }
    }
    set
}

/// ADR 0001 section 2.4 vector 1 seed, the test mother of account A. A test
/// string, not an account.
pub const SEED_V1: &[u8; 64] = mothers::provisioning_a();
/// ADR 0001 section 2.4 vector 2 seed, the test mother of account B.
pub const SEED_V2: &[u8; 64] = mothers::provisioning_b();
/// ADR 0001 section 2.4 vector 3 seed (all `0`), the test mother of account C.
pub const SEED_V3: &[u8; 64] = mothers::provisioning_c();

/// A shared clock at a fixed, arbitrary instant in 2023: the platform test
/// double, the one fixed clock of every crate.
pub fn clock() -> Arc<dyn Clock> {
    Arc::new(FixedClock::at(
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ))
}

/// The identity private key of a canonical test seed.
pub fn identity_of(seed: &[u8; 64]) -> IdentityPrivateKey {
    Seed::from_provisioning(seed)
        .expect("canonical test seed")
        .identity()
        .expect("identity derivation")
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Bytes of a hex string; panics on malformed test data.
pub fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even number of hex digits");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(digits, 16).expect("hex digit")
        })
        .collect()
}

/// Bundle version the fixture signs (the node's floor is not under test here).
pub const BUNDLE_VERSION: u64 = 1;

/// One device of an account, as the device-bound session constructors need it
/// (decision S2, ADR 0011 section 2.6): the identity of a canonical test seed,
/// a random device authentication key, and the `RemoteDevice` a contact gets
/// by verifying the `DeviceList` that account signed. Real keys, real
/// signatures, no doubles.
pub struct Peer {
    pub identity: IdentityPrivateKey,
    pub device_key: DeviceAuthKey,
    pub device_id: DeviceId,
    /// The account keys a contact reads from the verified `IdentityDoc`.
    pub keys: AccountKeys,
    /// This device as a contact sees it: the active holder of `device_id`.
    pub contact: RemoteDevice,
    /// The account's own held device list (version 1), as `session_binding`
    /// checks the sending device against it.
    pub list: VerifiedDeviceList,
    /// The signed bytes of `list`.
    pub list_bytes: Vec<u8>,
    /// The base keys this device committed as a receiver; empty until a test
    /// commits one.
    pub seen: MemorySeen,
}

/// What a peer's device publishes and keeps.
pub struct Published {
    /// The static bundle as the sender holds it after verifying it for the
    /// device (it went through its wire encoding first).
    pub bundle: VerifiedDeviceBundle,
    /// The one-time prekey the node hands out, if the device published one.
    pub one_time: Option<OneTimePrekey>,
    /// The private halves, as the device keeps them.
    pub private: PrivatePrekeys,
    /// The registration id the device announced in the bundle.
    pub registration_id: RegistrationId,
}

impl Peer {
    /// The account of `seed` with one device, `device_id`, whose key is
    /// freshly generated and listed in a signed `DeviceList` (version 1).
    pub fn of(seed: &[u8; 64], device_id: u8) -> Self {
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
        let list_bytes = signer
            .device_list_for_tests(1, &devices)
            .expect("signed list");
        let keys = signer.keys().clone();
        let list = VerifiedDeviceList::verify(&list_bytes, &keys, None).expect("verifies");
        let contact = list.active_device(device_id).expect("active");
        Self {
            identity,
            device_key,
            device_id,
            keys,
            contact,
            list,
            list_bytes,
            seen: MemorySeen::default(),
        }
    }

    /// The account id of the seed's two identity keys (spec section 3.13.7).
    pub fn account_id(&self) -> AccountId {
        *self.keys.account_id()
    }

    /// The classical identity key of the account.
    pub fn public(&self) -> IdentityPublicKey {
        *self.keys.identity_public_key()
    }

    /// This device with its account's classical key, as a verified peer.
    pub fn peer(&self) -> SessionPeer {
        SessionPeer::new(&self.keys, &self.contact).expect("same account")
    }

    /// The confirmation of rule R3 for this device from its own list, served
    /// again by a node: the held list is the fetched one, so the device is the
    /// active holder of its id in the newest list.
    pub fn confirmation(&self) -> SendReadyConfirmation {
        let fetched = FetchedDeviceList::from_node(
            &self.account_id(),
            self.list_bytes.clone(),
            &DirectoryCharter::mint(),
        );
        let state = self.list.reload_state(&self.list).expect("a state");
        let outcome = SendReadyConfirmation::decide(
            &fetched,
            &self.list,
            &self.list_bytes,
            &state,
            &self.keys,
            &self.peer(),
        )
        .expect("decides");
        match outcome {
            R3Outcome::Confirmed(confirmation) => confirmation,
            R3Outcome::AnotherHolder | R3Outcome::NotConfirmed => {
                panic!("a device confirms itself from its own list")
            }
        }
    }

    /// The `pq_key_hash` claim an honest envelope of this account carries.
    pub fn claim(&self) -> ClaimedPqKeyHash {
        claim_of(&self.keys)
    }

    /// The provisional sender an envelope of this device names when the
    /// receiver holds it as the holder of its id.
    pub fn held_sender(&self) -> ProvisionalSender {
        held_sender_of(&self.keys, &self.contact)
    }

    /// Fresh static prekeys of this device (the signed and the Kyber prekey),
    /// without a one-time prekey.
    pub fn static_prekeys(&self) -> (PublicBundle, PrivatePrekeys) {
        self.static_prekeys_with(RegistrationId::generate())
    }

    /// As [`Peer::static_prekeys`], with the device's registration id given.
    pub fn static_prekeys_with(
        &self,
        registration_id: RegistrationId,
    ) -> (PublicBundle, PrivatePrekeys) {
        generate_static_prekeys_with_registration_id(
            &self.identity,
            self.device_id,
            registration_id,
            clock().as_ref(),
        )
        .expect("prekeys")
    }

    /// `public` as the wire bundle this device signs with its device key.
    pub fn sign(&self, public: &PublicBundle) -> DeviceBundle {
        sign_device_bundle(&self.device_key, &self.keys, BUNDLE_VERSION, public)
            .expect("signed bundle")
    }

    /// What a sender does with a fetched bundle of this device: encode and
    /// decode it, then verify it for this account and device.
    pub fn verify(&self, wire: &DeviceBundle) -> Result<VerifiedDeviceBundle, DirectoryError> {
        let carried = DeviceBundle::decode(&wire.encode().expect("encodes")).expect("decodes");
        VerifiedDeviceBundle::verify(&carried, &self.keys, &self.contact)
    }

    /// Publishes a new bundle, with one one-time prekey or without.
    pub fn publish(&self, with_one_time_prekey: bool) -> Published {
        let registration_id = RegistrationId::generate();
        let (public, mut private) = self.static_prekeys_with(registration_id);
        let one_time = if with_one_time_prekey {
            let (published, secrets) = generate_one_time_prekeys(1, &|_| false).expect("one-time");
            private.add_one_time_prekeys(secrets).expect("merged");
            published.first().copied()
        } else {
            None
        };
        let bundle = self.verify(&self.sign(&public)).expect("bundle verifies");
        Published {
            bundle,
            one_time,
            private,
            registration_id,
        }
    }

    /// This device starts a session with `responder` from its published bundle.
    pub fn initiate_to(
        &self,
        responder: &Self,
        published: &Published,
    ) -> Result<Session, CryptoError> {
        Session::initiate_to_device_with_registration_id(
            &self.identity,
            &self.keys,
            self.device_id,
            RegistrationId::generate(),
            &responder.contact,
            &published.bundle,
            published.one_time.as_ref(),
            clock(),
        )
    }

    /// The first message of `session`, which this peer started: the CB1
    /// binding followed by `payload`, the shape of core's frame without the
    /// records (ADR 0011 section 2.6, I4). A plain `Session::encrypt` refuses a
    /// session-starting state, so this is the only way to send one.
    pub fn seal_first(&self, session: &mut Session, payload: &[u8]) -> Vec<u8> {
        seal_first_with(session, &self.device_key, &self.list, payload)
    }

    /// This peer, holding `held` sessions and `prekeys`, opens a session-starting
    /// message from `initiator` and binds it (the honest receiver of ADR 0011
    /// section 2.6, decrypt-then-bind list, steps 3 and 5). The plaintext of the result starts with the
    /// 64 binding bytes; [`payload_of`] cuts them.
    pub fn open_first(
        &self,
        initiator: &Self,
        prekeys: &PrivatePrekeys,
        held: &Vec<Session>,
        ciphertext: &[u8],
    ) -> Result<BoundFirstMessage, BindingError> {
        open_first_seeing(
            ReceiverDevice::new(
                &self.identity,
                &self.keys,
                self.device_key.public_key().expect("public key"),
                prekeys,
                &self.seen,
            )?,
            &initiator.keys,
            &initiator.contact,
            held,
            ciphertext,
        )
    }

    /// Alice-side `self` starts a session with `responder`, seals `payload` as
    /// the first message and the responder opens and binds it. Returns the
    /// initiator's session, the responder's bound session and the payload the
    /// responder read.
    pub fn first_exchange(
        &self,
        responder: &Self,
        published: &Published,
        payload: &[u8],
    ) -> (Session, Session, Vec<u8>) {
        let mut initiator_session = self.initiate_to(responder, published).expect("initiate");
        let first = self.seal_first(&mut initiator_session, payload);
        let bound = responder
            .open_first(self, &published.private, &Vec::new(), &first)
            .expect("the honest first message binds");
        let read = payload_of(&bound).to_vec();
        (initiator_session, bound.session, read)
    }
}

/// The payload of a bound first message: its plaintext without the 64 binding
/// bytes the test frame starts with.
pub fn payload_of(bound: &BoundFirstMessage) -> &[u8] {
    &bound.plaintext[64..]
}

/// As [`Peer::seal_first`], for a caller that holds the pieces itself: the
/// sending device's key and its account's own held `DeviceList`.
pub fn seal_first_with(
    session: &mut Session,
    device_key: &DeviceAuthKey,
    own_devices: &VerifiedDeviceList,
    payload: &[u8],
) -> Vec<u8> {
    let pending = session
        .session_binding(device_key, own_devices)
        .expect("binding for a session-starting state");
    let mut frame = pending.binding().as_bytes().to_vec();
    frame.extend_from_slice(payload);
    pending.seal(&frame).expect("seal")
}

/// As [`Peer::open_first`], for a caller that holds the pieces itself and has
/// committed no base key. `own_keys` are the receiver's account keys and
/// `initiator_keys` the verified keys of the initiator's account.
#[expect(
    clippy::too_many_arguments,
    reason = "the pieces of both ends, which this helper exists to take apart"
)]
pub fn open_first_with(
    identity: &IdentityPrivateKey,
    own_keys: &AccountKeys,
    device_key: DeviceAuthPublicKey,
    prekeys: &PrivatePrekeys,
    initiator_keys: &AccountKeys,
    initiator: &RemoteDevice,
    held: &Vec<Session>,
    ciphertext: &[u8],
) -> Result<BoundFirstMessage, BindingError> {
    let nothing_committed = MemorySeen::default();
    open_first_seeing(
        ReceiverDevice::new(identity, own_keys, device_key, prekeys, &nothing_committed)?,
        initiator_keys,
        initiator,
        held,
        ciphertext,
    )
}

/// The `pq_key_hash` claim an honest envelope of the account of `keys` carries.
pub fn claim_of(keys: &AccountKeys) -> ClaimedPqKeyHash {
    ClaimedPqKeyHash::from_bytes(*IdentityPqKeyHash::of(keys.identity_pq_public_key()).as_bytes())
}

/// The provisional sender of an honest envelope from `holder`, a device of the
/// account of `keys`, that the receiver holds as the holder of its id.
pub fn held_sender_of(keys: &AccountKeys, holder: &RemoteDevice) -> ProvisionalSender {
    ProvisionalSender::held(holder, keys.identity_public_key(), &claim_of(keys))
        .expect("the claim names the holder's account")
}

/// `receiver` opens a session-starting message from `initiator`, a device of
/// the account of `initiator_keys`, on `held` and binds it with the binding of
/// its frame.
fn open_first_seeing(
    receiver: ReceiverDevice<'_>,
    initiator_keys: &AccountKeys,
    initiator: &RemoteDevice,
    held: &Vec<Session>,
    ciphertext: &[u8],
) -> Result<BoundFirstMessage, BindingError> {
    let unbound = UnboundFirstMessage::open(
        receiver,
        &held_sender_of(initiator_keys, initiator),
        held as &dyn HeldSessions,
        ciphertext,
        clock(),
    )?;
    let binding = SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64])?;
    unbound.bind(&SessionPeer::new(initiator_keys, initiator)?, &binding)
}

/// The rows of a peer's device in the sessions table double.
pub trait PeerRows {
    /// The row stored for `device`.
    fn row_of(&self, device: &Peer) -> Vec<u8>;
    /// Stores `bytes` as the row of `device`.
    fn put_row_of(&mut self, device: &Peer, bytes: Vec<u8>);
    /// Removes the row of `device`.
    fn delete_row_of(&mut self, device: &Peer);
}

impl PeerRows for MemorySessions {
    fn row_of(&self, device: &Peer) -> Vec<u8> {
        self.rows[SessionRecordAddress::of(&device.contact)
            .expect("address")
            .as_str()]
        .clone()
    }

    fn put_row_of(&mut self, device: &Peer, bytes: Vec<u8>) {
        let address = SessionRecordAddress::of(&device.contact).expect("address");
        self.rows.insert(address.as_str().to_owned(), bytes);
    }

    fn delete_row_of(&mut self, device: &Peer) {
        let address = SessionRecordAddress::of(&device.contact).expect("address");
        self.rows.remove(address.as_str());
    }
}

/// `owner` imports the row `table` holds for `peer`'s device.
pub fn import_row(
    table: &MemorySessions,
    owner: &Peer,
    peer: &Peer,
) -> Result<Option<Session>, SessionRecordError> {
    Session::import_stored(
        table,
        &owner.identity,
        &owner.keys,
        owner.device_id,
        RegistrationId::generate(),
        &peer.peer(),
        clock(),
    )
}

/// `owner` imports `bytes` as the row of `peer`: a table that holds only that row.
/// A row the import refuses is [`SessionRecordError::Refused`] here, though
/// `import_stored` answers it as no session.
pub fn import(owner: &Peer, peer: &Peer, bytes: &[u8]) -> Result<Session, SessionRecordError> {
    let mut table = MemorySessions::default();
    table.put_row_of(peer, bytes.to_vec());
    import_row(&table, owner, peer)?.ok_or(SessionRecordError::Refused)
}
