// SPDX-License-Identifier: AGPL-3.0-only
//! Devices and the honest receiver shared by the integration tests of the
//! device-bound path. Real libsignal sessions, real signed records, real
//! signatures; no doubles. Each test file uses a different subset, hence the
//! `dead_code` allowance.
#![allow(dead_code, reason = "each integration test uses a different subset")]
// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    envelope::Envelope,
    error::CoreError,
    inbox::{Inbox, OpenOutcome, ReceivingDevice},
    outbound::{OutboundConversation, SendingDevice},
    outbox::MessageId,
    payload::{BlobSource, OutgoingPayload, SizeClass},
    registration::{
        FIRST_VERSION, PublicationRoom, first_records, network_ids, one_time_prekey_batch,
    },
};
use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    error::{CryptoError, RecordError},
    identity_records::{
        AccountKeys,
        device_list::{RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    prekeys::PrivatePrekeys,
    registration_id::RegistrationId,
    session::{
        first_message_one_time_prekey_id,
        peer::SessionPeer,
        record::{
            ExportedSessionRecord, SessionRecordAddress, SessionRecordStore, SessionStoreFailure,
        },
        seen_base_key::{SeenBaseKey, SeenBaseKeys},
        stored::StoredSessions,
    },
};
use pigeon_proto::directory::OneTimePrekey;
use zeroize::Zeroizing;

/// Alice is test account A (`pigeon_crypto::mothers`).
pub const ALICE_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
pub const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";
pub const MALLORY_SEED: &[u8; 64] =
    b"mallorymallorymallorymallorymallorymallorymallorymallorymallory0";
pub const NODE_PEER_ID: &[u8] = b"a node peer id";

pub struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

pub fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// The one-time prekey id a blob claims on the wire, read before any open.
/// The id is not authenticated: tests use it to name the prekey a first
/// message was built for, never as proof of what an open spent.
pub fn claimed_prekey_id(blob: &[u8]) -> Option<u32> {
    first_message_one_time_prekey_id(&Envelope::decode(blob).unwrap().ciphertext).unwrap()
}

/// One device with its published records as a verifier reads them, and the
/// keys and bytes it needs to send a first message.
pub struct Peer {
    pub account: Account,
    pub device_key: DeviceAuthKey,
    /// The signed `IdentityDoc` bytes the device published.
    pub identity_doc: Vec<u8>,
    /// The signed `DeviceList` bytes the device published.
    pub device_list: Vec<u8>,
    /// The account's own held `DeviceList`, as a sender is checked against it.
    pub own_list: VerifiedDeviceList,
    /// The account's keys, as a verifier reads them from the `IdentityDoc`.
    pub keys: AccountKeys,
    pub remote: RemoteDevice,
    /// `remote` with the verified keys of its account.
    pub remote_with_keys: SessionPeer,
    pub bundle: VerifiedDeviceBundle,
    pub one_time_prekey: Option<OneTimePrekey>,
    /// The ids of every one-time prekey of the signed batch the device holds.
    pub one_time_prekey_ids: Vec<u32>,
    /// The private halves of the published prekeys; [`Peer::inbox`] moves them
    /// into the inbox.
    private_prekeys: Option<PrivatePrekeys>,
}

/// Publishes the first records of `seed` under a fresh device key and verifies
/// them. With `with_one_time_prekey` the node also hands out one one-time
/// prekey of a signed batch.
pub fn peer(seed: &[u8; 64], with_one_time_prekey: bool) -> Peer {
    peer_holding(seed, usize::from(with_one_time_prekey))
}

/// Like [`peer`], with a signed batch of `batch_size` one-time prekeys held;
/// the node hands out the first one.
pub fn peer_holding(seed: &[u8; 64], batch_size: usize) -> Peer {
    let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
    let device_key = DeviceAuthKey::generate_for_tests().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let mut records = first_records(&account, &device_key, networks, &TestClock).unwrap();
    let batch = (batch_size > 0).then(|| {
        one_time_prekey_batch(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            PublicationRoom::check(0, batch_size).unwrap(),
            &|_| false,
        )
        .unwrap()
    });
    let one_time_prekey = batch.as_ref().map(|batch| batch.one_time_prekeys[0]);
    let one_time_prekey_ids = batch.map_or_else(Vec::new, |batch| {
        batch
            .one_time_prekeys
            .iter()
            .map(|prekey| prekey.id)
            .collect()
    });
    let doc = VerifiedIdentityDoc::verify(
        &records.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let own_list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
    let remote = own_list.active_device(account.device_id()).unwrap();
    let remote_with_keys = SessionPeer::new(doc.keys(), &remote).unwrap();
    let bundle = VerifiedDeviceBundle::verify(&records.device_bundle, doc.keys(), &remote).unwrap();
    Peer {
        account,
        device_key,
        identity_doc: records.identity_doc,
        device_list: records.device_list,
        own_list,
        keys: doc.keys().clone(),
        remote,
        remote_with_keys,
        bundle,
        one_time_prekey,
        one_time_prekey_ids,
        private_prekeys: Some(records.private_prekeys),
    }
}

/// `sender` starts a device-bound conversation with `recipient`.
pub fn start(sender: &Account, recipient: &Peer) -> OutboundConversation {
    OutboundConversation::start_to_device(
        sender,
        &recipient.remote,
        &recipient.bundle,
        recipient.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap()
}

/// The sessions table of a receiver in memory: the port `SessionRecordStore`
/// over a map, so the core tests run without a database. The SDK and the store
/// run the same port over a real `SQLCipher` file. It keeps the exact bytes the
/// session exported, nothing else.
#[derive(Default)]
pub struct MemorySessions(HashMap<String, Vec<u8>>);

impl SessionRecordStore for MemorySessions {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        let stored = self.0.get(address.as_str());
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site: the in-memory sessions table of a core test, the port without a database; it hands back the bytes Session::commit_record wrote, unchanged (ADR 0011 section 2.6)"
        )]
        let record = stored
            .map(|bytes| ExportedSessionRecord::from_stored_bytes(Zeroizing::new(bytes.clone())));
        Ok(record)
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        self.0.insert(address.as_str().to_owned(), record.to_vec());
        Ok(())
    }
}

/// The seen-base-key table of a receiver in memory: the port `SeenBaseKeys`
/// over the base keys the test committed, as the SDK's table answers after its
/// commits (ADR 0011 section 2.6, "Replay and delivery order").
#[derive(Default)]
pub struct MemorySeen(Vec<SeenBaseKey>);

impl SeenBaseKeys for MemorySeen {
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        Ok(self.0.contains(base_key))
    }
}

impl MemorySeen {
    /// What a commit of a bound message leaves behind: its fresh state, if it
    /// started one.
    pub fn commit(&mut self, fresh_state: Option<SeenBaseKey>) {
        self.0.extend(fresh_state);
    }
}

impl MemorySessions {
    /// Stores `bytes` as the row of `address` with no check, the way a damaged
    /// or edited database would hold it. A test that needs a value
    /// `Session::commit_record` would never write (a send-ready byte with no
    /// fetch, a byte of a future version) plants it here: `write_record` is
    /// banned in this crate, and this is not a call of it.
    pub fn plant(&mut self, address: &SessionRecordAddress, bytes: &[u8]) {
        self.0.insert(address.as_str().to_owned(), bytes.to_vec());
    }
}

/// An inbox with the sessions table of its device (the inbox keeps no
/// device-bound session of its own).
pub struct TestInbox {
    pub inbox: Inbox,
    pub sessions: MemorySessions,
    pub seen: MemorySeen,
}

impl Deref for TestInbox {
    type Target = Inbox;

    fn deref(&self) -> &Inbox {
        &self.inbox
    }
}

impl DerefMut for TestInbox {
    fn deref_mut(&mut self) -> &mut Inbox {
        &mut self.inbox
    }
}

impl TestInbox {
    /// [`Inbox::open_established`] for `receiver`, on this inbox's table.
    pub fn open_established(
        &mut self,
        receiver: &Peer,
        blob: &[u8],
        sender: &SessionPeer,
    ) -> Result<OpenOutcome, CoreError> {
        self.open_established_from(receiver, blob, sender, BlobSource::Mailbox)
    }

    /// [`TestInbox::open_established`] for a blob read from `source`.
    pub fn open_established_from(
        &mut self,
        receiver: &Peer,
        blob: &[u8],
        sender: &SessionPeer,
        source: BlobSource,
    ) -> Result<OpenOutcome, CoreError> {
        self.inbox
            .open_established(&receiver.account, blob, sender, &mut self.sessions, source)
    }
}

/// The sessions `inbox` holds for `receiver`, as the open of a first message
/// looks them up.
pub fn held_sessions<'a>(
    receiver: &'a Peer,
    identity: &'a pigeon_crypto::identity::IdentityPrivateKey,
    inbox: &'a TestInbox,
) -> StoredSessions<'a> {
    StoredSessions::new(
        identity,
        receiver.account.keys().unwrap(),
        receiver.account.device_id(),
        receiver.account.registration_id(),
        &inbox.sessions,
        clock(),
    )
}

impl Peer {
    /// The inbox of this device over its private prekeys. Once: the prekeys
    /// move into it.
    pub fn inbox(&mut self) -> TestInbox {
        let prekeys = self
            .private_prekeys
            .take()
            .expect("the prekeys were not moved yet");
        TestInbox {
            inbox: Inbox::with_prekeys(prekeys, clock()),
            sessions: MemorySessions::default(),
            seen: MemorySeen::default(),
        }
    }

    /// This device as a sender: its key, its own list and the exact records it
    /// published.
    pub fn sending(&self) -> SendingDevice<'_> {
        SendingDevice::new(
            &self.device_key,
            &self.own_list,
            &self.identity_doc,
            &self.device_list,
        )
        .unwrap()
    }

    /// Seals `text` on `conversation` as the text entry of a payload envelope,
    /// for a mailbox `Put`, with the binding and the records while the session
    /// is session-starting.
    pub fn seal(&self, conversation: &mut OutboundConversation, text: &[u8]) -> Vec<u8> {
        conversation
            .seal_from_device(
                &OutgoingPayload::text(text, &TEST_MESSAGE_ID, TEST_SENT_MS),
                SizeClass::MailboxPut,
                &self.sending(),
            )
            .unwrap()
    }

    /// A device-bound conversation of this device with `recipient`, and its
    /// first message carrying `payload`.
    pub fn first_message_to(&self, recipient: &Peer, payload: &[u8]) -> Vec<u8> {
        let mut conversation = start(&self.account, recipient);
        self.seal(&mut conversation, payload)
    }
}

/// `text` as the one text entry of a payload envelope of version 1, for the
/// tests that build a plaintext by hand: the text body is the text version
/// byte, then the text.
pub fn text_envelope(text: &[u8]) -> Vec<u8> {
    let mut envelope = vec![1, 0x01];
    envelope.extend_from_slice(&u32::try_from(1 + text.len()).unwrap().to_be_bytes());
    envelope.push(0x01);
    envelope.extend_from_slice(text);
    envelope
}

/// What a text adds to its own length in a payload envelope: the envelope
/// version byte, the header of the text entry, the text version byte, and the
/// message id and sender time entries every text carries (each a header, then
/// 16 and 8 bytes).
pub const TEXT_ENVELOPE_OVERHEAD: usize = 1 + 5 + 1 + 5 + 16 + 5 + 8;

/// The message id of every test text: the id is session data the tests here do
/// not decide on.
pub const TEST_MESSAGE_ID: MessageId = MessageId::from_bytes([0x4D; 16]);

/// The sender time, in milliseconds, of every test text.
pub const TEST_SENT_MS: u64 = 1_700_000_000_000;

/// Why the honest receiver refused a blob.
#[derive(Debug)]
pub enum Refused {
    /// Core refused it: it does not open, its frame is invalid, or it does not
    /// bind.
    Core(CoreError),
    /// A record the sender attached does not verify.
    Record(RecordError),
    /// The attached list names no active holder of the claimed device id.
    NoActiveHolder,
}

impl From<CoreError> for Refused {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

impl From<RecordError> for Refused {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

/// What the SDK does with a session-starting blob, without a profile: open it,
/// verify the records it carries with no node lookup (`provisional` is the
/// holder the device list held before this message names, if any), take
/// `active_device`, bind, and keep the session. It does not remove the spent
/// one-time prekey: the caller of a real inbox does, in its commit.
pub fn open_first(
    receiver: &Peer,
    inbox: &mut TestInbox,
    blob: &[u8],
    provisional: Option<&RemoteDevice>,
) -> Result<OpenOutcome, Refused> {
    let identity = receiver.account.identity().map_err(CoreError::from)?;
    let device_key = receiver.device_key.public_key().map_err(CoreError::from)?;
    let bound = {
        let held = StoredSessions::new(
            &identity,
            receiver.account.keys()?,
            receiver.account.device_id(),
            receiver.account.registration_id(),
            &inbox.sessions,
            clock(),
        );
        let pending = inbox.inbox.begin_first_message(
            &ReceivingDevice::new(&identity, receiver.account.keys()?, device_key),
            blob,
            provisional,
            &held,
            &inbox.seen,
        )?;
        let claimed = *pending.claimed_sender();
        let doc =
            VerifiedIdentityDoc::verify(pending.identity_doc(), &claimed.account_id, None, None)?;
        let list = VerifiedDeviceList::verify(pending.device_list(), doc.keys(), None)?;
        let remote = list
            .active_device(claimed.device_id)
            .ok_or(Refused::NoActiveHolder)?;
        pending.bind(&SessionPeer::new(doc.keys(), &remote).map_err(CoreError::from)?)?
    };
    let fresh_state = bound.fresh_state();
    let outcome = bound.commit(&mut inbox.sessions)?;
    inbox.seen.commit(fresh_state);
    Ok(outcome)
}

/// A device that is not the one `peer` holds, under the same seed and id: the
/// id was reused.
pub fn reused_id(seed: &[u8; 64]) -> Peer {
    peer(seed, false)
}

/// As [`open_first`], for a receiver whose joined device list already names the
/// holder of the claimed id: `holder` is both the provisional holder and the
/// device the message is bound to, with the verified keys of its account. The
/// attached records are not read, which is
/// what happens when the held list is newer than the attached one and decides
/// who holds the id (ADR 0011 section 2.6, decrypt-then-bind list, step 4).
pub fn open_first_as_holder(
    receiver: &Peer,
    inbox: &mut TestInbox,
    blob: &[u8],
    holder: &SessionPeer,
) -> Result<OpenOutcome, CoreError> {
    let identity = receiver.account.identity()?;
    let device_key = receiver.device_key.public_key()?;
    let bound = {
        let held = StoredSessions::new(
            &identity,
            receiver.account.keys()?,
            receiver.account.device_id(),
            receiver.account.registration_id(),
            &inbox.sessions,
            clock(),
        );
        let pending = inbox.inbox.begin_first_message(
            &ReceivingDevice::new(&identity, receiver.account.keys()?, device_key),
            blob,
            Some(holder.device()),
            &held,
            &inbox.seen,
        )?;
        pending.bind(holder)?
    };
    let fresh_state = bound.fresh_state();
    let outcome = bound.commit(&mut inbox.sessions)?;
    inbox.seen.commit(fresh_state);
    Ok(outcome)
}
