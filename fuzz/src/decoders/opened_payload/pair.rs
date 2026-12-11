// SPDX-License-Identifier: AGPL-3.0-only
//! The real session pairs of the `opened_payload` family: one receiving device and two sending
//! devices, one of another account and one of the receiver's own account, each with a libsignal
//! session bound to the receiver through the product's own first-message path.
//!
//! **Keys.** Every key is drawn by the product generators of a product build: the device keys and
//! the write key of the own-device first message are hedged with a root key, and a root key exists
//! only behind a password wrap, so the pairs make one password-only wrap at the production Argon2id
//! cost (ADR 0002 section 2.3), once per thread, and keep nothing of it but the root key. The
//! password is a fixed marker of the harness ([`HARNESS_PASSWORD`]) and the two account seeds are
//! fixed harness seeds; the test mothers of `pigeon-crypto` are compiled only with its
//! `test-support` feature, which no crate of this harness enables. Nothing here leaves the
//! process.
//!
//! **Setup.** The receiver starts a conversation with each sender
//! (`OutboundConversation::start_to_device`) and seals its first message with
//! `seal_from_device` (a text to the other account, a one-entry own-device grant batch to the own
//! device, as the kind rule of spec section 3.8.11 asks), then commits its record. Each sender
//! opens that first message with `Inbox::begin_first_message` and `bind`, and commits its
//! record. The two tables are then kept as they are.
//!
//! **One input.** The sender's session is imported again from its kept record and seals the input
//! as the payload of one plain ratchet message (`padding::pad_ratchet`, then `Session::encrypt`,
//! which a responder state may call, then `Envelope::encode`); the receiver opens it with
//! `Inbox::open_established` on a copy of its kept table. Both sides start from the same records
//! for every input, so the ratchet never drifts past libsignal's forward window and one input
//! always meets the same state.

use std::collections::HashMap;
use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_core::envelope::Envelope;
use pigeon_core::error::CoreError;
use pigeon_core::inbox::{Inbox, OpenOutcome, ReceivingDevice};
use pigeon_core::outbound::{OutboundConversation, SendingDevice};
use pigeon_core::outbox::MessageId;
use pigeon_core::padding;
use pigeon_core::payload::{BlobSource, OutgoingOwnGrant, OutgoingPayload, SizeClass};
use pigeon_core::registration::{first_records, network_ids};
use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::device_bundle::VerifiedDeviceBundle;
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::KdfCost;
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::password::Password;
use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::peer::SessionPeer;
use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordStore, SessionStoreFailure,
};
use pigeon_crypto::session::seen_base_key::{SeenBaseKey, SeenBaseKeys};
use pigeon_crypto::session::stored::StoredSessions;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::memory::SystemMemoryProbe;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;
use zeroize::Zeroizing;

use crate::breach::harness_fault;

/// The password of the one wrap the pairs make to reach a root key: a marker of the harness that
/// protects a root key nothing outside this process ever sees.
pub const HARNESS_PASSWORD: &str = "pigeon-fuzz opened_payload harness wrap";

/// The seed of the receiving account (and of the own sending device).
const RECEIVER_SEED: &[u8; 64] =
    b"fuzzreceiver0000000000000000000000000000000000000000000000000001";

/// The seed of the other sending account.
const OTHER_SEED: &[u8; 64] = b"fuzzotheraccount000000000000000000000000000000000000000000000002";

/// The network every record of the pairs lists.
const NETWORK: &[u8] = b"public";

/// The copy id the first text of the pairs carries.
const TEXT_ID: MessageId = MessageId::from_bytes([0x6D; 16]);

/// The sender time, in milliseconds, the first text of the pairs carries.
const TEXT_SENT_MS: u64 = 1_700_000_000_000;

/// Where a sealed input comes from, which decides the kinds its payload may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A device of another account.
    OtherAccount,
    /// Another device of the receiver's own account.
    OwnDevice,
}

/// The sessions table of one device in memory, behind the port the `SQLCipher` table implements.
/// It hands back the exact bytes `Session::commit_record` wrote, nothing else.
#[derive(Default, Clone)]
struct Table(HashMap<String, Zeroizing<Vec<u8>>>);

impl SessionRecordStore for Table {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        Ok(self
            .0
            .get(address.as_str())
            .map(|bytes| ExportedSessionRecord::from_stored_bytes(bytes.clone())))
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        self.0
            .insert(address.as_str().to_owned(), Zeroizing::new(record.to_vec()));
        Ok(())
    }
}

/// The seen-base-key table of a sender that accepted no first message yet: it holds nothing.
struct NothingSeen;

impl SeenBaseKeys for NothingSeen {
    fn contains(&self, _base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        Ok(false)
    }
}

/// One device with its published records, read back as a verifier reads them.
struct Party {
    account: Account,
    key: DeviceAuthKey,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    own_list: VerifiedDeviceList,
    peer: SessionPeer,
    bundle: VerifiedDeviceBundle,
}

/// A sender: its device and its kept table, which holds its record of the session with the
/// receiver.
struct Sender {
    device: Party,
    table: Table,
}

/// The receiver, its inbox, its kept table and both senders.
pub struct Pairs {
    receiver: Party,
    inbox: Inbox,
    table: Table,
    other_account: Sender,
    own_device: Sender,
    clock: Arc<dyn Clock>,
}

/// The value of `result`, or a harness fault that names `step`.
fn step<T, E>(result: Result<T, E>, step: &str) -> T {
    result.unwrap_or_else(|_| harness_fault(step))
}

/// A root key behind a fresh password-only wrap at the production cost; the wrap is dropped.
fn root_key() -> RootKey {
    let password = step(Password::for_set(HARNESS_PASSWORD), "the harness password");
    let clock = SuspendCountingClock::start();
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &SystemMemoryProbe,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: KdfCost::PRODUCTION,
    };
    step(
        create_password_only(&password, &environment),
        "the root key",
    )
    .0
}

/// The device `device_id` of the account of `seed`, with a fresh key and its first records, and
/// the private halves of its published prekeys.
fn device(
    seed: &[u8; 64],
    device_id: u8,
    root_key: &RootKey,
    clock: &dyn Clock,
) -> (Party, PrivatePrekeys) {
    let seed = step(Seed::from_provisioning(seed), "a harness seed");
    let device_id = step(DeviceId::new(device_id), "a device id");
    let account = Account::for_device(seed, device_id, RegistrationId::generate());
    let key = step(
        DeviceAuthKey::generate_hedged(root_key, clock),
        "a device key",
    );
    let networks = step(network_ids(&[NETWORK.to_vec()]), "the network ids");
    let records = step(
        first_records(&account, &key, networks, clock),
        "the records",
    );
    let account_id = step(account.account_id(), "the account id");
    let doc = step(
        VerifiedIdentityDoc::verify(&records.identity_doc, &account_id, None, None),
        "the identity document",
    );
    let own_list = step(
        VerifiedDeviceList::verify(&records.device_list, doc.keys(), None),
        "the device list",
    );
    let Some(remote) = own_list.active_device(account.device_id()) else {
        harness_fault("the device is not active in its own list");
    };
    let peer = step(SessionPeer::new(doc.keys(), &remote), "the session peer");
    let bundle = step(
        VerifiedDeviceBundle::verify(&records.device_bundle, doc.keys(), &remote),
        "the device bundle",
    );
    let device = Party {
        account,
        key,
        identity_doc: records.identity_doc,
        device_list: records.device_list,
        own_list,
        peer,
        bundle,
    };
    (device, records.private_prekeys)
}

/// The receiver's first message to `sender` carrying `payload`, sealed by the product writer;
/// the receiver's record goes into `table`.
fn first_message(
    receiver: &Party,
    sender: &Party,
    payload: &OutgoingPayload<'_>,
    table: &mut Table,
    clock: &Arc<dyn Clock>,
) -> Vec<u8> {
    let mut conversation = step(
        OutboundConversation::start_to_device(
            &receiver.account,
            sender.peer.device(),
            &sender.bundle,
            None,
            Arc::clone(clock),
        ),
        "the conversation",
    );
    let sending = step(
        SendingDevice::new(
            &receiver.key,
            &receiver.own_list,
            &receiver.identity_doc,
            &receiver.device_list,
        ),
        "the sending device",
    );
    let first = step(
        conversation.seal_from_device(payload, SizeClass::MailboxPut, &sending),
        "the first message",
    );
    step(conversation.commit(table), "the receiver's record");
    first
}

/// `sender`, holding `prekeys`, opens `first` from `receiver` and keeps its record.
fn accept(
    (sender, prekeys): (Party, PrivatePrekeys),
    receiver: &Party,
    first: &[u8],
    clock: &Arc<dyn Clock>,
) -> Sender {
    let identity = step(sender.account.identity(), "the sender identity");
    let keys = step(sender.account.keys(), "the sender keys");
    let device_key = step(sender.key.public_key(), "the sender device key");
    let mut table = Table::default();
    let inbox = Inbox::with_prekeys(prekeys, Arc::clone(clock));
    let bound = {
        let held = StoredSessions::new(
            &identity,
            keys,
            sender.account.device_id(),
            sender.account.registration_id(),
            &table,
            Arc::clone(clock),
        );
        let pending = step(
            inbox.begin_first_message(
                &ReceivingDevice::new(&identity, keys, device_key),
                first,
                None,
                &held,
                &NothingSeen,
            ),
            "the open of the first message",
        );
        step(
            pending.bind(&receiver.peer),
            "the bind of the first message",
        )
    };
    let _first_payload = step(bound.commit(&mut table), "the sender's record");
    Sender {
        device: sender,
        table,
    }
}

impl Pairs {
    /// The receiver and both senders, each sender with a session the receiver started and the
    /// sender bound (module documentation, "Setup").
    #[must_use]
    pub fn new() -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let root_key = root_key();
        let (receiver, receiver_prekeys) = device(RECEIVER_SEED, 1, &root_key, clock.as_ref());
        let other_account = device(OTHER_SEED, 1, &root_key, clock.as_ref());
        let own_device = device(RECEIVER_SEED, 2, &root_key, clock.as_ref());
        let mut table = Table::default();

        let text = OutgoingPayload::text(b"first", &TEXT_ID, TEXT_SENT_MS);
        let to_other = first_message(&receiver, &other_account.0, &text, &mut table, &clock);

        let write_key = step(
            MailboxWriteKey::generate(&root_key, clock.as_ref()),
            "the write key",
        );
        let network = step(NetworkId::new(NETWORK.to_vec()), "the network id");
        let grant = WriteGrant::new(network, MailboxId::new([0x31; 32]), &write_key, 1);
        let account_id = step(receiver.account.account_id(), "the receiver account id");
        let receiver_key = step(receiver.key.public_key(), "the receiver device key");
        let entries = [OutgoingOwnGrant::new(&account_id, &receiver_key, &grant)];
        let batch = OutgoingPayload::own_grant_batch(&entries);
        let to_own = first_message(&receiver, &own_device.0, &batch, &mut table, &clock);

        let other_account = accept(other_account, &receiver, &to_other, &clock);
        let own_device = accept(own_device, &receiver, &to_own, &clock);
        Self {
            inbox: Inbox::with_prekeys(receiver_prekeys, Arc::clone(&clock)),
            receiver,
            table,
            other_account,
            own_device,
            clock,
        }
    }

    /// Seals `payload` as the payload of the next plain ratchet message of the sender of `origin`
    /// and opens it on the receiver, both from the kept records (module documentation, "One
    /// input"). `None` when the padding refuses a payload over its largest size, so no message is
    /// sealed.
    ///
    /// # Panics
    ///
    /// With a harness fault when a kept record does not import or a seal fails.
    #[must_use]
    pub fn open(&self, origin: Origin, payload: &[u8]) -> Option<Result<OpenOutcome, CoreError>> {
        let padded = padding::pad_ratchet(payload).ok()?;
        let sender = match origin {
            Origin::OtherAccount => &self.other_account,
            Origin::OwnDevice => &self.own_device,
        };
        let blob = self.seal(sender, &padded);
        let mut table = self.table.clone();
        Some(self.inbox.open_established(
            &self.receiver.account,
            &blob,
            &sender.device.peer,
            &mut table,
            BlobSource::Mailbox,
        ))
    }

    /// The blob `sender` seals `padded` into, on its session imported again from its kept record.
    fn seal(&self, sender: &Sender, padded: &[u8]) -> Vec<u8> {
        let account = &sender.device.account;
        let identity = step(account.identity(), "the sender identity");
        let keys = step(account.keys(), "the sender keys");
        let address = step(
            SessionRecordAddress::of(self.receiver.peer.device()),
            "the address of the receiver",
        );
        let Ok(Some(record)) = sender.table.read_record(&address) else {
            harness_fault("the sender holds no record of the receiver");
        };
        let mut session = step(
            Session::import_record(
                &identity,
                keys,
                account.device_id(),
                account.registration_id(),
                &self.receiver.peer,
                record,
                Arc::clone(&self.clock),
            ),
            "the import of the sender's record",
        );
        let ciphertext = step(session.encrypt(padded), "the seal of the input");
        Envelope {
            sender_identity: *keys.identity_public_key(),
            sender_claim: ClaimedPqKeyHash::from_bytes(*keys.pq_key_hash().as_bytes()),
            sender_device: account.device_id(),
            ciphertext,
        }
        .encode()
    }
}

impl Default for Pairs {
    fn default() -> Self {
        Self::new()
    }
}
