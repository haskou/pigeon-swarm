// SPDX-License-Identifier: AGPL-3.0-only
//! The real session pairs of the `opened_payload` family: one receiving device and two sending
//! devices, one of another account and one of the receiver's own account, each with a libsignal
//! session bound to the receiver through the product's own first-message path.
//!
//! **Keys.** Every key is drawn by the product generators of a product build: the device keys and
//! the write key of the own-device first message are hedged with a root key, and a root key exists
//! only behind a password wrap, so the pairs make one password-only wrap at the production Argon2id
//! cost (ADR 0002 section 2.3), once per thread, and keep nothing of it but the root key. The
//! password is a fixed marker of the harness ([`HARNESS_PASSWORD`]). The two account seeds come
//! from the creation flow of a product build (`begin`, the display, `confirm`), fresh for every
//! process: the first records of an account need the witness that only `confirm` makes. The
//! test mothers of `pigeon-crypto` are compiled only with its `test-support` feature, which no
//! crate of this harness enables. Nothing here leaves the process.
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
use pigeon_core::own_list::{
    GrantedChange, TypedSeedListChange, VerifiedJoin, VerifiedOwnList, sign_own_list,
};
use pigeon_core::padding;
use pigeon_core::payload::{BlobSource, OutgoingOwnGrant, OutgoingPayload, SizeClass};
use pigeon_core::recovery::recovery_bundle;
use pigeon_core::registration::{first_records, network_ids};
use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::creation::{CreationWitness, GROUP_LEN, begin};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::device_bundle::VerifiedDeviceBundle;
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_crypto::identity_records::listing_grant::ListingGrant;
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
    StoredRowReader,
};
use pigeon_crypto::session::seen_base_key::{SeenBaseKey, SeenBaseKeys};
use pigeon_crypto::session::stored::StoredSessions;
use pigeon_crypto::write_grant::{GrantNode, WriteGrant};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::memory::SystemMemoryProbe;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_proto::directory::DeviceBundle;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;
use zeroize::Zeroizing;

use crate::breach::harness_fault;

/// The password of the one wrap the pairs make to reach a root key: a marker of the harness that
/// protects a root key nothing outside this process ever sees.
pub const HARNESS_PASSWORD: &str = "pigeon-fuzz opened_payload harness wrap";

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
        reader: StoredRowReader<'_>,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        Ok(self
            .0
            .get(address.as_str())
            .map(|bytes| reader.record(bytes.clone())))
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
    let clock = SuspendCountingClock::process();
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &SystemMemoryProbe,
        clock: &*clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: KdfCost::PRODUCTION,
    };
    step(
        create_password_only(&password, &environment, &KeyProtectionCharter::mint()),
        "the root key",
    )
    .0
}

/// A new account from the creation flow: the confirmed seed, the witness of its creation and the
/// text the flow displayed (the seed with its check letters), kept so that a second device of the
/// same account can read the seed again.
fn creation_account() -> (Seed, CreationWitness, Zeroizing<String>) {
    let mut pending = step(begin(), "the creation of a seed");
    let group = pending.confirmation_group();
    let displayed = step(
        pending.expose_for_display(|text| Zeroizing::new(text.to_owned())),
        "the display of the seed",
    );
    let start = group * (GROUP_LEN + 1);
    let Some(answer) = displayed.get(start..start + GROUP_LEN + 1) else {
        harness_fault("the confirmation group of the displayed seed");
    };
    let (seed, witness) = step(pending.confirm(answer), "the confirmation of the seed");
    (seed, witness, displayed)
}

/// The public records of one device, read back as a verifier reads them, with the private halves
/// of its published prekeys and the party they make.
fn party(
    account: Account,
    key: DeviceAuthKey,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    device_bundle: &DeviceBundle,
) -> Party {
    let account_id = step(account.account_id(), "the account id");
    let doc = step(
        VerifiedIdentityDoc::verify(&identity_doc, &account_id, None, None),
        "the identity document",
    );
    let own_list = step(
        VerifiedDeviceList::verify(&device_list, doc.keys(), None),
        "the device list",
    );
    let Some(remote) = own_list.active_device(account.device_id()) else {
        harness_fault("the device is not active in its own list");
    };
    let peer = step(SessionPeer::new(doc.keys(), &remote), "the session peer");
    let bundle = step(
        VerifiedDeviceBundle::verify(device_bundle, doc.keys(), &remote),
        "the device bundle",
    );
    Party {
        account,
        key,
        identity_doc,
        device_list,
        own_list,
        peer,
        bundle,
    }
}

/// The first device (id 1) of the account of `seed`, with a fresh key and the first records that
/// `creation` allows, and the private halves of its published prekeys.
fn first_device(
    seed: Seed,
    creation: CreationWitness,
    root_key: &RootKey,
    clock: &dyn Clock,
) -> (Party, PrivatePrekeys) {
    let device_id = step(DeviceId::new(1), "a device id");
    let account = Account::for_device(seed, device_id, RegistrationId::generate());
    let key = step(
        DeviceAuthKey::generate_hedged(root_key, clock),
        "a device key",
    );
    let networks = step(network_ids(&[NETWORK.to_vec()]), "the network ids");
    let records = step(
        first_records(&account, &key, networks, clock, creation),
        "the records",
    );
    let party = party(
        account,
        key,
        records.identity_doc,
        records.device_list,
        &records.device_bundle,
    );
    (party, records.private_prekeys)
}

/// The second device (id 2) of the account that `first` belongs to, read again from the
/// `displayed` seed: the list that the first device signed, joined with the key of the new
/// device by the own-list signer (the listing of a recovery from the displayed seed, which gives
/// the key the id 2 that a linking would give), and the bundle of the new device. There is one
/// creation witness for one account, so this device has no first records of its own.
fn second_device(
    first: &Party,
    displayed: &str,
    root_key: &RootKey,
    clock: &dyn Clock,
) -> (Party, PrivatePrekeys) {
    let (seed, mut grant) = step(ListingGrant::of_typed_seed(displayed), "the displayed seed");
    let unit = step(grant.take().ok_or("no unit"), "a listing unit");
    let device_id = step(DeviceId::new(2), "a device id");
    let account = Account::for_device(seed, device_id, RegistrationId::generate());
    let key = step(
        DeviceAuthKey::generate_hedged(root_key, clock),
        "a device key",
    );
    let account_id = step(account.account_id(), "the account id");
    let doc = step(
        VerifiedIdentityDoc::verify(&first.identity_doc, &account_id, None, None),
        "the identity document",
    );
    let kept = step(
        VerifiedOwnList::verify(first.device_list.clone(), doc.keys()),
        "the first device list",
    );
    let join = step(VerifiedJoin::of(&account_id, &[&kept]), "the join");
    let key_public = step(key.public_key(), "the device public key");
    let signed = step(
        sign_own_list(
            &account,
            &join,
            &[],
            GrantedChange::TypedSeed(TypedSeedListChange::ListRecovering(key_public), unit),
        ),
        "the second device list",
    );
    let bundle = step(
        recovery_bundle(
            &step(account.signing_device(&key), "the signing device"),
            1,
            clock,
        ),
        "the bundle",
    );
    let device_list = signed.into_intended().without_exemption().into_bytes();
    let party = party(
        account,
        key,
        first.identity_doc.clone(),
        device_list,
        &bundle.device_bundle,
    );
    (party, bundle.private_prekeys)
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
        let (receiver_seed, receiver_creation, receiver_text) = creation_account();
        let (other_seed, other_creation, _) = creation_account();
        let (receiver, receiver_prekeys) =
            first_device(receiver_seed, receiver_creation, &root_key, clock.as_ref());
        let other_account = first_device(other_seed, other_creation, &root_key, clock.as_ref());
        let own_device = second_device(&receiver, &receiver_text, &root_key, clock.as_ref());
        let mut table = Table::default();

        let text = OutgoingPayload::text(b"first", &TEXT_ID, TEXT_SENT_MS);
        let to_other = first_message(&receiver, &other_account.0, &text, &mut table, &clock);

        let write_key = step(
            MailboxWriteKey::generate(&root_key, clock.as_ref()),
            "the write key",
        );
        let network = step(NetworkId::new(NETWORK.to_vec()), "the network id");
        let node = step(GrantNode::new(b"node-a"), "the grant node");
        let grant = WriteGrant::new(network, MailboxId::new([0x31; 32]), &write_key, 1, node);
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
        let mut session = step(
            Session::import_stored(
                &sender.table,
                &identity,
                keys,
                account.device_id(),
                account.registration_id(),
                &self.receiver.peer,
                Arc::clone(&self.clock),
            ),
            "the import of the sender's record",
        )
        .unwrap_or_else(|| harness_fault("the sender holds no record of the receiver"));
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
