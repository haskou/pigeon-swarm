// SPDX-License-Identifier: AGPL-3.0-only
//! The accounts and the records the tests of the message requests plant: real identity keys and
//! signed identity documents (the store derives the account of a contact from its document), the
//! records of every family that an account has, and the rows that name them.

use std::collections::BTreeSet;

use pigeon_core::base_key_list::{AccountBaseKeyCap, REQUEST_BASE_KEY_CAP, base_key_room};
use pigeon_core::history::row_id::RowId;
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::message_requests::AccountBytes;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::Admission;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::hex;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
use pigeon_crypto::mothers::{self, device_auth_public_key};
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;
use pigeon_store_charter::StoreCharter;

use crate::contacts::{ContactRecord, SignedRecord};
use crate::database::{Database, RawRecords};
use crate::kept_nodes::{self, KeptNodes};
use crate::message_requests::{self, ArrivedText, RequestHead, RequestName, keep_text_in, names};
use crate::outbox::{NewUnsentText, QueuedCopy, Route, SealedBlob, enqueue_in, store_unsent_in};
use crate::seen_base_keys::{self, BaseKeyEntry, KeyList, insert_listed_in, read_list_in};
use crate::seen_messages::{self, Insert, OwedAck, Seen};
use crate::test_fixture::{Profile, remote_device};
use crate::{
    contact_device_notices, contacts, correspondents, grant_fanout, history, public_profiles,
    received_grants, sessions,
};

/// The clock of the tests, unix seconds.
pub(super) const NOW: u64 = 1_800_000_000;

/// Every family of records that names an account, by the prefix of its record names.
pub(super) const FAMILIES: [&str; 19] = [
    "contact.v1.",
    "contact.tombstone.v1.",
    "contact.profile.v1.",
    "contact.device_notices.v1.",
    "correspondent.v1.",
    "heard-from.v1.",
    "trust.v1.",
    "kept-nodes.v1.",
    "grant.v1.",
    "linking.fanout.v1.",
    "history.v1.",
    "outbox.q.v1.",
    "outbox.s.v1.",
    "outbox.t.v1.",
    "outbox.u.v1.",
    "session.v1.",
    "message-request.v1.a.",
    "message-request.v1.t.",
    "seen-base-key.list.v1.",
];

/// An account with real keys: its id, the key its contact is pinned to and its signed document.
pub(crate) struct Stranger {
    pub(crate) seed: Vec<u8>,
    pub(crate) account: AccountId,
    pin: IdentityPqPublicKey,
    document: Vec<u8>,
}

impl Stranger {
    /// The account of `number`: one seed, one account.
    pub(crate) fn new(number: u8) -> Self {
        let mut seed = mothers::provisioning_a().to_vec();
        seed[0] = b'a' + number / 26;
        seed[1] = b'a' + number % 26;
        let parsed = Seed::from_provisioning(&seed).unwrap();
        let (identity, identity_pq) = (parsed.identity().unwrap(), parsed.identity_pq().unwrap());
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let keys = signer.keys();
        Self {
            seed,
            account: *keys.account_id(),
            pin: keys.identity_pq_public_key().clone(),
            document: signer.identity_doc(1, Vec::new(), None).unwrap(),
        }
    }

    /// The account as the bytes a request names.
    pub(super) fn bytes(&self) -> AccountBytes {
        *self.account.as_bytes()
    }

    /// The contact record of the account, as a first message of it writes it.
    pub(crate) fn contact(&self) -> ContactRecord {
        ContactRecord::new(
            &self.account,
            self.pin.clone(),
            SignedRecord::new(1, self.document.clone()).unwrap(),
            SignedRecord::new(1, b"list".to_vec()).unwrap(),
        )
    }

    /// The hex digits that end every record name of the account.
    pub(super) fn digits(&self) -> String {
        hex::encode(self.account.as_bytes())
    }
}

/// The key of a base key of fill `fill` with the prekey pair (7, 9).
pub(super) fn entry(fill: u8) -> BaseKeyEntry {
    let mut base_key = [fill; BASE_KEY_BYTES];
    base_key[0] = 0x05;
    BaseKeyEntry::new_for_tests(7, 9, base_key)
}

/// The entries `1..=count`, ascending.
pub(super) fn entries(count: usize) -> Vec<BaseKeyEntry> {
    assert!(count <= REQUEST_BASE_KEY_CAP);
    (1..=u8::try_from(count).unwrap()).map(entry).collect()
}

/// Stores the seen-base-key row of `entry` alone, with no list.
pub(super) fn plant_seen_row(database: &Database, entry: &BaseKeyEntry) {
    database
        .transaction(|transaction| seen_base_keys::insert_in(transaction, entry))
        .unwrap();
}

/// Whether the seen-base-key row of `entry` is stored.
pub(super) fn seen_row_is_stored(database: &Database, entry: &BaseKeyEntry) -> bool {
    database
        .transaction(|transaction| seen_base_keys::contains_in(transaction, entry))
        .unwrap()
}

/// The entries the list of `account` holds, empty for an account with none.
pub(super) fn listed_keys(database: &Database, account: &AccountBytes) -> KeyList {
    database
        .transaction(|transaction| seen_base_keys::list_in(transaction, account))
        .unwrap()
}

/// Lists `key` under `account` and stores its row, as the commit of a first message does: the
/// facts are read, the room is decided and the room is applied.
pub(super) fn list_key(database: &Database, account: &AccountBytes, key: &BaseKeyEntry) {
    database
        .transaction(|transaction| {
            let read = read_list_in(transaction, account, AccountBaseKeyCap::FULL)?;
            let room = base_key_room(AccountBaseKeyCap::FULL, read).expect("the list has room");
            insert_listed_in(transaction, room, key)
        })
        .unwrap();
}

/// The contact of `stranger`, a head first seen at `first_seen` with `tombstone_removed`, and a
/// list of `keys` whose seen-base-key rows are stored: a message request as a first message
/// leaves it.
pub(crate) fn plant_request(
    database: &Database,
    stranger: &Stranger,
    first_seen: u64,
    tombstone_removed: bool,
    keys: &[BaseKeyEntry],
) {
    contacts::replace(database, &stranger.account, None, &stranger.contact()).unwrap();
    let account = stranger.bytes();
    database
        .transaction(|transaction| {
            message_requests::write_head_in(
                transaction,
                &account,
                &RequestHead::new(first_seen, tombstone_removed),
            )
        })
        .unwrap();
    for key in keys {
        list_key(database, &account, key);
    }
}

/// A row of every family of `stranger` besides the contact and the request: a session row of a
/// device, notices, a cached profile, a trust record, kept nodes, a grant, a fan-out record, a
/// conversation and a queued control copy.
pub(super) fn plant_other_families(profile: &Profile, stranger: &Stranger, tag: u8) {
    let database = &profile.database;
    let digits = stranger.digits();
    let device = remote_device(&stranger.seed, 1, device_auth_public_key());
    let address = SessionRecordAddress::of(&device).unwrap();
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &sessions::row_name(&address), &[7; 100])
        })
        .unwrap();
    contact_device_notices::plant_row_for_a_test(database, &stranger.account, b"notices").unwrap();
    public_profiles::replace_contact(
        database,
        &stranger.account,
        None,
        &SignedRecord::new(1, b"profile".to_vec()).unwrap(),
    )
    .unwrap();
    correspondents::trust::plant_row_for_a_test(database, &stranger.account, &[1, 1, 0, 0])
        .unwrap();
    received_grants::plant_row_for_a_test(
        database,
        &format!("grant.v1.{digits}.{}.7075626c6963", "01".repeat(32)),
        b"grant",
    )
    .unwrap();
    let nodes = KeptNodes::new(vec![b"node".to_vec()]).unwrap();
    database
        .transaction(|transaction| {
            kept_nodes::set_in(transaction, &stranger.account, &nodes)?;
            grant_fanout::add_pending_in(transaction, stranger.account.as_bytes())?;
            history::record_sent(
                transaction,
                &HistorySettings::default(),
                &stranger.account,
                1,
                b"hello",
                &crate::history::SentRow::to_one_device(),
            )?;
            let mut id = [0xEE; 16];
            id[0] = tag;
            let copy = QueuedCopy::new(
                MessageId::from_bytes(id),
                NOW,
                Route::Mailbox { network: vec![1] },
                Attempt::Control,
                SealedBlob::for_tests(&[1, 2, 3]),
            )
            .unwrap();
            enqueue_in(
                transaction,
                &OutboxSettings::default(),
                &address,
                &copy,
                Admission::Control,
            )?;
            let unsent = NewUnsentText {
                id: RowId::from_bytes([tag; 16]),
                time_ms: NOW * 1_000,
                network: b"public",
                text: b"not sent yet",
            };
            store_unsent_in(
                transaction,
                &OutboxSettings::default(),
                &stranger.account,
                &unsent,
                None,
            )
        })
        .unwrap();
}

/// The rows of every family but the sessions whose name holds `stranger`, with their values.
pub(super) fn rows_of(database: &Database, stranger: &Stranger) -> Vec<(String, Vec<u8>)> {
    let digits = stranger.digits();
    FAMILIES
        .iter()
        .filter(|prefix| **prefix != "session.v1.")
        .flat_map(|prefix| database.names_with_prefix(prefix).unwrap())
        .filter(|name| name.contains(&digits))
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// Keeps one text with the request of `stranger`.
pub(crate) fn plant_text(database: &Database, stranger: &Stranger) {
    let text = ArrivedText {
        time_ms: NOW * 1_000,
        device_key_hash: &[7; 32],
        device_id: DeviceId::new(1).unwrap(),
        text: b"may I write to you?",
    };
    let kept = database
        .transaction(|transaction| keep_text_in(transaction, &stranger.bytes(), &text))
        .unwrap();
    assert!(kept);
}

/// The bytes of the session rows of `stranger`.
pub(super) fn session_bytes_of(database: &Database, stranger: &Stranger) -> u64 {
    database
        .transaction(|transaction| sessions::account_bytes_in(transaction, &stranger.account))
        .unwrap()
}

/// The accepted-correspondent record of `stranger`.
pub(super) fn accept(database: &Database, stranger: &Stranger) {
    correspondents::add_for_a_test(database, &stranger.account).unwrap();
}

/// A revoked-key entry of device `id`.
pub(super) fn revoked_key(id: u8) -> (DeviceId, DeviceAuthPublicKey) {
    (DeviceId::new(id).unwrap(), device_auth_public_key())
}

/// Gives the stored contact of `stranger` the revoked keys `revoked`, which are in the order of
/// their bytes.
pub(super) fn plant_revoked_keys(
    database: &Database,
    stranger: &Stranger,
    revoked: Vec<(DeviceId, DeviceAuthPublicKey)>,
) {
    let held = contacts::load(database, &stranger.account)
        .unwrap()
        .expect("the contact of the request");
    let added_at = revoked.iter().map(|(_, key)| (*key, 1)).collect();
    let state = StoredReloadState::from_store(
        &stranger.account,
        revoked,
        None,
        0,
        0,
        added_at,
        &StoreCharter::mint(),
    )
    .unwrap();
    let revoking = held.clone().with_reload_state(state).unwrap();
    contacts::replace(database, &stranger.account, Some(&held), &revoking).unwrap();
}

/// Puts one revoked device key that is not canonical into the stored contact of `stranger`: its bit
/// 255 is set, so the layout of the record reads back and only a full read refuses it.
pub(super) fn plant_bad_device_key(database: &Database, stranger: &Stranger) {
    let (device_id, key) = revoked_key(9);
    plant_revoked_keys(database, stranger, vec![(device_id, key)]);
    let name = format!("contact.v1.{}", stranger.digits());
    let mut record = database.get(&name).unwrap().unwrap().to_vec();
    let bytes = key.serialize();
    let at = record
        .windows(bytes.len())
        .position(|window| window == bytes)
        .expect("the record holds the key");
    record[at + bytes.len() - 1] |= 0x80;
    contacts::plant_bytes_for_a_test(database, &name, &record).unwrap();
}

/// Puts a tombstone beside the stored contact of `stranger`, which no writer of the store does.
pub(super) fn plant_tombstone_beside(database: &Database, stranger: &Stranger) {
    let name = format!("contact.tombstone.v1.{}", stranger.digits());
    database
        .transaction(|transaction| RawRecords::put(transaction, &name, &[1; 3]))
        .unwrap();
}

/// The message id whose bytes all hold `number`.
pub(super) fn message_id(number: u8) -> MessageId {
    MessageId::from_bytes([number; 16])
}

/// An owed seen entry of (`stranger`, `message_id(number)`), as the receive of a text of a request
/// stores it: first seen at [`NOW`], owed to device 1 of the key hash `[7; 32]`.
pub(super) fn plant_owed(database: &Database, stranger: &Stranger, number: u8) {
    let owed = OwedAck::new(NOW, NOW * 1000, [7; 32], DeviceId::new(1).unwrap(), vec![1]);
    let added = database
        .transaction(|transaction| {
            seen_messages::insert_owed_in(
                transaction,
                &stranger.account,
                &message_id(number),
                &owed,
            )
        })
        .unwrap();
    assert_eq!(added, Insert::Added);
}

/// What the set of seen ids holds for (`stranger`, `message_id(number)`).
pub(super) fn seen_entry(database: &Database, stranger: &Stranger, number: u8) -> Option<Seen> {
    database
        .transaction(|transaction| {
            seen_messages::lookup_in(transaction, &stranger.account, &message_id(number))
        })
        .unwrap()
}

/// The name of the request of `stranger`, by the head that is stored now.
pub(super) fn request_name(database: &Database, stranger: &Stranger) -> RequestName {
    let head = database.get(&names::head(&stranger.bytes())).unwrap();
    RequestName::of_stored(stranger.bytes(), &head.expect("the account has a head"))
}

/// The names of all the requests that are stored now, a damaged one included.
pub(crate) fn every_request_name(database: &Database) -> BTreeSet<RequestName> {
    database
        .names_with_prefix(names::HEAD_PREFIX)
        .unwrap()
        .into_iter()
        .filter_map(|name| {
            let head = database.get(&name).unwrap().unwrap();
            Some(RequestName::of_stored(names::parse_head(&name)?, &head))
        })
        .collect()
}

/// Every row of the database whose name holds `digits`, with its value, whatever its family.
pub(super) fn every_row_naming(database: &Database, digits: &str) -> Vec<(String, Vec<u8>)> {
    let mut rows: Vec<(String, Vec<u8>)> = database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .filter(|name| name.contains(digits))
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect();
    rows.sort();
    rows
}

/// Makes the account of `stranger` a correspondent while its head stays, as a damaged profile or
/// a racing write could leave it.
pub(super) fn accepted_with_its_head_kept(database: &Database, stranger: &Stranger) {
    let head = database
        .transaction(|transaction| message_requests::head_in(transaction, &stranger.bytes()))
        .unwrap()
        .unwrap();
    accept(database, stranger);
    database
        .transaction(|transaction| {
            message_requests::write_head_in(transaction, &stranger.bytes(), &head)
        })
        .unwrap();
}
