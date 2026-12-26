// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of opening a profile whose capped families are all full (ADR 0028 section 2.10,
//! "Cost of the whole open"): the chat history, the outbox (unsent, queued, pending, awaiting and
//! finished records), the seen message ids with their counters, total, watermarks and floor,
//! the message requests of strangers with their texts and the one accepted account that holds the
//! most seen base keys, and accepted contacts at the largest record, one for each row of a conversation page
//! (`contact_reads.rs`). `Database::open` reads and checks every row (ADR 0002 section 2.12), so the unlock
//! time is the sum of the families. Every family is filled through the public writers of
//! `pigeon-store`, once at the default outbox caps and once at the range maximum of each cap, the
//! file is reopened five times, and the median of the opens is printed with the time of one
//! batched read of the delivery states of 50 messages (the newest, whose copies are the largest
//! queued ones), of one send and of the check of a message copy at the filled caps, and of the
//! pages of the history (`states_of_rows`) and of the conversation list in the shapes of
//! `page_shapes`: rows that list queued copies, whose state is in their names, and rows that list
//! 127 copies each that a node took, whose state is in a record of each. Printed, never asserted
//! (a wall clock is not a test oracle). A fill takes about 40 minutes, so it runs by hand with the
//! profile files in memory (`TMPDIR` on a tmpfs, where a commit costs no sync); the command is in
//! ADR 0028 section 2.10. The asserts are on what the fill built.
//!
//! The fill and the measurement of a full profile are two tests: `fill_a_profile_to_*` keeps the
//! filled profile in the folder that `OPEN_COST_KEPT` names, and `measure_the_open_of_*` measures a
//! copy of it in a few minutes, as often as wanted. The keys of a kept profile are random and lie
//! beside it, wrapped under a password that is in this file: the profile holds only made-up rows, and
//! the folder is deleted after the figures were read.
//!
//! The fill of the two full-profile rows holds the own account at its maximum too (`own_reads.rs`):
//! the observed set of 1 024 keys with its anchor, the own-device notices (ADR 0027 section 2.4)
//! and a session of the own account, for which the sweep at the open reads the observed set.
//! `measure_the_open_cost_of_the_own_device_notices` gives the delta of the notices alone and the
//! time of each call on them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod contact_reads;
mod own_reads;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use self::contact_reads::{
    CONTACT_ACCOUNT_BASE, accepted_contacts_in_fill, fill_accepted_contacts, print_contact_reads,
};
use self::own_reads::{fill_own_account, print_own_reads};
use crate::own_records::own_device_notices::planted::{Planted, Subject, record as planted_record};
use pigeon_core::base_key_list::{
    ACCOUNT_BASE_KEY_CAP, AccountBaseKeyCap, REQUEST_BASE_KEY_CAP, base_key_room,
};
use pigeon_core::history::row_id::RowId;
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::message_requests::{
    AccountBytes, REQUEST_CAP, REQUEST_TEXT_BYTES, SESSION_BYTES_BOUND,
};
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::{OutboxSettings, OutboxValues};
use pigeon_core::outbox::state::{Admission, Trigger};
use pigeon_core::outbox::{MAX_QUEUED_VALUE_BYTES, MESSAGE_ID_LEN, MessageId};
use pigeon_core::seen_messages::watermark::WATERMARK_CAP;
use pigeon_core::seen_messages::{EXPIRY, TOTAL_CAP};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::{IdentityPqKey, IdentityPqPublicKey};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::observation::{
    notice::{NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind},
    transition::ObservedTransition,
};
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::{WrappedRootKey, unlock_password_only_for_tests};
use pigeon_crypto::mothers;
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordStore as _};
use pigeon_crypto::session::seen_base_key::SeenBaseKey;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::create_new_private;
use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, Extension, IdentityDoc, IdentityRecordFields as _,
    MAX_CAPABILITIES, MAX_DEVICE_ENTRIES, MAX_DEVICE_ID, MAX_EXTENSION_BYTES, MAX_EXTENSIONS,
    MAX_NETWORK_ID_BYTES, MAX_NETWORKS, NetworkId, RecordExtras, RecordSignature, Signed,
};
use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::contacts::{
    ContactRecord, KeyAddedAt, MAX_ALLOWED_PAIRS, MAX_REVOKED_KEYS, MAX_SIGNED_RECORD_BYTES,
    ReloadPair, SignedRecord,
};
use pigeon_store::database::{Database, Transaction};
use pigeon_store::error::{HistoryError, SessionError, StoreError};
use pigeon_store::history::{self, CONVERSATION_PAGE_ROWS};
use pigeon_store::key_files::KeyFile;
use pigeon_store::message_requests::{
    self, ArrivedText, DeleteAllError, DeletedRequests, REQUEST_PAGE_ROWS, RequestHead,
    RequestName, keep_text_in, write_head_in,
};
use pigeon_store::outbox::{
    NewUnsentText, PendingCopy, QueuedCopy, Route, SealedBlob, check_room, enqueue_in, finish_in,
    keep_pending_in, states_of_copies, store_unsent_in,
};
use pigeon_store::own_device_notices::{self, ChangeId, StoredNotice};
use pigeon_store::seen_base_keys::{BaseKeyEntry, ENTRY_LEN, insert_listed_in, read_list_in};
use pigeon_store::seen_messages::{Insert, OwedAck, insert_owed_in, sweep};
use pigeon_store::sessions::{SessionRows, account_bytes_in};
use pigeon_store::{contact_device_notices, contacts, correspondents};

use crate::history::support::{account_number, seed_bytes, store_real_contact};
use crate::shared::{
    Holding, Profile, new_database, real_key_file, remote_device, reopen, with_environment,
};

/// How many times the profile is reopened; the median of the opens is the figure.
const REOPENS: usize = 5;

/// How many messages the batched read of delivery states covers after the reopen: the default
/// history page, 50 messages, each of which shows the state of its copy (ADR 0028 section 2.10,
/// "Values").
const STATE_CALLS: usize = 50;

/// The accounts and devices that hold outbox rows, so no per-device or per-account cap refuses a
/// fill before the total does.
const OUTBOX_ACCOUNTS: u32 = 16;
const DEVICES_PER_ACCOUNT: u8 = 4;

/// The outbox account of the contact of `MAX_ROW_COPIES` devices, after the accounts above.
const WIDE_ACCOUNT: u32 = OUTBOX_ACCOUNTS;

/// The copies that a page of `STATE_CALLS` rows lists when each send reached `MAX_ROW_COPIES`
/// devices.
const WIDE_COPIES: usize = STATE_CALLS * MAX_ROW_COPIES;

/// Rows that one transaction of a fill writes.
const ROWS_PER_TRANSACTION: usize = 100;

/// The room the sizing of the large copies keeps for each small row: a queued copy of a
/// three-byte blob and a one-byte network id stores 52 bytes, a pending row fewer.
const SMALL_ROW_ALLOWANCE_BYTES: usize = 64;

/// The seen-message fill: cohorts of `COHORT` accounts that hold `TOTAL_CAP / COHORT` entries each
/// fill the set, `DRIVERS` accounts then add `COHORT` entries so that every cohort account gives
/// one entry up (one watermark each), and a sweep empties the set for the next cohort. The first
/// entry of every cohort account carries `EVICTED_SENDER_MS`, above every floor, so the sweeps
/// never cover its watermark; the last step fills the set with one entry for each of `TOTAL_CAP`
/// other accounts (one counter each).
const COHORT: u32 = 2048;
/// The variable that sets how many cohorts the fill of the seen message ids writes, for a short
/// trial of the measurement; its figures are no figures of the full profile. Unset, all of them.
const COHORTS_VARIABLE: &str = "OPEN_COST_COHORTS";
const DRIVERS: u32 = 128;
const FIRST_SEEN: u64 = 1_700_000_000;
const SWEEP_AT_MS: u64 = (FIRST_SEEN + EXPIRY.as_secs() + 1) * 1_000;
const BASE_SENDER_MS: u64 = 1_800_000_000_000;
const EVICTED_SENDER_MS: u64 = 1_900_000_000_000;
const COHORT_SENDER_SPAN_MS: u64 = 100_000;

/// The clock of the outbox rows, in unix seconds.
const NOW: u64 = 1_800_000_000;

/// A message id whose first eight bytes are `number`.
fn id_of(number: u64) -> MessageId {
    let mut bytes = [0xEE; MESSAGE_ID_LEN];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn count(database: &Database, prefix: &str) -> usize {
    database.names_with_prefix(prefix).unwrap().len()
}

/// The bytes of the stored values whose name begins with `prefix`.
fn stored_bytes(database: &Database, prefix: &str) -> usize {
    let names = database.names_with_prefix(prefix).unwrap();
    names.iter().map(|name| value_len(database, name)).sum()
}

fn settings_with(change: impl FnOnce(&mut OutboxValues)) -> OutboxSettings {
    let mut values = OutboxValues::default();
    change(&mut values);
    OutboxSettings::new(values).unwrap()
}

/// The settings with every cap that sizes a family at the top of its range.
fn range_maxima() -> OutboxSettings {
    settings_with(|values| {
        values.per_device = 1024;
        values.per_account = 4096;
        values.total = 8192;
        values.bytes = 32 * 1024 * 1024;
        values.terminal_total = 4096;
        values.awaiting_per_account = 8192;
        values.awaiting_total = 16_384;
    })
}

/// Fills the history to its profile bound: two conversations of texts of 4 KiB, the shape that
/// measured the longest open of a full history, then one-byte texts until the bound refuses one
/// more.
fn fill_history(database: &Database) {
    let settings = HistorySettings::default();
    let accounts = [
        *mothers::account_keys_a().unwrap().account_id(),
        *mothers::account_keys_b().unwrap().account_id(),
    ];
    for text in ["a".repeat(4096), "a".to_owned()] {
        for account in &accounts {
            loop {
                let full = database
                    .transaction(|transaction| {
                        for _ in 0..500 {
                            match history::record_sent(
                                transaction,
                                &settings,
                                account,
                                1,
                                text.as_bytes(),
                                &pigeon_store::history::SentRow::to_one_device(),
                            ) {
                                Ok(_) => {}
                                Err(StoreError::History(HistoryError::HistoryFull(_))) => {
                                    return Ok::<_, StoreError>(true);
                                }
                                Err(other) => return Err(other),
                            }
                        }
                        Ok(false)
                    })
                    .unwrap();
                if full {
                    break;
                }
            }
        }
    }
}

/// One entry of a seen-message fill: its account, id number and sender time.
struct SeenEntry<'a> {
    account: &'a AccountId,
    number: u32,
    first_seen: u64,
    sender_time_ms: u64,
}

fn insert_seen(transaction: &Transaction<'_>, entry: &SeenEntry<'_>) -> Result<(), StoreError> {
    let owed = OwedAck::new(
        entry.first_seen,
        entry.sender_time_ms,
        [0x44; 32],
        DeviceId::new(3).unwrap(),
        vec![1; 255],
    );
    let inserted = insert_owed_in(
        transaction,
        entry.account,
        &id_of(u64::from(entry.number)),
        &owed,
    )?;
    assert_eq!(inserted, Insert::Added);
    Ok(())
}

/// Writes `entries` in transactions of `per_transaction` inserts.
fn insert_seen_entries<'a>(
    database: &Database,
    entries: impl Iterator<Item = SeenEntry<'a>>,
    per_transaction: usize,
) {
    let mut entries = entries.peekable();
    while entries.peek().is_some() {
        database
            .transaction(|transaction| {
                for entry in entries.by_ref().take(per_transaction) {
                    insert_seen(transaction, &entry)?;
                }
                Ok::<_, StoreError>(())
            })
            .unwrap();
    }
}

/// Fills the seen message ids to `TOTAL_CAP` entries of `TOTAL_CAP` accounts (one counter each),
/// with `WATERMARK_CAP` watermarks of other accounts and a floor, through `insert_owed_in` (the
/// largest stored form of an entry, 306 bytes) and `sweep` only.
fn fill_seen(database: &Database) {
    let total = u32::try_from(TOTAL_CAP).unwrap();
    let cohorts = env_number(COHORTS_VARIABLE)
        .unwrap_or_else(|| u32::try_from(WATERMARK_CAP).unwrap() / COHORT);
    assert_eq!(total % COHORT, 0);
    let pq_hash = *mothers::account_keys_a().unwrap().pq_key_hash();
    let started = Instant::now();
    let accounts: Vec<AccountId> = (0..cohorts * COHORT + DRIVERS + total)
        .map(|number| account_number(b'a', number, &pq_hash))
        .collect();
    let (cohort_accounts, rest) = accounts.split_at((cohorts * COHORT) as usize);
    let (driver_accounts, final_accounts) = rest.split_at(DRIVERS as usize);
    println!(
        "seen: derived {} accounts in {:?}",
        accounts.len(),
        started.elapsed()
    );
    for (cohort, members) in cohort_accounts.chunks(COHORT as usize).enumerate() {
        let span_start = BASE_SENDER_MS + cohort as u64 * COHORT_SENDER_SPAN_MS;
        let fill = (0..total).map(|position| {
            let entry = position / COHORT;
            SeenEntry {
                account: &members[(position % COHORT) as usize],
                number: entry,
                first_seen: FIRST_SEEN,
                sender_time_ms: if entry == 0 {
                    EVICTED_SENDER_MS
                } else {
                    span_start + u64::from(position)
                },
            }
        });
        let fill_started = Instant::now();
        insert_seen_entries(database, fill, 1_000);
        let filled = fill_started.elapsed();
        let evictions = (0..COHORT).map(|turn| SeenEntry {
            account: &driver_accounts[(turn % DRIVERS) as usize],
            number: 1_000 + turn,
            first_seen: FIRST_SEEN,
            sender_time_ms: span_start + u64::from(total + turn),
        });
        let eviction_started = Instant::now();
        insert_seen_entries(database, evictions, 128);
        let evicted = eviction_started.elapsed();
        let sweep_started = Instant::now();
        sweep(database, SWEEP_AT_MS).unwrap();
        println!(
            "seen: cohort {} of {cohorts}: fill {filled:?}, evictions {evicted:?}, sweep {:?}, at {:?}",
            cohort + 1,
            sweep_started.elapsed(),
            started.elapsed()
        );
    }
    let final_start = BASE_SENDER_MS + u64::from(cohorts) * COHORT_SENDER_SPAN_MS;
    let single = final_accounts
        .iter()
        .zip(0_u64..)
        .map(|(account, number)| SeenEntry {
            account,
            number: 0,
            first_seen: SWEEP_AT_MS / 1_000,
            sender_time_ms: final_start + number,
        });
    insert_seen_entries(database, single, 1_000);
    assert_eq!(count(database, "seen-message.v1.o."), TOTAL_CAP);
    assert_eq!(count(database, "seen-message.v1.n."), TOTAL_CAP);
    let watermarks = usize::try_from(cohorts * COHORT).unwrap();
    assert_eq!(count(database, "seen-message.v1.w."), watermarks);
    println!("seen: filled in {:?}", started.elapsed());
}

/// The outbox writers over the devices of the fill, one device after the other so every
/// per-device and per-account cap fills evenly.
struct Outbox {
    settings: OutboxSettings,
    /// The accounts of `devices`.
    accounts: Vec<AccountId>,
    devices: Vec<SessionRecordAddress>,
    next_id: u64,
    turn: usize,
    /// The ids of the queued copies of the largest stored size, in the order they were queued.
    large_ids: Vec<MessageId>,
    /// The devices of the contact of `MAX_ROW_COPIES` devices.
    wide_devices: Vec<SessionRecordAddress>,
    /// The ids of the copies to those devices that a node took, in the order they were sent.
    wide_ids: Vec<MessageId>,
    /// For each account of `devices`, the ids of its newest copies that await their
    /// acknowledgement.
    awaiting_ids: Vec<Vec<MessageId>>,
}

impl Outbox {
    /// The writers for `settings` over devices that all hold `key`, whose message ids start at
    /// `first_id`.
    fn new(settings: OutboxSettings, key: DeviceAuthPublicKey, first_id: u64) -> Self {
        let address = |account: u32, device: u8| {
            let seed = seed_bytes(b'o', account);
            SessionRecordAddress::of(&remote_device(&seed, device, key)).unwrap()
        };
        let accounts = (0..OUTBOX_ACCOUNTS)
            .map(|account| *remote_device(&seed_bytes(b'o', account), 1, key).account_id())
            .collect();
        let devices = (0..OUTBOX_ACCOUNTS)
            .flat_map(|account| (1..=DEVICES_PER_ACCOUNT).map(move |device| (account, device)))
            .map(|(account, device)| address(account, device))
            .collect();
        let wide_devices = (1..=MAX_DEVICE_ID)
            .map(|device| address(WIDE_ACCOUNT, device))
            .collect();
        Self {
            settings,
            accounts,
            devices,
            next_id: first_id,
            turn: 0,
            large_ids: Vec::new(),
            wide_devices,
            wide_ids: Vec::new(),
            awaiting_ids: vec![Vec::new(); OUTBOX_ACCOUNTS as usize],
        }
    }

    fn next_device(&mut self) -> SessionRecordAddress {
        self.turn += 1;
        self.devices[self.turn % self.devices.len()].clone()
    }

    fn next_id(&mut self) -> MessageId {
        self.next_id += 1;
        id_of(self.next_id)
    }

    /// A control copy of a blob of `blob_bytes` bytes under a network id of `network_bytes` bytes.
    fn control_copy(&mut self, network_bytes: usize, blob_bytes: usize) -> QueuedCopy {
        let id = self.next_id();
        QueuedCopy::new(
            id,
            NOW,
            Route::Mailbox {
                network: vec![1; network_bytes],
            },
            Attempt::Control,
            SealedBlob::for_tests(&vec![0x5A; blob_bytes]),
        )
        .unwrap()
    }

    /// A first text copy, as the sdk queues it after its history row.
    fn text_copy(&mut self) -> QueuedCopy {
        let id = self.next_id();
        QueuedCopy::new(
            id,
            NOW,
            Route::Mailbox {
                network: vec![1; MAX_NETWORK_ID_BYTES],
            },
            Attempt::First {
                history_index: self.next_id,
            },
            SealedBlob::for_tests(&[1, 2, 3]),
        )
        .unwrap()
    }

    /// Runs `rows` steps of `step` in transactions of `ROWS_PER_TRANSACTION`.
    fn batches(
        &mut self,
        database: &Database,
        rows: usize,
        mut step: impl FnMut(&mut Self, &Transaction<'_>),
    ) {
        let mut remaining = rows;
        while remaining > 0 {
            let batch = remaining.min(ROWS_PER_TRANSACTION);
            database
                .transaction(|transaction| {
                    for _ in 0..batch {
                        step(self, transaction);
                    }
                    Ok::<_, StoreError>(())
                })
                .unwrap();
            remaining -= batch;
        }
    }

    /// Queues one copy for `address`, a text under the message admission or a control copy, and
    /// has a node take it: a control copy ends at once, a text awaits its acknowledgement. Returns
    /// its id.
    fn queue_and_take(
        &mut self,
        transaction: &Transaction<'_>,
        address: &SessionRecordAddress,
        text: bool,
    ) -> MessageId {
        let (copy, admission) = if text {
            (self.text_copy(), Admission::Message)
        } else {
            (self.control_copy(1, 3), Admission::Control)
        };
        enqueue_in(transaction, &self.settings, address, &copy, admission).unwrap();
        take(transaction, &self.settings, address, copy.id());
        *copy.id()
    }

    /// Fills the finished records to their cap, less the ones of [`Self::fill_wide`].
    fn fill_terminal(&mut self, database: &Database) {
        let rows = self.settings.terminal_total() as usize - self.wide_finished();
        self.batches(database, rows, |outbox, transaction| {
            let address = outbox.next_device();
            outbox.queue_and_take(transaction, &address, false);
        });
        assert_eq!(count(database, "outbox.t.v1."), rows);
    }

    /// The copies of a page of `WIDE_COPIES` that cannot await their acknowledgement, because one
    /// account is at its cap with the others.
    fn wide_finished(&self) -> usize {
        WIDE_COPIES.saturating_sub(self.settings.awaiting_per_account() as usize)
    }

    /// Fills the awaiting records of one contact to the cap of an account, one copy for each of
    /// its `MAX_ROW_COPIES` devices in turn, after the older copies that ended already.
    fn fill_wide(&mut self, database: &Database) {
        let finished = self.wide_finished();
        let copies = finished + self.settings.awaiting_per_account() as usize;
        self.batches(database, copies, |outbox, transaction| {
            let sent = outbox.wide_ids.len();
            let address = outbox.wide_devices[sent % MAX_ROW_COPIES].clone();
            let id = outbox.queue_and_take(transaction, &address, sent >= finished);
            outbox.wide_ids.push(id);
        });
        assert_eq!(
            count(database, "outbox.t.v1."),
            self.settings.terminal_total() as usize
        );
    }

    /// Fills the awaiting records to the most the caps let a profile hold: text copies that a node
    /// took, up to the awaiting cap, and then a full queue of text copies that a node takes at
    /// once (a queued copy that a node took is never refused), so the family passes its cap by
    /// the queued total less the slot kept for a send.
    fn fill_awaiting(&mut self, database: &Database) {
        let cap = self.settings.awaiting_total() as usize;
        let missing = cap - 1 - count(database, "outbox.s.v1.");
        self.batches(database, missing, |outbox, transaction| {
            let address = outbox.next_device();
            outbox.queue_and_take(transaction, &address, true);
        });
        let queued_room = self.settings.total() as usize - 1;
        let mut queued = Vec::with_capacity(queued_room);
        self.batches(database, queued_room, |outbox, transaction| {
            let address = outbox.next_device();
            let copy = outbox.text_copy();
            enqueue_in(
                transaction,
                &outbox.settings,
                &address,
                &copy,
                Admission::Message,
            )
            .unwrap();
            let device = outbox.turn % outbox.devices.len();
            let account = device / usize::from(DEVICES_PER_ACCOUNT);
            outbox.awaiting_ids[account].push(*copy.id());
            queued.push((address, *copy.id()));
        });
        let mut queued = queued.into_iter();
        self.batches(database, queued_room, |outbox, transaction| {
            let (address, id) = queued.next().unwrap();
            take(transaction, &outbox.settings, &address, &id);
        });
        assert_eq!(
            count(database, "outbox.s.v1."),
            cap - 1 + queued_room,
            "the awaiting family at the most the caps let it hold"
        );
    }

    /// Fills the unsent texts to the half of the total and of the byte cap that they may take:
    /// texts of the largest size up to the bytes, one-byte texts up to the count. Returns the
    /// bytes they store.
    fn fill_unsent(&mut self, database: &Database) -> usize {
        let rows = self.settings.unsent_total() as usize;
        let bytes = usize::try_from(self.settings.unsent_bytes()).unwrap();
        let large =
            (bytes - SMALL_ROW_ALLOWANCE_BYTES * rows) / (MAX_NETWORK_ID_BYTES + MAX_TEXT_BYTES);
        let (longest, network) = (vec![b'a'; MAX_TEXT_BYTES], vec![1; MAX_NETWORK_ID_BYTES]);
        let mut stored = 0;
        self.batches(database, rows, |outbox, transaction| {
            let account = outbox.accounts[stored % outbox.accounts.len()];
            let new = NewUnsentText {
                id: RowId::from_bytes(*outbox.next_id().as_bytes()),
                time_ms: NOW * 1_000,
                network: if stored < large { &network } else { &[1] },
                text: if stored < large { &longest } else { b"a" },
            };
            store_unsent_in(transaction, &outbox.settings, &account, &new, None).unwrap();
            stored += 1;
        });
        assert_eq!(count(database, "outbox.u.v1."), rows);
        stored_bytes(database, "outbox.u.v1.")
    }

    /// Fills the queued and pending rows in the room that the unsent texts of `unsent_bytes` bytes
    /// leave: large copies up to the byte cap, small copies and pending texts up to the count cap,
    /// less the slot kept for a send.
    fn fill_queue(&mut self, database: &Database, unsent_bytes: usize) {
        let rows = (self.settings.total() - self.settings.unsent_total()) as usize - 1;
        let bytes = usize::try_from(self.settings.bytes()).unwrap() - unsent_bytes;
        let large = (bytes - SMALL_ROW_ALLOWANCE_BYTES * rows - 1024)
            / (MAX_QUEUED_VALUE_BYTES - SMALL_ROW_ALLOWANCE_BYTES);
        let pending = (rows - large) / 4;
        let queued_small = rows - large - pending;
        self.batches(database, queued_small, |outbox, transaction| {
            let address = outbox.next_device();
            let copy = outbox.control_copy(1, 3);
            enqueue_in(
                transaction,
                &outbox.settings,
                &address,
                &copy,
                Admission::Control,
            )
            .unwrap();
        });
        let mut kept = 0;
        while kept < pending {
            let items: Vec<(SessionRecordAddress, PendingCopy)> = (0..ROWS_PER_TRANSACTION
                .min(pending - kept))
                .map(|_| {
                    let address = self.next_device();
                    let id = self.next_id();
                    (address, PendingCopy::new(id, NOW, 0, vec![1]).unwrap())
                })
                .collect();
            kept += items.len();
            database
                .transaction(|transaction| keep_pending_in(transaction, &self.settings, &items))
                .unwrap();
        }
        for _ in 0..large {
            let address = self.next_device();
            let copy = self.control_copy(MAX_NETWORK_ID_BYTES, MAX_BLOB_BYTES);
            self.large_ids.push(*copy.id());
            database
                .transaction(|transaction| {
                    enqueue_in(
                        transaction,
                        &self.settings,
                        &address,
                        &copy,
                        Admission::Control,
                    )
                })
                .unwrap();
        }
        assert_eq!(
            count(database, "outbox.q.v1.") + count(database, "outbox.p.v1."),
            rows
        );
    }

    /// Fills every outbox family to its cap, the finished and awaiting records first: a text copy
    /// reads every awaiting name and every copy reads the queued names, so the order keeps the
    /// big families out of each other's way.
    fn fill(&mut self, database: &Database) {
        let started = Instant::now();
        self.fill_terminal(database);
        println!("outbox: finished records filled at {:?}", started.elapsed());
        self.fill_wide(database);
        println!("outbox: wide sends filled at {:?}", started.elapsed());
        self.fill_awaiting(database);
        println!("outbox: awaiting records filled at {:?}", started.elapsed());
        let unsent_bytes = self.fill_unsent(database);
        println!("outbox: unsent texts filled at {:?}", started.elapsed());
        self.fill_queue(database, unsent_bytes);
        println!(
            "outbox: queued and pending rows filled at {:?}",
            started.elapsed()
        );
    }

    /// The send of a user at the filled caps: the check before the seal, and the queueing of a
    /// control copy in its transaction under the one slot the fill kept. Returns the time of each.
    fn send(&mut self, database: &Database) -> (Duration, Duration) {
        let address = self.next_device();
        let copy = self.control_copy(1, 3);
        let check_started = Instant::now();
        check_room(database, &self.settings, &address, Admission::Control).unwrap();
        let check = check_started.elapsed();
        let enqueue_started = Instant::now();
        database
            .transaction(|transaction| {
                enqueue_in(
                    transaction,
                    &self.settings,
                    &address,
                    &copy,
                    Admission::Control,
                )
            })
            .unwrap();
        (check, enqueue_started.elapsed())
    }

    /// The check before the seal of a text copy at the filled caps, which reads every awaiting
    /// name; the awaiting family is over its cap, so the check refuses. Returns its time.
    fn message_check(&mut self, database: &Database) -> Duration {
        let address = self.next_device();
        let started = Instant::now();
        let checked = check_room(database, &self.settings, &address, Admission::Message);
        let elapsed = started.elapsed();
        assert!(checked.is_err(), "the awaiting family is over its cap");
        elapsed
    }
}

/// A node took copy `id` of `address`.
fn take(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    id: &MessageId,
) {
    finish_in(
        transaction,
        settings,
        address,
        id,
        Trigger::NodeAccepted,
        NOW,
    )
    .unwrap();
}

/// The ids of the finished records the fill wrote first: the copies a history page shows.
fn finished_ids() -> impl Iterator<Item = MessageId> {
    (1..).map(id_of)
}

/// Reopens the profile `REOPENS` times and returns the opens, sorted.
fn timed_opens(profile: &mut Profile) -> Vec<Duration> {
    let mut opens: Vec<Duration> = (0..REOPENS)
        .map(|_| {
            let started = Instant::now();
            profile.restart();
            started.elapsed()
        })
        .collect();
    opens.sort();
    opens
}

/// The number of records of each family, for the table of the ADR.
fn rows_of_families(database: &Database) -> String {
    [
        ("history", "history.v1."),
        ("unsent", "outbox.u.v1."),
        ("queued", "outbox.q.v1."),
        ("pending", "outbox.p.v1."),
        ("awaiting", "outbox.s.v1."),
        ("finished", "outbox.t.v1."),
        ("seen entries", "seen-message.v1.o."),
        ("seen counters", "seen-message.v1.n."),
        ("watermarks", "seen-message.v1.w."),
        ("correspondents", "correspondent.v1."),
    ]
    .into_iter()
    .chain(REQUEST_FAMILIES)
    .map(|(family, prefix)| format!("{family} {}", count(database, prefix)))
    .collect::<Vec<_>>()
    .join(", ")
}

/// The messages of the worst history page: the newest messages are the ones whose copies are
/// still queued, so the page is the `STATE_CALLS` most recent of the largest queued copies (about
/// 12.8 MiB of values), topped up with finished records when the fill queued fewer.
fn worst_page(outbox: &Outbox) -> Vec<MessageId> {
    let large = &outbox.large_ids;
    let mut page: Vec<MessageId> = large[large.len().saturating_sub(STATE_CALLS)..].to_vec();
    page.extend(finished_ids().take(STATE_CALLS - page.len()));
    page
}

/// Times one batched read of the delivery states of `ids`, which must all have a state.
fn time_states(database: &Database, ids: &[MessageId]) -> Duration {
    let started = Instant::now();
    let states = states_of_copies(database, ids).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(states.len(), ids.len());
    assert!(states.iter().all(|state| matches!(state, Ok(Some(_)))));
    elapsed
}

/// Replaces the conversation with the first account of the fill by `STATE_CALLS` sent rows of the
/// longest text, each pointing at one copy of `page`, and returns their ids: the worst page of a
/// front end that asks the delivery of its messages by the id of their rows. The history stays
/// within its bound, which the removed conversation had held.
fn plant_worst_rows(database: &Database, page: &[MessageId]) -> Vec<RowId> {
    let account = *mothers::account_keys_a().unwrap().account_id();
    database
        .transaction(|transaction| {
            history::delete_conversation(transaction, &account, &OutboxSettings::default(), NOW)
        })
        .unwrap();
    let text = "a".repeat(MAX_TEXT_BYTES);
    page.iter()
        .map(|copy| {
            let sent = history::SentRow {
                id: RowId::fresh(),
                devices: 1,
                copies: vec![(1, *copy)],
            };
            database
                .transaction(|transaction| {
                    history::record_sent(
                        transaction,
                        &HistorySettings::default(),
                        &account,
                        1,
                        text.as_bytes(),
                        &sent,
                    )
                })
                .unwrap();
            sent.id
        })
        .collect()
}

/// Times one batched read of the delivery of `ids`, each by the id of its row, which must all
/// have copies with a state.
fn time_rows(database: &Database, ids: &[RowId]) -> Duration {
    let started = Instant::now();
    let answers = history::states_of_rows(database, ids).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(answers.len(), ids.len());
    assert!(answers.iter().all(|answer| matches!(
        answer,
        Ok(history::RowDelivery::Copies { copies, .. })
            if copies.iter().all(|copy| matches!(copy.copy, history::CopyOfRow::State(_)))
    )));
    elapsed
}

/// The first account number of the contacts of the conversation page; the fill uses none of them.
const PAGE_ACCOUNT_BASE: u32 = 1 << 20;

/// The most devices one send reaches, and so the most copies one row lists.
const MAX_ROW_COPIES: usize = 127;

/// One shape of page: for each conversation, the copies that its newest sent row of the longest
/// text lists, one for each device.
struct PageShape {
    label: String,
    groups: Vec<Vec<MessageId>>,
}

impl PageShape {
    /// `copies` cut into `rows` groups of the same size, the last one shorter.
    fn spread(label: String, copies: &[MessageId], rows: usize) -> Self {
        let width = copies.len().div_ceil(rows);
        let groups = copies.chunks(width).map(<[_]>::to_vec).collect();
        Self { label, groups }
    }
}

/// The shapes of page that are timed: the queued copies that hold the most bytes, one for each
/// row, shared by the rows of a page of the conversation list and of the history, and all listed
/// by one row (a contact of `MAX_ROW_COPIES` devices that stay offline); then the pages whose
/// rows list the most copies that a node took: 50 rows of one contact that never acknowledges,
/// and one row for each of the contacts of a page of the conversation list.
fn page_shapes(outbox: &Outbox) -> Vec<PageShape> {
    let large = &outbox.large_ids;
    let large = &large[large.len().saturating_sub(MAX_ROW_COPIES)..];
    let page = worst_page(outbox);
    vec![
        PageShape {
            label: format!("one copy for each of {CONVERSATION_PAGE_ROWS} rows"),
            groups: page[..CONVERSATION_PAGE_ROWS]
                .iter()
                .map(|copy| vec![*copy])
                .collect(),
        },
        PageShape::spread(
            format!("the largest queued copies shared by {CONVERSATION_PAGE_ROWS} rows"),
            large,
            CONVERSATION_PAGE_ROWS,
        ),
        PageShape::spread(
            format!("the largest queued copies shared by {STATE_CALLS} rows"),
            large,
            STATE_CALLS,
        ),
        PageShape::spread(
            "the largest queued copies listed by one row".to_string(),
            large,
            1,
        ),
        PageShape::spread(
            format!("{MAX_ROW_COPIES} copies that a node took for each of {STATE_CALLS} rows"),
            &outbox.wide_ids[outbox.wide_ids.len() - WIDE_COPIES..],
            STATE_CALLS,
        ),
        PageShape {
            label: format!(
                "{MAX_ROW_COPIES} copies that a node took for each of {CONVERSATION_PAGE_ROWS} \
                 contacts"
            ),
            groups: outbox.awaiting_ids[..CONVERSATION_PAGE_ROWS]
                .iter()
                .map(|ids| ids[ids.len() - MAX_ROW_COPIES..].to_vec())
                .collect(),
        },
    ]
}

/// Plants one conversation for each group of `shape`, with an accepted contact and a newest sent
/// row of the longest text that lists the group as its copies; the contacts are `contacts`, the
/// ones of the fill at the largest record, and small ones numbered from `first_number` for the
/// groups after them. The conversation of the first account of the fill goes first, as in
/// [`plant_worst_rows`], so the planted rows have the room it held. Returns the accounts, newer
/// than every conversation of the fill, so they are the page.
fn plant_conversations(
    database: &Database,
    shape: &PageShape,
    contacts: &[AccountId],
    first_number: u32,
) -> Vec<AccountId> {
    let first = *mothers::account_keys_a().unwrap().account_id();
    database
        .transaction(|transaction| {
            history::delete_conversation(transaction, &first, &OutboxSettings::default(), NOW)
        })
        .unwrap();
    let text = "a".repeat(MAX_TEXT_BYTES);
    let small = |number| store_real_contact(database, number);
    contacts
        .iter()
        .copied()
        .chain((first_number..).map(small))
        .zip(&shape.groups)
        .map(|(account, group)| {
            let sent = history::SentRow {
                id: RowId::fresh(),
                devices: u8::try_from(MAX_ROW_COPIES).unwrap(),
                copies: (1..)
                    .zip(group)
                    .map(|(device, copy)| (device, *copy))
                    .collect(),
            };
            database
                .transaction(|transaction| {
                    history::record_sent(
                        transaction,
                        &HistorySettings::default(),
                        &account,
                        2,
                        text.as_bytes(),
                        &sent,
                    )
                })
                .unwrap();
            account
        })
        .collect()
}

/// The median of five timings of `read`.
fn median_of_five(mut read: impl FnMut() -> Duration) -> Duration {
    let mut times: Vec<Duration> = (0..5).map(|_| read()).collect();
    times.sort();
    times[2]
}

/// What `time_pages` measured for one shape: the page of the conversation list (none when the
/// shape has more rows than a page of it) and the delivery of the same rows by their ids.
struct PageTimes {
    label: String,
    rows: usize,
    conversations: Option<Duration>,
    by_id: Duration,
}

/// For each shape of page, plants it, then times the page of the conversation list (the contacts,
/// the newest rows and their delivery in one transaction) and the delivery of the same rows asked
/// by the lasting id of each (the page of the history), median of five each, and deletes the
/// conversations again.
fn time_pages(database: &Database, shapes: &[PageShape], contacts: &[AccountId]) -> Vec<PageTimes> {
    (PAGE_ACCOUNT_BASE..)
        .step_by(1000)
        .zip(shapes)
        .map(|(first_number, shape)| {
            let accounts = plant_conversations(database, shape, contacts, first_number);
            let rows = accounts.len();
            let read = |start: usize| {
                database
                    .transaction(|transaction| {
                        history::conversations_in(
                            transaction,
                            start,
                            CONVERSATION_PAGE_ROWS.min(rows - start),
                        )
                    })
                    .unwrap()
            };
            let ids: Vec<RowId> = (0..rows)
                .step_by(CONVERSATION_PAGE_ROWS)
                .flat_map(|start| {
                    let page = read(start);
                    let ids: Vec<RowId> = page.rows().iter().map(|row| row.newest().id()).collect();
                    ids
                })
                .collect();
            let conversations = (rows <= CONVERSATION_PAGE_ROWS).then(|| {
                median_of_five(|| {
                    let started = Instant::now();
                    let list = read(0);
                    let elapsed = started.elapsed();
                    assert_eq!(list.rows().len(), rows);
                    assert!(list.rows().iter().all(|row| matches!(
                        row.delivery(),
                        Some(Ok(history::RowDelivery::Copies { copies, .. }))
                            if copies.iter().all(|copy| matches!(copy.copy, history::CopyOfRow::State(_)))
                    )));
                    elapsed
                })
            });
            let by_id = median_of_five(|| time_rows(database, &ids));
            for account in &accounts {
                database
                    .transaction(|transaction| {
                        history::delete_conversation(
                            transaction,
                            account,
                            &OutboxSettings::default(),
                            NOW,
                        )
                    })
                    .unwrap();
            }
            PageTimes {
                label: shape.label.clone(),
                rows,
                conversations,
                by_id,
            }
        })
        .collect()
}

/// The rows of the largest page of the open requests at position `start`. Every request of the
/// fill reads back, so none is left out.
fn rows_of_the_request_page(database: &Database, start: usize) -> usize {
    let page = database
        .transaction(|transaction| message_requests::page_in(transaction, start, REQUEST_PAGE_ROWS))
        .unwrap();
    assert_eq!((page.left_out(), page.unreadable()), (0, 0));
    page.rows().len()
}

/// Prints what the open requests cost by their heads alone (what the order of the conversations
/// needs), the largest page of their list, which reads the contacts of that page, and the page at
/// the last position.
fn print_cost_of_the_request_list(label: &str, database: &Database) {
    let open = || {
        database
            .transaction(message_requests::open_accounts_in)
            .unwrap()
            .len()
    };
    let requests = open();
    let heads = median_of(|_| timed(open).1);
    let page_at = |start: usize| {
        let rows = REQUEST_PAGE_ROWS.min(requests - start);
        median_of(|_| {
            let (read, elapsed) = timed(|| rows_of_the_request_page(database, start));
            assert_eq!(read, rows, "every request of the page is listed");
            elapsed
        })
    };
    println!(
        "{label}: {requests} open requests: by their heads {heads:?}, a page of {} with their \
         contacts {:?}, the page at the last position {:?}",
        REQUEST_PAGE_ROWS.min(requests),
        page_at(0),
        page_at(requests.saturating_sub(1)),
    );
}

/// Prints the open plus the slowest page of `what` plus the larger send, and the room left below
/// the threshold.
fn print_room(label: &str, what: &str, sum: Duration) {
    let sum = millis(sum);
    println!(
        "{label}: open plus the slowest page of the {what} plus the larger of the two sends \
         {sum:.0} ms, room {:.0} ms",
        THRESHOLD_MS - sum
    );
}

/// Opens the profile five times, then times one batched read of the delivery states of the
/// worst page (`STATE_CALLS` messages whose copies are the largest queued ones) and of a page of
/// finished records, one send and the check before the seal of a message copy, and prints each
/// part and the sum with the worst page. The open of the sums holds the reads that the profile open
/// makes after `Database::open`: the notices about the contacts and the rows of the own account
/// `own`.
fn measure(
    label: &str,
    profile: &mut Profile,
    outbox: &mut Outbox,
    contacts: &[AccountId],
    own: &AccountId,
) {
    let opens = timed_opens(profile);
    let reads = print_contact_reads(label, &profile.database, 1)
        + print_own_reads(label, &profile.database, own);
    let median = opens[REOPENS / 2] + reads;
    let bytes = std::fs::metadata(&profile.path).unwrap().len();
    println!(
        "{label}: rows: {}; file of {bytes} bytes in {:?}",
        rows_of_families(&profile.database),
        profile.path.parent().unwrap().display()
    );
    let page = worst_page(outbox);
    let worst = time_states(&profile.database, &page);
    let finished: Vec<MessageId> = finished_ids().take(STATE_CALLS).collect();
    let cheap = time_states(&profile.database, &finished);
    let pages = time_pages(&profile.database, &page_shapes(outbox), contacts);
    print_cost_of_the_request_list(label, &profile.database);
    let planted = plant_worst_rows(&profile.database, &page);
    let rows = median_of_five(|| time_rows(&profile.database, &planted));
    let (check, enqueue) = outbox.send(&profile.database);
    let message_check = outbox.message_check(&profile.database);
    let send = check + enqueue;
    let larger = send.max(message_check);
    let by_id = pages.iter().map(|times| times.by_id).chain([rows]).max();
    let conversations = pages.iter().filter_map(|times| times.conversations).max();
    print_room(label, "history", median + by_id.unwrap() + larger);
    print_room(
        label,
        "conversations",
        median + conversations.unwrap() + larger,
    );
    let conversations = pages
        .into_iter()
        .map(|times| {
            let page = times.conversations.map_or_else(
                || "no conversation page".to_owned(),
                |page| format!("conversation page {page:?} -> {:?}", median + page + larger),
            );
            format!(
                "{}: {} rows, {page}, by their ids {:?} -> {:?}",
                times.label,
                times.rows,
                times.by_id,
                median + times.by_id + larger
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    println!(
        "{label}: open and the reads after it {median:?}, {REOPENS} opens (range {:?} to {:?}), \
         {STATE_CALLS} delivery \
         states in one batch: worst page (the largest queued copies) {worst:?}, finished records \
         {cheap:?}; one send {send:?} (check_room {check:?}, enqueue_in {enqueue:?}), check_room \
         of a message copy {message_check:?}; open plus worst page plus the larger of the two \
         sends {:?}; the same page by the id of {STATE_CALLS} rows of the longest text {rows:?}, \
         open plus that page plus the larger of the two sends {:?}; pages by shape, each with the \
         open plus the page plus the larger of the two sends: {conversations}",
        opens[0],
        opens[REOPENS - 1],
        median + worst + send.max(message_check),
        median + rows + send.max(message_check)
    );
}

/// The families of one message request, each with the prefix of its record names (ADR 0014
/// section 2.6.2, ADR 0021 section 2.7): the contact, the session rows of its devices, its
/// device notices, its head, its list of seen base keys and the rows that list names.
const REQUEST_FAMILIES: [(&str, &str); 6] = [
    ("contact", "contact.v1."),
    ("session rows", "session.v1."),
    ("device notices", "contact.device_notices.v1."),
    ("head", "message-request.v1.a."),
    ("base key list", "seen-base-key.list.v1."),
    ("seen base keys", "seen-base-key.v1."),
];

/// The variable that sets how many worst requests a fill holds; unset, the cap of the profile
/// (`REQUEST_CAP`). The candidates of the count are measured one after the other with it.
const REQUESTS_VARIABLE: &str = "OPEN_COST_REQUESTS";

/// The open and the sum of the default fill without any request, in milliseconds, from which the
/// delta test predicts the open and the sum at each candidate count. The values are the
/// default row of ADR 0028 section 2.10 before the requests, taken at 64 MiB of queued bytes and
/// with the page of copies asked by their message ids; a run of the default fill with
/// `OPEN_COST_REQUESTS=0` prints new ones, which these variables replace.
const BASELINE_OPEN_VARIABLE: &str = "OPEN_COST_BASELINE_OPEN_MS";
const BASELINE_SUM_VARIABLE: &str = "OPEN_COST_BASELINE_SUM_MS";
const BASELINE_OPEN_MS: f64 = 619.0;
const BASELINE_SUM_MS: f64 = 779.0;

/// The counts of requests that the profile may hold, the largest first (ADR 0028 section 2.10).
const CANDIDATES: [u32; 5] = [1024, 512, 256, 128, 64];

/// The requests of the profile that the delta test measures against the empty profile.
const DELTA_REQUESTS: u32 = 64;

/// The most the open of one accepted account at `ACCOUNT_BASE_KEY_CAP` may add, in milliseconds:
/// 1 % of the threshold (ADR 0028 section 2.10).
const ACCEPTED_CEILING_MS: f64 = 10.0;

/// The threshold of the open and of the sum, in milliseconds (ADR 0028 section 2.10).
const THRESHOLD_MS: f64 = 1000.0;

/// The seed prefixes of the accounts of the requests; the seen message ids use `a` and the
/// outbox `o`. The accepted account is `ACCEPTED_ACCOUNT_NUMBER` of the seen-message accounts.
const REQUEST_SEED_PREFIX: u8 = b'r';
const ACCEPTED_ACCOUNT_NUMBER: u32 = 1 << 30;

/// The first number of the seen base keys of the accepted account, above every key of a request.
const ACCEPTED_FIRST_KEY: u32 = 1 << 24;

/// The prekey pair every listed base key carries.
const PREKEY_PAIR: (u32, u32) = (1, 1);

/// A number from the environment variable `name`, `None` when it is unset.
fn env_number<T: std::str::FromStr>(name: &str) -> Option<T> {
    let text = std::env::var(name).ok()?;
    Some(text.parse().map_err(|_| name).expect("a number"))
}

/// How many worst requests a fill holds.
fn requests_in_fill() -> usize {
    env_number(REQUESTS_VARIABLE).unwrap_or(REQUEST_CAP)
}

/// The device keys that every worst request reuses: two accounts may hold the same key, and one
/// record or list never holds a key twice. `MAX_DEVICE_ENTRIES + 1` keys make the entries of a
/// contact record at its cap and one more for the notice that outgrows it.
struct SharedKeys(Vec<DeviceAuthPublicKey>);

impl SharedKeys {
    fn new() -> Self {
        Self(
            (0..=MAX_DEVICE_ENTRIES)
                .map(|_| mothers::device_auth_public_key())
                .collect(),
        )
    }

    /// The keys at `range`, each under the id `index % MAX_DEVICE_ID + 1`, so the first
    /// `MAX_DEVICE_ID` indices hold distinct ids.
    fn pairs(&self, range: std::ops::Range<usize>) -> Vec<ReloadPair> {
        range
            .map(|index| {
                let id = u8::try_from(index % usize::from(MAX_DEVICE_ID)).unwrap() + 1;
                (DeviceId::new(id).unwrap(), self.0[index])
            })
            .collect()
    }
}

/// An account with a real identity, its pin, its largest identity document and one device for each
/// device id.
struct Stranger {
    id: AccountId,
    pin: IdentityPqPublicKey,
    doc: Vec<u8>,
    devices: Vec<RemoteDevice>,
}

impl Stranger {
    /// The account of seed number `number`, whose device list names the first `MAX_DEVICE_ID`
    /// keys of `keys`, one for each device id.
    fn new(number: u32, keys: &SharedKeys) -> Self {
        let seed = Seed::from_provisioning(&seed_bytes(REQUEST_SEED_PREFIX, number)).unwrap();
        let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let mut set = DeviceSet::new();
        for (device_id, key) in keys.pairs(0..usize::from(MAX_DEVICE_ID)) {
            set.add(device_id, key).unwrap();
        }
        let list = signer.device_list_for_tests(1, &set).unwrap();
        let verified = VerifiedDeviceList::verify(&list, signer.keys(), None).unwrap();
        Self {
            id: *signer.keys().account_id(),
            pin: signer.keys().identity_pq_public_key().clone(),
            doc: largest_identity_doc(&identity, &identity_pq),
            devices: (1..=MAX_DEVICE_ID)
                .map(|id| verified.active_device(DeviceId::new(id).unwrap()).unwrap())
                .collect(),
        }
    }
}

/// The largest `IdentityDoc` an account can sign and a reader accepts: every network, capability
/// and extension that the limits of the record allow, each at its longest, with both signatures.
fn largest_identity_doc(identity: &IdentityPrivateKey, identity_pq: &IdentityPqKey) -> Vec<u8> {
    let networks = (0..MAX_NETWORKS)
        .map(|index| {
            let mut id = vec![b'n'; MAX_NETWORK_ID_BYTES];
            id[0] = u8::try_from(index).unwrap() + 1;
            NetworkId::new(id).unwrap()
        })
        .collect();
    let small = RecordSigner::new(identity, identity_pq)
        .unwrap()
        .identity_doc(1, networks, None)
        .unwrap();
    let last = |count: usize| u32::MAX - u32::try_from(count).unwrap() + 1..=u32::MAX;
    let value = vec![0x5A; MAX_EXTENSION_BYTES / MAX_EXTENSIONS];
    let extras = RecordExtras::new(
        last(MAX_CAPABILITIES).collect(),
        last(MAX_EXTENSIONS)
            .map(|kind| Extension::new(kind, false, value.clone()).unwrap())
            .collect(),
    )
    .unwrap();
    let fields = IdentityDoc {
        extras,
        ..Signed::<IdentityDoc>::decode(&small).unwrap().fields
    };
    let message = fields.signed_message().unwrap();
    let layout = &message[IdentityDoc::DOMAIN.as_bytes().len()..];
    let signature = dual_sign(identity, identity_pq, IdentityDoc::DOMAIN, layout).unwrap();
    let signature =
        RecordSignature::new(*signature.classical(), Box::new(*signature.post_quantum()));
    Signed { fields, signature }.encode().unwrap()
}

/// The largest contact record the product reads back: the largest identity document of the
/// account, a device list of filler bytes at the size cap (no read of the store decodes it, and a
/// real one is shorter), and entries at `MAX_DEVICE_ENTRIES` in all (the reload guard with its
/// allowed pairs at their cap, the rest revoked keys), each with its `added_at`.
fn worst_contact(stranger: &Stranger, keys: &SharedKeys) -> ContactRecord {
    let allowed = keys.pairs(0..MAX_ALLOWED_PAIRS);
    let revoked = keys.pairs(MAX_ALLOWED_PAIRS..MAX_DEVICE_ENTRIES);
    let held: Vec<KeyAddedAt> = allowed
        .iter()
        .chain(&revoked)
        .map(|(_, key)| (*key, 1))
        .collect();
    let record = ContactRecord::new(
        &stranger.id,
        stranger.pin.clone(),
        SignedRecord::new(1, stranger.doc.clone()).unwrap(),
        SignedRecord::new(1, vec![2; MAX_SIGNED_RECORD_BYTES]).unwrap(),
    );
    Holding::revoking(revoked)
        .guard(allowed, Vec::new())
        .checkpoint(0, 0, held)
        .on(record)
        .unwrap()
}

/// A contact record that holds `revoked` and nothing else, for the notices raised against it.
fn contact_revoking(stranger: &Stranger, revoked: Vec<ReloadPair>) -> ContactRecord {
    let small = || SignedRecord::new(1, vec![1]).unwrap();
    let record = ContactRecord::new(&stranger.id, stranger.pin.clone(), small(), small());
    Holding::revoking(revoked).on(record).unwrap()
}

/// Raises the notices of a contact at their maximum: one for each of `MAX_REVOKED_KEYS` revoked
/// keys, then one more revoked key whose arrival folds the oldest into the aggregate, with an added
/// device, so the record holds `MAX_REVOKED_KEYS` device notices and both aggregates.
fn raise_worst_notices(
    transaction: &Transaction<'_>,
    stranger: &Stranger,
    keys: &SharedKeys,
) -> Result<(), StoreError> {
    let first = keys.pairs(0..MAX_REVOKED_KEYS);
    let record = contact_revoking(stranger, first.clone());
    contact_device_notices::raise_in(transaction, &stranger.id, &record, &first, 0, NOW)?;
    let last = keys.pairs(MAX_REVOKED_KEYS..MAX_REVOKED_KEYS + 1);
    let shifted = contact_revoking(stranger, keys.pairs(1..MAX_REVOKED_KEYS + 1));
    contact_device_notices::raise_in(transaction, &stranger.id, &shifted, &last, 1, NOW)?;
    Ok(())
}

/// Writes one session row for each device, `SESSION_BYTES_BOUND` bytes in all.
fn write_session_rows(
    transaction: &Transaction<'_>,
    devices: &[RemoteDevice],
) -> Result<(), StoreError> {
    let total = usize::try_from(SESSION_BYTES_BOUND).unwrap();
    let (each, longer) = (total / devices.len(), total % devices.len());
    let mut rows = SessionRows::new(transaction);
    for (index, device) in devices.iter().enumerate() {
        let address = SessionRecordAddress::of(device).unwrap();
        rows.write_record(&address, &vec![0x5A; each + usize::from(index < longer)])
            .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
    }
    Ok(())
}

/// Lists `count` seen base keys under `account`, numbers `first_number` upwards, each through the
/// room verdict and the writer of the list, as the commit of a first message does.
fn list_base_keys(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    first_number: u32,
    count: usize,
) -> Result<(), StoreError> {
    for number in first_number..first_number + u32::try_from(count).unwrap() {
        let key = SeenBaseKey::for_tests(PREKEY_PAIR.0, PREKEY_PAIR.1, number).unwrap();
        let read = read_list_in(transaction, account, AccountBaseKeyCap::FULL)?;
        let room = base_key_room(AccountBaseKeyCap::FULL, read).expect("room for one more key");
        insert_listed_in(transaction, room, &BaseKeyEntry::of(&key))?;
    }
    Ok(())
}

/// The worst message request of `stranger`, request number `number`: the contact record at the
/// codec maximum, session rows of `SESSION_BYTES_BOUND` bytes over every device id, the device
/// notices at their maximum, the head and a list of `REQUEST_BASE_KEY_CAP` seen base keys with
/// their rows, all in one transaction through the writers of `pigeon-store`.
fn write_worst_request(
    transaction: &Transaction<'_>,
    stranger: &Stranger,
    keys: &SharedKeys,
    number: u32,
) -> Result<(), StoreError> {
    let account = *stranger.id.as_bytes();
    contacts::replace_in(
        transaction,
        &stranger.id,
        None,
        &worst_contact(stranger, keys),
    )?;
    let first_seen = NOW + u64::from(number);
    write_head_in(transaction, &account, &RequestHead::new(first_seen, false))?;
    write_session_rows(transaction, &stranger.devices)?;
    assert_eq!(
        account_bytes_in(transaction, &stranger.id)?,
        SESSION_BYTES_BOUND
    );
    raise_worst_notices(transaction, stranger, keys)?;
    let first_key = number * u32::try_from(REQUEST_BASE_KEY_CAP).unwrap();
    list_base_keys(transaction, &account, first_key, REQUEST_BASE_KEY_CAP)
}

/// Fills `requests` worst message requests, each from an account of its own.
fn fill_requests(database: &Database, requests: usize, keys: &SharedKeys) {
    let started = Instant::now();
    for number in 0..u32::try_from(requests).unwrap() {
        let stranger = Stranger::new(number, keys);
        database
            .transaction(|transaction| write_worst_request(transaction, &stranger, keys, number))
            .unwrap();
        if (number + 1) % 128 == 0 {
            println!(
                "requests: {} of {requests} at {:?}",
                number + 1,
                started.elapsed()
            );
        }
    }
    println!("requests: {requests} filled in {:?}", started.elapsed());
}

/// Fills one accepted account at its cap of seen base keys: its correspondent record and a list
/// of `ACCOUNT_BASE_KEY_CAP` entries with their rows.
fn fill_accepted(database: &Database) {
    let pq_hash = *mothers::account_keys_a().unwrap().pq_key_hash();
    let account = account_number(b'a', ACCEPTED_ACCOUNT_NUMBER, &pq_hash);
    database
        .transaction(|transaction| {
            correspondents::add_in(transaction, &account)?;
            list_base_keys(
                transaction,
                account.as_bytes(),
                ACCEPTED_FIRST_KEY,
                ACCOUNT_BASE_KEY_CAP,
            )
        })
        .unwrap();
}

/// What `requests` requests, one accepted account and `contacts` accepted contacts leave in the
/// profile.
fn assert_request_rows(database: &Database, requests: usize, contacts: usize) {
    let base_keys = requests * REQUEST_BASE_KEY_CAP + ACCOUNT_BASE_KEY_CAP;
    for (prefix, rows) in [
        ("contact.v1.", requests + contacts),
        (
            "session.v1.",
            requests * usize::from(MAX_DEVICE_ID) + contacts,
        ),
        ("contact.device_notices.v1.", requests + contacts),
        ("message-request.v1.a.", requests),
        ("seen-base-key.list.v1.", requests + 1),
        ("seen-base-key.v1.", base_keys),
        ("correspondent.v1.", 1 + contacts),
    ] {
        assert_eq!(count(database, prefix), rows, "{prefix}");
    }
}

/// Prints the bytes one worst request stores (`W`): for each family the rows, the bytes of their
/// names and the bytes of their values, a profile that holds that one request alone.
fn print_worst_request(database: &Database) {
    for (family, prefix) in REQUEST_FAMILIES {
        let names = database.names_with_prefix(prefix).unwrap();
        let (name_bytes, value_bytes) = name_and_value_bytes(database, &names);
        println!(
            "W: {family}: {} rows, names {name_bytes} bytes, values {value_bytes} bytes, first row {}",
            names.len(),
            names[0]
        );
    }
    println!(
        "W: one worst request stores {} bytes in names and values",
        request_bytes(database)
    );
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

/// Prints, for each candidate count, the open and the sum predicted from the default fill plus
/// that count times `per_request_ms`, and the candidate to measure first: the smallest one
/// predicted over the threshold (`CANDIDATES[0]` when none is), so a prediction wrong by a factor
/// 2 never costs a larger count that passes; each larger candidate is skipped.
fn print_predictions(per_request_ms: f64) {
    let open = env_number(BASELINE_OPEN_VARIABLE).unwrap_or(BASELINE_OPEN_MS);
    let sum = env_number(BASELINE_SUM_VARIABLE).unwrap_or(BASELINE_SUM_MS);
    println!("predictions from the default fill: open {open} ms, sum {sum} ms");
    let predicted = |candidate: u32| {
        let added = f64::from(candidate) * per_request_ms;
        (open + added, sum + added)
    };
    for candidate in CANDIDATES {
        let (open, sum) = predicted(candidate);
        println!("candidate {candidate}: predicted open {open:.0} ms, predicted sum {sum:.0} ms");
    }
    let start = CANDIDATES
        .iter()
        .rev()
        .find(|candidate| {
            let (open, sum) = predicted(**candidate);
            open > THRESHOLD_MS || sum > THRESHOLD_MS
        })
        .unwrap_or(&CANDIDATES[0]);
    println!("measure from candidate {start}; every larger candidate is skipped");
}

/// The variable that names the folder of the kept profiles.
const KEPT_VARIABLE: &str = "OPEN_COST_KEPT";

/// The password of the kept root keys: it protects made-up rows only.
const KEPT_PASSWORD: &str = "open cost test password";

/// The files of a kept profile: the database, its two wrapped keys, the key of the devices of the
/// outbox, and the numbers of the message ids that the measurement asks for, one list in a line.
const KEPT_DATABASE: &str = "profile.db";
const KEPT_ROOT_KEY: &str = "root-key";
const KEPT_DATABASE_KEY: &str = "database-key";
const KEPT_DEVICE_KEY: &str = "device-key";
const KEPT_IDS: &str = "ids";

/// The first message id of the calls that are measured, above every id of a fill.
const FIRST_MEASURED_ID: u64 = 1 << 40;

/// One of the full profiles: how its figures are named, the folder it is kept in, and the caps it
/// is filled to.
struct FullProfile {
    label: &'static str,
    folder: &'static str,
    settings: OutboxSettings,
}

impl FullProfile {
    fn at_the_default_caps() -> Self {
        Self {
            label: "default caps",
            folder: "default",
            settings: OutboxSettings::default(),
        }
    }

    fn at_the_range_maximum() -> Self {
        Self {
            label: "range maximum of every outbox cap",
            folder: "range-maximum",
            settings: range_maxima(),
        }
    }

    fn folder(&self) -> PathBuf {
        let kept = std::env::var_os(KEPT_VARIABLE).expect("OPEN_COST_KEPT names a folder");
        Path::new(&kept).join(self.folder)
    }

    /// Fills a profile with the history and the seen message ids, the message requests
    /// (`requests_in_fill`), one accepted account at its cap, the accepted contacts, the own account
    /// and the outbox full to the settings, and keeps it. Prints the open of the history and the
    /// seen ids alone, and with the requests and the accounts.
    fn fill(&self) {
        let Self {
            label, settings, ..
        } = self;
        // The folder comes first: one that is there already ends the test before the long fill.
        pigeon_test_support::files::create_dir(self.folder()).unwrap();
        let total = Instant::now();
        let (root_key, database_key, key_file) = real_key_file(KEPT_PASSWORD, test_cost::policy());
        let directory = tempfile::tempdir().unwrap();
        let (path, database) = new_database(&directory, &database_key);
        let mut profile = Profile {
            _directory: directory,
            path,
            root_key,
            wrapped: key_file.database_key.clone(),
            database,
        };
        fill_history(&profile.database);
        println!("{label}: history filled at {:?}", total.elapsed());
        fill_seen(&profile.database);
        let alone = timed_opens(&mut profile);
        println!(
            "{label}: open of the history and the seen ids alone, median {:?}",
            alone[REOPENS / 2]
        );
        let requests = requests_in_fill();
        let keys = SharedKeys::new();
        fill_requests(&profile.database, requests, &keys);
        let [_, (_, most_bytes)] = full_request_texts();
        fill_request_texts(&profile.database, requests, &keys, &most_bytes);
        fill_accepted(&profile.database);
        let contacts =
            fill_accepted_contacts(&profile.database, accepted_contacts_in_fill(), &keys);
        assert_eq!(contacts, accounts_of_accepted_contacts());
        assert_request_rows(&profile.database, requests, contacts.len());
        let own = fill_own_account(&profile.database);
        assert_eq!(own, OwnAccount::new().account_id());
        let with_requests = timed_opens(&mut profile);
        println!(
            "{label}: open with {requests} worst message requests and their texts, the own account, one accepted account and {} accepted \
             contacts at the largest record added, median {:?}",
            contacts.len(),
            with_requests[REOPENS / 2]
        );
        let device_key = mothers::device_auth_public_key();
        let mut outbox = Outbox::new(*settings, device_key, 0);
        outbox.fill(&profile.database);
        self.keep(profile, &key_file, &device_key, &outbox);
        println!("{label}: total {:?}", total.elapsed());
    }

    /// Closes `profile` and writes its files into the folder of this profile.
    fn keep(
        &self,
        profile: Profile,
        keys: &KeyFile,
        device_key: &DeviceAuthPublicKey,
        outbox: &Outbox,
    ) {
        let Profile {
            _directory,
            path,
            database,
            ..
        } = profile;
        drop(database);
        let lists = [&outbox.large_ids, &outbox.wide_ids]
            .into_iter()
            .chain(&outbox.awaiting_ids);
        let ids: Vec<String> = lists.map(|ids| line_of(ids)).collect();
        for (name, bytes) in [
            (KEPT_DATABASE, std::fs::read(path).unwrap()),
            (KEPT_ROOT_KEY, keys.root_key.to_bytes()),
            (KEPT_DATABASE_KEY, keys.database_key.to_bytes().to_vec()),
            (KEPT_DEVICE_KEY, device_key.serialize().to_vec()),
            (KEPT_IDS, ids.join("\n").into_bytes()),
        ] {
            write_new(&self.folder().join(name), &bytes);
        }
    }

    /// A copy of the kept profile and the writers of its outbox. The measurement writes into the
    /// copy, so the kept one stays as it was filled.
    fn copy_of_the_kept(&self) -> (Profile, Outbox) {
        let read = |name: &str| std::fs::read(self.folder().join(name)).unwrap();
        let root = read(KEPT_ROOT_KEY);
        let root = WrappedRootKey::from_bytes_with_cost(&root, test_cost::policy()).unwrap();
        let password = Password::for_unlock(KEPT_PASSWORD).unwrap();
        let (root_key, _) = with_environment(|environment| {
            unlock_password_only_for_tests(&root, &password, RamPolicy::Checked, environment)
                .unwrap()
        })
        .into_parts(&KeyProtectionCharter::mint());
        let wrapped = WrappedDatabaseKey::from_bytes(&read(KEPT_DATABASE_KEY)).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(KEPT_DATABASE);
        write_new(&path, &read(KEPT_DATABASE));
        let database = reopen(&path, &root_key, &wrapped);
        let profile = Profile {
            _directory: directory,
            path,
            root_key,
            wrapped,
            database,
        };
        let device_key = DeviceAuthPublicKey::from_serialized(&read(KEPT_DEVICE_KEY)).unwrap();
        let mut outbox = Outbox::new(self.settings, device_key, FIRST_MEASURED_ID);
        let ids = String::from_utf8(read(KEPT_IDS)).unwrap();
        let mut lists = ids.split('\n').map(ids_of);
        outbox.large_ids = lists.next().unwrap();
        outbox.wide_ids = lists.next().unwrap();
        outbox.awaiting_ids = lists.collect();
        assert_eq!(outbox.awaiting_ids.len(), outbox.accounts.len());
        (profile, outbox)
    }

    /// Prints the open of the kept profile, then the calls and the send.
    fn measure(&self) {
        let (mut profile, mut outbox) = self.copy_of_the_kept();
        let contacts = accounts_of_accepted_contacts();
        let own = OwnAccount::new().account_id();
        measure(self.label, &mut profile, &mut outbox, &contacts, &own);
        print_notice_calls(self.label, &profile.database);
    }
}

/// The accounts of the accepted contacts of a fill, which follow from their numbers.
fn accounts_of_accepted_contacts() -> Vec<AccountId> {
    let key = mothers::device_auth_public_key();
    (CONTACT_ACCOUNT_BASE..)
        .take(accepted_contacts_in_fill())
        .map(|number| *remote_device(&seed_bytes(REQUEST_SEED_PREFIX, number), 1, key).account_id())
        .collect()
}

/// The numbers of `ids`, the inverse of [`ids_of`].
fn line_of(ids: &[MessageId]) -> String {
    let number = |id: &MessageId| {
        let (number, _) = id.as_bytes().split_first_chunk().unwrap();
        u64::from_be_bytes(*number).to_string()
    };
    ids.iter().map(number).collect::<Vec<_>>().join(" ")
}

/// The message ids whose numbers are in `line`.
fn ids_of(line: &str) -> Vec<MessageId> {
    line.split_ascii_whitespace()
        .map(|number| id_of(number.parse().unwrap()))
        .collect()
}

/// Writes `bytes` to a file at `path` that is not there yet.
fn write_new(path: &Path, bytes: &[u8]) {
    create_new_private(path)
        .and_then(|file| file.into_file().write_all(bytes))
        .unwrap();
}

/// The bytes of the value of record `name`.
fn value_len(database: &Database, name: &str) -> usize {
    database.get(name).unwrap().unwrap().len()
}

#[test]
fn the_fill_stores_worst_requests_and_an_accepted_account_through_the_writers() {
    let keys = SharedKeys::new();
    let profile = Profile::new();
    fill_requests(&profile.database, 2, &keys);
    fill_accepted(&profile.database);

    assert_request_rows(&profile.database, 2, 0);
    let database = &profile.database;
    for name in database.names_with_prefix("contact.v1.").unwrap() {
        let entries = MAX_DEVICE_ENTRIES * (1 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 8);
        assert!(value_len(database, &name) > MAX_SIGNED_RECORD_BYTES + entries);
    }
    let mut lists: Vec<usize> = database
        .names_with_prefix("seen-base-key.list.v1.")
        .unwrap()
        .iter()
        .map(|name| value_len(database, name))
        .collect();
    lists.sort_unstable();
    let list_len = |entries: usize| 2 + entries * ENTRY_LEN;
    assert_eq!(
        lists,
        [
            list_len(REQUEST_BASE_KEY_CAP),
            list_len(REQUEST_BASE_KEY_CAP),
            list_len(ACCOUNT_BASE_KEY_CAP)
        ]
    );
}

/// The bytes one worst message request stores in record names and values (`W`, ADR 0028 section
/// 2.10, "Values"), and the bytes of the stored list of an account at `ACCOUNT_BASE_KEY_CAP`
/// (`2 + 254 x 41`). The open cost of the message requests and of the accepted account was
/// measured at these figures, but for the 13 bytes of the count of added devices in each request,
/// which that measurement did not hold (under 0.01 % of a request). A red test below means a codec
/// maximum (the contact record, the signed record, `SESSION_BYTES_BOUND`, the device notices)
/// changed, so measure the open cost again with the ignored tests and update the ADR before
/// changing the figure here.
const WORST_REQUEST_BYTES: usize = 473_280;
const FULL_LIST_BYTES: usize = 10_416;

/// The bytes of the names and the bytes of the values of the rows `names` of `database`.
fn name_and_value_bytes(database: &Database, names: &[String]) -> (usize, usize) {
    let name_bytes = names.iter().map(String::len).sum();
    let value_bytes = names.iter().map(|name| value_len(database, name)).sum();
    (name_bytes, value_bytes)
}

/// `W`: the bytes of names and values of every family of the one request a profile holds.
fn request_bytes(database: &Database) -> usize {
    REQUEST_FAMILIES
        .iter()
        .map(|(_, prefix)| {
            let names = database.names_with_prefix(prefix).unwrap();
            let (name_bytes, value_bytes) = name_and_value_bytes(database, &names);
            name_bytes + value_bytes
        })
        .sum()
}

#[test]
fn one_worst_request_and_one_full_list_store_the_bytes_the_open_cost_was_measured_at() {
    let request = Profile::new();
    fill_requests(&request.database, 1, &SharedKeys::new());
    assert_eq!(request_bytes(&request.database), WORST_REQUEST_BYTES);

    let accepted = Profile::new();
    fill_accepted(&accepted.database);
    let lists = accepted
        .database
        .names_with_prefix("seen-base-key.list.v1.")
        .unwrap();
    assert_eq!(lists.len(), 1);
    assert_eq!(value_len(&accepted.database, &lists[0]), FULL_LIST_BYTES);
}

#[test]
#[ignore = "fill of about 40 minutes for the measurement of the open time, run by hand in the release profile"]
fn fill_a_profile_to_the_default_caps() {
    FullProfile::at_the_default_caps().fill();
}

#[test]
#[ignore = "fill of about 40 minutes for the measurement of the open time, run by hand in the release profile"]
fn fill_a_profile_to_the_range_maximum_of_every_cap() {
    FullProfile::at_the_range_maximum().fill();
}

#[test]
#[ignore = "measurement of the open time of a full profile, run by hand in the release profile"]
fn measure_the_open_of_a_full_profile_at_the_default_caps() {
    FullProfile::at_the_default_caps().measure();
}

#[test]
#[ignore = "measurement of the open time of a full profile, run by hand in the release profile"]
fn measure_the_open_of_a_full_profile_at_the_range_maximum_of_every_cap() {
    FullProfile::at_the_range_maximum().measure();
}

#[test]
#[ignore = "measurement of the open time per message request, run by hand in the release profile"]
fn measure_the_open_cost_of_a_message_request_and_of_an_accepted_account() {
    let keys = SharedKeys::new();
    let one = Profile::new();
    fill_requests(&one.database, 1, &keys);
    print_worst_request(&one.database);

    let empty = timed_opens(&mut Profile::new());
    let mut with_requests = Profile::new();
    let requests = usize::try_from(DELTA_REQUESTS).unwrap();
    fill_requests(&with_requests.database, requests, &keys);
    let opens = timed_opens(&mut with_requests);
    let mut with_accepted = Profile::new();
    fill_accepted(&with_accepted.database);
    let accepted = timed_opens(&mut with_accepted);

    let median = |opens: &[Duration]| millis(opens[REOPENS / 2]);
    let per_request_ms = (median(&opens) - median(&empty)) / f64::from(DELTA_REQUESTS);
    println!(
        "delta: opens of the empty profile {empty:?}; with {DELTA_REQUESTS} requests {opens:?}; \
         with one accepted account at {ACCOUNT_BASE_KEY_CAP} base keys {accepted:?}"
    );
    println!("delta: per request {per_request_ms:.3} ms");
    let accepted_ms = median(&accepted) - median(&empty);
    let verdict = if accepted_ms > ACCEPTED_CEILING_MS {
        "OVER the ceiling"
    } else {
        "within the ceiling"
    };
    println!(
        "delta: one accepted account at {ACCOUNT_BASE_KEY_CAP} base keys {accepted_ms:.3} ms \
         ({verdict} of {ACCEPTED_CEILING_MS} ms)"
    );
    print_predictions(per_request_ms);
}

/// The bytes a request text is charged beyond its own: the header of its value and the overhead of
/// a row (ADR 0028 section 2.10).
const TEXT_CHARGE_BYTES: u64 = 42 + 1024;

/// The two shapes of the texts that fill one request to `REQUEST_TEXT_BYTES`: the most rows, each
/// a text of one byte, and the most bytes, the longest text and one that takes what is left.
fn full_request_texts() -> [(&'static str, Vec<Vec<u8>>); 2] {
    let rows = usize::try_from(REQUEST_TEXT_BYTES / (TEXT_CHARGE_BYTES + 1)).unwrap();
    let bytes = usize::try_from(REQUEST_TEXT_BYTES - 2 * TEXT_CHARGE_BYTES).unwrap();
    [
        ("the shortest texts", vec![vec![b'x'; 1]; rows]),
        (
            "the most bytes",
            vec![
                vec![b'x'; MAX_TEXT_BYTES],
                vec![b'x'; bytes - MAX_TEXT_BYTES],
            ],
        ),
    ]
}

/// Adds `texts` to each of the first `requests` requests of [`fill_requests`]; the request has no
/// room for one byte more of the same shape.
fn fill_request_texts(database: &Database, requests: usize, keys: &SharedKeys, texts: &[Vec<u8>]) {
    for number in 0..u32::try_from(requests).unwrap() {
        let account = *Stranger::new(number, keys).id.as_bytes();
        let kept = |text: &[u8]| {
            database
                .transaction(|transaction| {
                    keep_text_in(
                        transaction,
                        &account,
                        &ArrivedText {
                            time_ms: NOW * 1_000,
                            device_key_hash: &[7; 32],
                            device_id: DeviceId::new(1).unwrap(),
                            text,
                        },
                    )
                })
                .unwrap()
        };
        assert!(texts.iter().all(|text| kept(text)));
        assert!(!kept(&texts[0]), "the request is full");
    }
}

#[test]
fn each_shape_of_the_request_texts_fills_a_request_to_its_bound() {
    let keys = SharedKeys::new();
    for ((shape, texts), (rows, value_bytes)) in full_request_texts()
        .iter()
        .zip([(61, 61 * 43), (2, 63_488)])
    {
        let profile = Profile::new();
        fill_requests(&profile.database, 1, &keys);

        fill_request_texts(&profile.database, 1, &keys, texts);

        let names = profile
            .database
            .names_with_prefix("message-request.v1.t.")
            .unwrap();
        let (_, stored) = name_and_value_bytes(&profile.database, &names);
        assert_eq!((names.len(), stored), (rows, value_bytes), "{shape}");
    }
}

/// The open of the profile with `REQUEST_CAP` worst requests, without and with their texts at the
/// bound, in both shapes: the most bytes cost the open more, so the full fill holds that shape.
#[test]
#[ignore = "measurement of the open time of the request texts, run by hand in the release profile"]
fn measure_the_open_cost_of_the_texts_of_the_message_requests() {
    let keys = SharedKeys::new();
    for (shape, texts) in full_request_texts() {
        let mut profile = Profile::new();
        fill_requests(&profile.database, REQUEST_CAP, &keys);
        let without = timed_opens(&mut profile);
        fill_request_texts(&profile.database, REQUEST_CAP, &keys, &texts);
        let with = timed_opens(&mut profile);
        print_cost_of_the_request_list(shape, &profile.database);
        let delta = millis(with[REOPENS / 2]) - millis(without[REOPENS / 2]);
        println!(
            "request texts, {shape} ({} for each of {REQUEST_CAP} requests): opens without \
             {without:?}; with {with:?}; delta of the medians {delta:.3} ms",
            texts.len()
        );
        let named = every_request_name(&profile.database);
        let (deleted, elapsed) = timed(|| {
            profile
                .database
                .transaction(|transaction| {
                    message_requests::delete_named_in(
                        transaction,
                        &OutboxSettings::default(),
                        &named,
                        NOW,
                        || false,
                    )
                })
                .unwrap()
        });
        assert_eq!(
            (deleted.removed().len(), deleted.unreadable()),
            (REQUEST_CAP, 0)
        );
        println!("request texts, {shape}: delete of the {REQUEST_CAP} requests {elapsed:?}");
    }
}

/// The times of one delete of every request: from its start to the end of its transaction, the
/// longest between two questions whether to stop, and from the last question to that end.
struct DeleteTimes {
    whole: Duration,
    between: Duration,
    after_last: Duration,
}

/// The names of all the requests, read page by page as a front end reads them.
fn every_request_name(database: &Database) -> BTreeSet<RequestName> {
    let page = |start| {
        database
            .transaction(|transaction| {
                message_requests::page_in(transaction, start, REQUEST_PAGE_ROWS)
            })
            .unwrap()
    };
    (0..REQUEST_CAP)
        .step_by(REQUEST_PAGE_ROWS)
        .flat_map(|start| {
            let page = page(start);
            page.rows()
                .iter()
                .map(message_requests::RequestRow::name)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Deletes every request of `database`, or stops at question number `stop_at`.
fn timed_delete_of_all(
    database: &Database,
    stop_at: Option<usize>,
) -> (Result<DeletedRequests, DeleteAllError>, DeleteTimes) {
    let named = every_request_name(database);
    let mut asked = Vec::with_capacity(REQUEST_CAP);
    let started = Instant::now();
    let result = database.transaction(|transaction| {
        message_requests::delete_named_in(
            transaction,
            &OutboxSettings::default(),
            &named,
            NOW,
            || {
                asked.push(started.elapsed());
                stop_at == Some(asked.len())
            },
        )
    });
    let whole = started.elapsed();
    let between = asked.windows(2).map(|pair| pair[1].abs_diff(pair[0])).max();
    let times = DeleteTimes {
        whole,
        between: between.unwrap(),
        after_last: whole.abs_diff(*asked.last().unwrap()),
    };
    (result, times)
}

/// How often each delete of `measure_the_delete_of_all_requests_and_its_rollback` runs.
const DELETE_RUNS: usize = 3;

/// Prints the delete of every request of `filled` and the rollback of one that stops with a single
/// request left, `DELETE_RUNS` of each. Every run is on a copy of the file, opened anew.
fn print_deletes_of_all(label: &str, filled: &Profile) {
    let (mut runs, mut rollbacks) = (Vec::new(), Vec::new());
    for _ in 0..DELETE_RUNS {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        pigeon_test_support::files::write(&path, std::fs::read(&filled.path).unwrap()).unwrap();
        // Synced here, so the commit under test pays for its own pages alone.
        std::fs::File::open(&path).unwrap().sync_all().unwrap();
        let open = || reopen(&path, &filled.root_key, &filled.wrapped);

        let (stopped, times) = timed_delete_of_all(&open(), Some(REQUEST_CAP));
        assert_eq!(stopped, Err(DeleteAllError::Stopped));
        rollbacks.push(times.after_last);

        let (finished, times) = timed_delete_of_all(&open(), None);
        let report = finished.unwrap();
        assert_eq!(
            (report.removed().len(), report.unreadable()),
            (REQUEST_CAP, 0)
        );
        runs.push(times);
    }
    for (what, mut times) in [
        ("whole call", times_of(&runs, |times| times.whole)),
        (
            "longest between two questions",
            times_of(&runs, |times| times.between),
        ),
        (
            "from the last question to the end of the commit",
            times_of(&runs, |times| times.after_last),
        ),
        ("rollback after all but one request", rollbacks),
    ] {
        times.sort();
        println!(
            "delete of all, {label}: {what}: median {:?} of {times:?}",
            times[DELETE_RUNS / 2]
        );
    }
}

fn times_of(runs: &[DeleteTimes], time: impl Fn(&DeleteTimes) -> Duration) -> Vec<Duration> {
    runs.iter().map(time).collect()
}

/// The finished records and the owed ids of the third fill of the delete of all requests.
const DELETE_FILL_ROWS: u32 = 4_096;
/// The conversations of accepted contacts in that fill.
const DELETE_FILL_CONVERSATIONS: u32 = 1_000;

/// Adds what makes one removal long whatever its request holds: `DELETE_FILL_ROWS` owed ids of
/// the first request, as many finished records and `DELETE_FILL_CONVERSATIONS` conversations.
fn fill_around_the_requests(database: &Database, keys: &SharedKeys) {
    let owing = Stranger::new(0, keys).id;
    let owed = (0..DELETE_FILL_ROWS).map(|number| SeenEntry {
        account: &owing,
        number,
        first_seen: NOW,
        sender_time_ms: NOW * 1_000,
    });
    insert_seen_entries(database, owed, 1_000);
    let rows = usize::try_from(DELETE_FILL_ROWS).unwrap();
    let device_key = mothers::device_auth_public_key();
    let mut outbox = Outbox::new(OutboxSettings::default(), device_key, 1 << 32);
    outbox.batches(database, rows, |outbox, transaction| {
        let address = outbox.next_device();
        outbox.queue_and_take(transaction, &address, false);
    });
    for number in 0..DELETE_FILL_CONVERSATIONS {
        let account = store_real_contact(database, number);
        database
            .transaction(|transaction| {
                history::record_sent(
                    transaction,
                    &HistorySettings::default(),
                    &account,
                    1,
                    b"a",
                    &history::SentRow::to_one_device(),
                )
            })
            .unwrap();
    }
    assert_eq!(count(database, "seen-message.v1.o."), rows);
    assert_eq!(count(database, "outbox.t.v1."), rows);
    assert_eq!(
        count(database, "history.v1.n."),
        usize::try_from(DELETE_FILL_CONVERSATIONS).unwrap()
    );
}

/// The delete of all requests at the cap, in three fills, and its rollback when the handle closes
/// (ADR 0028 section 2.9, the table of the close). `TMPDIR` must be on a disk: in memory neither the
/// sync nor the spill of the journal shows.
#[test]
#[ignore = "measurement of the delete of all message requests, run by hand in the release profile"]
fn measure_the_delete_of_all_requests_and_its_rollback() {
    let keys = SharedKeys::new();
    for (shape, texts) in full_request_texts() {
        let filled = Profile::new();
        fill_requests(&filled.database, REQUEST_CAP, &keys);
        fill_request_texts(&filled.database, REQUEST_CAP, &keys, &texts);
        print_deletes_of_all(shape, &filled);
        if texts.len() == 1 {
            fill_around_the_requests(&filled.database, &keys);
            print_deletes_of_all("one longest text and the other families", &filled);
        }
    }
}

/// The most notices a profile holds: `3 x 1 024 + 125 + 1 + 1` (ADR 0027 section 2.4, "Bound").
const MAX_NOTICES: usize = 3_199;

/// The observed set holds at most this many keys (ADR 0027 section 2.1).
const MAX_OBSERVED_KEYS: usize = MAX_DEVICE_ENTRIES;

/// The seed prefix of the own account of the notice fills, apart from the accounts above.
const OWN_SEED_PREFIX: u8 = b'n';

/// The record of the notices (`own.device_list_notices.v1`, ADR 0027 section 10.1); its encoder is
/// `own_records::own_device_notices::planted`.
const NOTICES_RECORD: &str = "own.device_list_notices.v1";
const ANSWER_PENDING: NoticeAnswerState = NoticeAnswerState::Pending;
const ANSWER_MINE: NoticeAnswerState = NoticeAnswerState::Mine;

/// The version of the list that carried a planted notice.
const PLANTED_LIST_VERSION: u64 = 2;

/// The reads of one call that are timed, as for the pages above.
const CALL_READS: usize = 5;

/// A change of a planted notices record: its id, how many notices it holds, and its answer.
struct PlantedChange {
    id: u64,
    notices: usize,
    answer: NoticeAnswerState,
}

/// `count` changes of one notice each, ids 1 upwards, every one with `answer`.
fn single_changes(count: usize, answer: NoticeAnswerState) -> Vec<PlantedChange> {
    (1..=u64::try_from(count).unwrap())
        .map(|id| PlantedChange {
            id,
            notices: 1,
            answer,
        })
        .collect()
}

/// The notices record of `changes` in its stored layout: notice ids from 1 in order, each notice
/// a `DeviceAdded` of one key at 69 bytes, the keys cycling over `MAX_OBSERVED_KEYS` distinct ones
/// (a real record names the keys of the observed set, at most that many), except the last notice of a record that reaches
/// `MAX_NOTICES`, which is the one aggregate (the store holds one, ADR 0027 section 2.10 point 4).
fn planted_notices(changes: &[PlantedChange]) -> Vec<u8> {
    let total: usize = changes.iter().map(|change| change.notices).sum();
    let keys: Vec<[u8; DEVICE_AUTH_PUBLIC_KEY_BYTES]> = fresh_keys(MAX_OBSERVED_KEYS)
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect();
    let mut planted = Vec::with_capacity(total);
    for change in changes {
        for _ in 0..change.notices {
            let notice_id = planted.len() + 1;
            let aggregate = total == MAX_NOTICES && notice_id == MAX_NOTICES;
            planted.push(Planted {
                change: change.id,
                kind: if aggregate {
                    OwnDeviceNoticeKind::DeviceAddedAndRemoved
                } else {
                    OwnDeviceNoticeKind::DeviceAdded
                },
                answer: change.answer,
                list_version: PLANTED_LIST_VERSION,
                raised_at_unix_seconds: NOW,
                subject: if aggregate {
                    Subject::Count(897)
                } else {
                    Subject::Key {
                        device_id: 2,
                        key: keys[notice_id % keys.len()],
                    }
                },
            });
        }
    }
    planted_record(&planted)
}

/// The own account of the notice fills: real identity keys, this device's key, and the lists it
/// signs.
struct OwnAccount {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
    own: DeviceAuthPublicKey,
}

impl OwnAccount {
    fn new() -> Self {
        let seed = Seed::from_provisioning(&seed_bytes(OWN_SEED_PREFIX, 0)).unwrap();
        Self {
            identity: seed.identity().unwrap(),
            identity_pq: seed.identity_pq().unwrap(),
            own: mothers::device_auth_public_key(),
        }
    }

    fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).unwrap()
    }

    fn account_id(&self) -> AccountId {
        *self.signer().keys().account_id()
    }

    /// A list of `entries` keys, the most a list holds when it is `MAX_OBSERVED_KEYS`: this
    /// device's key under id 1, then revoked keys (each is added and revoked at once, which gives
    /// its id back) and, last, one live key under each of the other `MAX_DEVICE_ID - 1` ids. The
    /// keys come from `keys`, in that order.
    fn set(&self, entries: usize, keys: &[DeviceAuthPublicKey]) -> DeviceSet {
        let mut set = DeviceSet::new();
        set.add(DeviceId::new(1).unwrap(), self.own).unwrap();
        let others = entries - 1;
        let live = others.min(usize::from(MAX_DEVICE_ID) - 1);
        for key in &keys[..others - live] {
            set.add(DeviceId::new(2).unwrap(), *key).unwrap();
            set.revoke(key).unwrap();
        }
        for (index, key) in keys[others - live..others].iter().enumerate() {
            let id = u8::try_from(index).unwrap() + 2;
            set.add(DeviceId::new(id).unwrap(), *key).unwrap();
        }
        set
    }

    /// The baseline of an account created with `set`: nothing is observed before it.
    fn baseline(&self, set: &DeviceSet) -> ObservedTransition {
        let signer = self.signer();
        let list = signer.device_list_for_tests(1, set).unwrap();
        let verified = VerifiedDeviceList::verify(&list, signer.keys(), None).unwrap();
        ObservedTransition::account_creation(&verified, &self.own).unwrap()
    }

    /// The observation of the list of `set` at version 2, which reaches this device after
    /// `baseline`.
    fn observe(&self, set: &DeviceSet, baseline: &ObservedTransition) -> ObservedTransition {
        let signer = self.signer();
        let list = signer.device_list_for_tests(2, set).unwrap();
        ObservedTransition::observe_received(
            &list,
            signer.keys(),
            baseline.observed(),
            baseline.anchor(),
        )
        .unwrap()
    }
}

/// `count` fresh device keys.
fn fresh_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    (0..count)
        .map(|_| mothers::device_auth_public_key())
        .collect()
}

/// Commits `transition` in a transaction of its own, as the sdk does inside its keep.
fn commit(
    database: &Database,
    transition: &ObservedTransition,
) -> Result<Option<ChangeId>, StoreError> {
    database.transaction(|transaction| own_device_notices::commit_in(transaction, transition, NOW))
}

/// The median of `CALL_READS` times of `call`, which gets the number of the read.
fn median_of(mut call: impl FnMut(usize) -> Duration) -> Duration {
    let mut times: Vec<Duration> = (0..CALL_READS).map(&mut call).collect();
    times.sort();
    times[CALL_READS / 2]
}

/// Times `work`.
fn timed<T>(work: impl FnOnce() -> T) -> (T, Duration) {
    let started = Instant::now();
    let done = work();
    (done, started.elapsed())
}

/// The observed set and the anchor of `account`'s list of `MAX_OBSERVED_KEYS` keys in `database`,
/// through the writer of the store, and the keys and the baseline that made them.
fn store_full_observed_set(
    database: &Database,
    account: &OwnAccount,
) -> (Vec<DeviceAuthPublicKey>, ObservedTransition) {
    let keys = fresh_keys(MAX_OBSERVED_KEYS - 1);
    let baseline = account.baseline(&account.set(MAX_OBSERVED_KEYS, &keys));
    assert_eq!(
        commit(database, &baseline),
        Ok(None),
        "a baseline raises no notice"
    );
    let (stored, _) =
        own_device_notices::load_observation(database, &account.account_id()).unwrap();
    assert_eq!(stored.len(), MAX_OBSERVED_KEYS);
    (keys, baseline)
}

/// Stores the notices record of `changes`, as the sdk's commits leave it.
fn store_notices(database: &Database, changes: &[PlantedChange]) {
    database
        .put(NOTICES_RECORD, &planted_notices(changes))
        .unwrap();
}

/// The changes of the shapes a to d: (a) every notice in a change of its own, (b) the notices in
/// as few changes as the writers allow, which is `MAX_NOTICES` over the most one commit raises
/// (a list of `MAX_OBSERVED_KEYS` entries gives at most that many), four, (d) as (a) with every
/// change answered but the last.
fn changes_of_shape(shape: char) -> Vec<PlantedChange> {
    match shape {
        'a' => single_changes(MAX_NOTICES, ANSWER_PENDING),
        'b' => {
            let each = MAX_NOTICES.div_ceil(4);
            (1..=4_u64)
                .map(|id| PlantedChange {
                    id,
                    notices: if id < 4 { each } else { MAX_NOTICES - 3 * each },
                    answer: ANSWER_PENDING,
                })
                .collect()
        }
        'd' => {
            let mut changes = single_changes(MAX_NOTICES, ANSWER_MINE);
            changes.last_mut().unwrap().answer = ANSWER_PENDING;
            changes
        }
        other => panic!("no shape {other}"),
    }
}

/// The pending notices grouped by change, as the handle's list does (the sdk converts each notice
/// and groups them in a map from the change id): the number of changes.
fn grouped(pending: &[StoredNotice]) -> usize {
    let mut changes: BTreeMap<ChangeId, Vec<StoredNotice>> = BTreeMap::new();
    for notice in pending {
        changes
            .entry(notice.change_id())
            .or_default()
            .push(notice.clone());
    }
    changes.len()
}

/// Prints the calls on the notices of a full profile: the list read (every pending notice, each
/// distinct key checked once, converted), the list (that read and the grouping) and one answer.
fn print_notice_calls(label: &str, database: &Database) {
    let read = median_of(|_| timed(|| own_device_notices::pending_notices(database).unwrap()).1);
    let pending = own_device_notices::pending_notices(database).unwrap();
    let group = median_of(|_| timed(|| grouped(&pending)).1);
    let answer = median_of(|read| {
        let change = ChangeId::new(u64::try_from(read).unwrap() + 1);
        timed(|| own_device_notices::answer(database, change, NoticeAnswer::Mine).unwrap()).1
    });
    println!(
        "{label}: notices: {} pending; list read {read:?}, grouping {group:?} (list {:?}), \
         one answer {answer:?}",
        pending.len(),
        read + group
    );
}

/// The open of a profile that holds `rows` and the own-device notices of `shape`, with the call
/// times of the shape.
fn measure_notice_shape(shape: char, with_observed_set: bool) -> Duration {
    let mut profile = Profile::new();
    if with_observed_set {
        store_full_observed_set(&profile.database, &OwnAccount::new());
    }
    store_notices(&profile.database, &changes_of_shape(shape));
    let opens = timed_opens(&mut profile);
    // What the open of a profile reads of the notices: the layout, no key.
    let layout = median_of(|_| {
        timed(|| own_device_notices::check_notices_layout(&profile.database).unwrap()).1
    });
    let read =
        median_of(|_| timed(|| own_device_notices::pending_notices(&profile.database).unwrap()).1);
    let pending = own_device_notices::pending_notices(&profile.database).unwrap();
    let group = median_of(|_| timed(|| grouped(&pending)).1);
    let set = if with_observed_set { "with" } else { "without" };
    println!(
        "notices {shape} ({set} the observed set of {MAX_OBSERVED_KEYS} keys): {} notices, {} pending in {} changes; \
         open {opens:?}; layout read of the open {layout:?}; list read {read:?}, grouping {group:?}",
        own_device_notices::notices(&profile.database)
            .unwrap()
            .len(),
        pending.len(),
        {
            let mut ids: Vec<u64> = pending
                .iter()
                .map(|notice| notice.change_id().get())
                .collect();
            ids.dedup();
            ids.len()
        },
    );
    opens[REOPENS / 2]
}

/// Shape (e): one answer on a full record, each of five answers on a change of its own.
fn measure_answer_on_a_full_record() {
    let profile = Profile::new();
    store_notices(&profile.database, &changes_of_shape('a'));
    let answer = median_of(|read| {
        let change = ChangeId::new(u64::try_from(read).unwrap() + 1);
        timed(|| own_device_notices::answer(&profile.database, change, NoticeAnswer::Mine).unwrap())
            .1
    });
    println!("notices e: one answer on {MAX_NOTICES} notices {answer:?}");
}

/// Shape (f): one commit that raises one notice on a record of `MAX_NOTICES - 1` notices, with the
/// observed set at its maximum, and the read-back of the notices that follows it (the wake itself
/// costs a store of one value).
fn measure_a_raise_on_a_full_record() {
    let times: Vec<(Duration, Duration)> = (0..CALL_READS)
        .map(|_| {
            let profile = Profile::new();
            let account = OwnAccount::new();
            let (keys, baseline) = store_full_observed_set(&profile.database, &account);
            store_notices(
                &profile.database,
                &single_changes(MAX_NOTICES - 1, ANSWER_PENDING),
            );
            // The list revokes the first live key: one `SiblingRemoved` notice.
            let mut set = account.set(MAX_OBSERVED_KEYS, &keys);
            set.revoke(&keys[MAX_OBSERVED_KEYS - 1 - (usize::from(MAX_DEVICE_ID) - 1)])
                .unwrap();
            let transition = account.observe(&set, &baseline);
            let (change, commit_time) = timed(|| commit(&profile.database, &transition));
            assert!(change.unwrap().is_some(), "the list raised a notice");
            let (all, read_back) =
                timed(|| own_device_notices::notices(&profile.database).unwrap());
            assert_eq!(all.len(), MAX_NOTICES);
            (commit_time, read_back)
        })
        .collect();
    let commit_time = median_of(|read| times[read].0);
    let read_back = median_of(|read| times[read].1);
    println!(
        "notices f: one raise on {} notices: commit {commit_time:?}, read-back for the event \
         {read_back:?}",
        MAX_NOTICES - 1
    );
}

/// Shape (g): the observation and the commit of a list of `MAX_OBSERVED_KEYS` entries that reaches
/// a device whose observed set holds its own key alone.
fn measure_a_list_of_the_most_entries() {
    let times: Vec<(Duration, Duration)> = (0..CALL_READS)
        .map(|_| {
            let profile = Profile::new();
            let account = OwnAccount::new();
            let baseline = account.baseline(&account.set(1, &[]));
            commit(&profile.database, &baseline).unwrap();
            let keys = fresh_keys(MAX_OBSERVED_KEYS - 1);
            let set = account.set(MAX_OBSERVED_KEYS, &keys);
            let (transition, observe_time) = timed(|| account.observe(&set, &baseline));
            let (change, commit_time) = timed(|| commit(&profile.database, &transition));
            assert!(change.unwrap().is_some(), "the list raised notices");
            (observe_time, commit_time)
        })
        .collect();
    let observe_time = median_of(|read| times[read].0);
    let commit_time = median_of(|read| times[read].1);
    println!(
        "notices g: a list of {MAX_OBSERVED_KEYS} entries: observation (decode, signatures) \
         {observe_time:?}, commit {commit_time:?}"
    );
}

#[test]
fn the_notice_fill_stores_the_records_the_open_cost_is_measured_at() {
    let profile = Profile::new();
    let account = OwnAccount::new();
    store_full_observed_set(&profile.database, &account);
    for (shape, changes, pending) in [
        ('a', MAX_NOTICES, MAX_NOTICES),
        ('b', 4, MAX_NOTICES),
        ('d', MAX_NOTICES, 1),
    ] {
        store_notices(&profile.database, &changes_of_shape(shape));
        let all = own_device_notices::notices(&profile.database).unwrap();
        assert_eq!(all.len(), MAX_NOTICES, "{shape}");
        let pending_notices = own_device_notices::pending_notices(&profile.database).unwrap();
        assert_eq!(pending_notices.len(), pending, "{shape}");
        assert_eq!(grouped(&all), changes, "{shape}");
        let stored = profile.database.get(NOTICES_RECORD).unwrap().unwrap();
        let keyed = 34 + 2 + DEVICE_AUTH_PUBLIC_KEY_BYTES;
        assert_eq!(stored.len(), 21 + (MAX_NOTICES - 1) * keyed + 39, "{shape}");
    }
    assert_eq!(
        own_device_notices::load_observation(&profile.database, &account.account_id())
            .unwrap()
            .0
            .len(),
        MAX_OBSERVED_KEYS
    );
}

#[test]
#[ignore = "measurement of the cost of the own-device notices, run by hand in the release profile"]
fn measure_the_open_cost_of_the_own_device_notices() {
    let empty = timed_opens(&mut Profile::new());
    println!("notices: open of the empty profile {empty:?}");
    let empty_ms = millis(empty[REOPENS / 2]);
    let a_open = measure_notice_shape('a', false);
    let b_open = measure_notice_shape('b', false);
    let c_open = measure_notice_shape('a', true);
    let d_open = measure_notice_shape('d', true);
    measure_answer_on_a_full_record();
    measure_a_raise_on_a_full_record();
    measure_a_list_of_the_most_entries();
    let key = mothers::device_auth_public_key().serialize();
    let decodes = median_of(|_| {
        timed(|| {
            for _ in 0..MAX_NOTICES {
                DeviceAuthPublicKey::from_serialized(&key).unwrap();
            }
        })
        .1
    });
    println!("notices: {MAX_NOTICES} decodes of a device key alone {decodes:?}");
    let delta = |open: Duration| millis(open) - empty_ms;
    println!(
        "notices: delta of the open: a {:.3} ms, b {:.3} ms, c (a and the observed set) {:.3} ms, d {:.3} ms",
        delta(a_open),
        delta(b_open),
        delta(c_open),
        delta(d_open)
    );
}
