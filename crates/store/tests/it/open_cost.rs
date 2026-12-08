// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of opening a profile whose capped families are all full (ADR 0028 section 2.10,
//! "Cost of the whole open"): the chat history, the outbox (queued, pending, awaiting and
//! finished records) and the seen message ids with their counters, total, watermarks and floor.
//! `Database::open` reads and checks every row (ADR 0002 section 2.12), so the unlock time is the
//! sum of the families. Every family is filled through the public writers of `pigeon-store`,
//! once at the default outbox caps and once at the range maximum of each cap, the file is
//! reopened five times, and the median of the opens is printed with the time of one batched read
//! of the delivery states of the worst page of 50 messages (the newest, whose copies are the
//! largest queued ones), of one send and of the check of a message copy at the
//! filled caps. Printed, never asserted (a wall
//! clock is not a test oracle). Each test fills for about 40 minutes, so it runs by hand with the
//! profile files in memory (`TMPDIR` on a tmpfs, where a commit costs no sync); the command is in
//! ADR 0028 section 2.10. The asserts are on what the fill built.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::{OutboxSettings, OutboxValues};
use pigeon_core::outbox::state::{Admission, Trigger};
use pigeon_core::outbox::{MAX_QUEUED_VALUE_BYTES, MESSAGE_ID_LEN, MessageId};
use pigeon_core::seen_messages::watermark::WATERMARK_CAP;
use pigeon_core::seen_messages::{EXPIRY, TOTAL_CAP};
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_proto::identity_records::MAX_NETWORK_ID_BYTES;
use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
use pigeon_store::database::{Database, Transaction};
use pigeon_store::error::{HistoryError, StoreError};
use pigeon_store::history;
use pigeon_store::outbox::{
    PendingCopy, QueuedCopy, Route, check_room, enqueue_in, finish_in, keep_pending_in,
    states_of_copies,
};
use pigeon_store::seen_messages::{Insert, OwedAck, insert_owed_in, sweep};

use crate::shared::{Profile, remote_device};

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
const DRIVERS: u32 = 128;
const FIRST_SEEN: u64 = 1_700_000_000;
const SWEEP_AT_MS: u64 = (FIRST_SEEN + EXPIRY.as_secs() + 1) * 1_000;
const BASE_SENDER_MS: u64 = 1_800_000_000_000;
const EVICTED_SENDER_MS: u64 = 1_900_000_000_000;
const COHORT_SENDER_SPAN_MS: u64 = 100_000;

/// The clock of the outbox rows, in unix seconds.
const NOW: u64 = 1_800_000_000;

const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// A seed of 64 characters of `[0-9a-z]` that ends in `number` in base 36, so each number is
/// another account.
fn seed_bytes(prefix: u8, number: u32) -> [u8; 64] {
    let mut text = [prefix; 64];
    let mut rest = number;
    for byte in text[48..].iter_mut().rev() {
        *byte = DIGITS[(rest % 36) as usize];
        rest /= 36;
    }
    text
}

/// The account of seed number `number`, whose post-quantum key hash is `pq_hash`.
fn account_number(number: u32, pq_hash: &IdentityPqKeyHash) -> AccountId {
    let seed = Seed::from_provisioning(&seed_bytes(b'a', number)).unwrap();
    AccountId::of(&seed.identity().unwrap().public_key().unwrap(), pq_hash)
}

/// A message id whose first eight bytes are `number`.
fn id_of(number: u64) -> MessageId {
    let mut bytes = [0xEE; MESSAGE_ID_LEN];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn count(database: &Database, prefix: &str) -> usize {
    database.names_with_prefix(prefix).unwrap().len()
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
        values.per_account = 8192;
        values.total = 16_384;
        values.bytes = 64 * 1024 * 1024;
        values.terminal_total = 16_384;
        values.awaiting_per_account = 16_384;
        values.awaiting_total = 32_768;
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
/// largest stored form of an entry, 50 bytes) and `sweep` only.
fn fill_seen(database: &Database) {
    let total = u32::try_from(TOTAL_CAP).unwrap();
    let cohorts = u32::try_from(WATERMARK_CAP).unwrap() / COHORT;
    assert_eq!(total % COHORT, 0);
    let pq_hash = *mothers::account_keys_a().unwrap().pq_key_hash();
    let started = Instant::now();
    let accounts: Vec<AccountId> = (0..cohorts * COHORT + DRIVERS + total)
        .map(|number| account_number(number, &pq_hash))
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
    assert_eq!(count(database, "seen-message.v1.w."), WATERMARK_CAP);
    println!("seen: filled in {:?}", started.elapsed());
}

/// The outbox writers over the devices of the fill, one device after the other so every
/// per-device and per-account cap fills evenly.
struct Outbox {
    settings: OutboxSettings,
    devices: Vec<SessionRecordAddress>,
    next_id: u64,
    turn: usize,
    /// The ids of the queued copies of the largest stored size, in the order they were queued.
    large_ids: Vec<MessageId>,
}

impl Outbox {
    /// The writers for `settings`, whose message ids start at `first_id`.
    fn new(settings: OutboxSettings, first_id: u64) -> Self {
        let key = mothers::device_auth_public_key();
        let devices = (0..OUTBOX_ACCOUNTS)
            .flat_map(|account| (1..=DEVICES_PER_ACCOUNT).map(move |device| (account, device)))
            .map(|(account, device)| {
                let seed = seed_bytes(b'o', account);
                SessionRecordAddress::of(&remote_device(&seed, device, key)).unwrap()
            })
            .collect();
        Self {
            settings,
            devices,
            next_id: first_id,
            turn: 0,
            large_ids: Vec::new(),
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
            vec![0x5A; blob_bytes],
        )
        .unwrap()
    }

    /// A first text copy, as the sdk queues it after its history row.
    fn text_copy(&mut self) -> QueuedCopy {
        let id = self.next_id();
        QueuedCopy::new(
            id,
            NOW,
            Route::Mailbox { network: vec![1] },
            Attempt::First {
                history_index: self.next_id,
            },
            vec![1, 2, 3],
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

    /// Queues one copy, a text under the message admission or a control copy, and has a node take
    /// it: a control copy ends at once, a text awaits its acknowledgement.
    fn queue_and_take(&mut self, transaction: &Transaction<'_>, text: bool) {
        let address = self.next_device();
        let (copy, admission) = if text {
            (self.text_copy(), Admission::Message)
        } else {
            (self.control_copy(1, 3), Admission::Control)
        };
        enqueue_in(transaction, &self.settings, &address, &copy, admission).unwrap();
        take(transaction, &self.settings, &address, copy.id());
    }

    /// Fills the finished records to their cap.
    fn fill_terminal(&mut self, database: &Database) {
        let cap = self.settings.terminal_total() as usize;
        let missing = cap - count(database, "outbox.t.v1.");
        self.batches(database, missing, |outbox, transaction| {
            outbox.queue_and_take(transaction, false);
        });
        assert_eq!(count(database, "outbox.t.v1."), cap);
    }

    /// Fills the awaiting records to the most the caps let a profile hold: text copies that a node
    /// took, up to the awaiting cap, and then a full queue of text copies that a node takes at
    /// once (a queued copy that a node took is never refused), so the family passes its cap by
    /// the queued total less the slot kept for a send.
    fn fill_awaiting(&mut self, database: &Database) {
        let cap = self.settings.awaiting_total() as usize;
        let missing = cap - 1 - count(database, "outbox.s.v1.");
        self.batches(database, missing, |outbox, transaction| {
            outbox.queue_and_take(transaction, true);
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

    /// Fills the queued and pending rows: large copies up to the byte cap, small copies and
    /// pending texts up to the count cap, less the slot kept for a send.
    fn fill_queue(&mut self, database: &Database) {
        let rows = self.settings.total() as usize - 1;
        let bytes = usize::try_from(self.settings.bytes()).unwrap();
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
        self.fill_awaiting(database);
        println!("outbox: awaiting records filled at {:?}", started.elapsed());
        self.fill_queue(database);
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
        ("queued", "outbox.q.v1."),
        ("pending", "outbox.p.v1."),
        ("awaiting", "outbox.s.v1."),
        ("finished", "outbox.t.v1."),
        ("seen entries", "seen-message.v1.o."),
        ("seen counters", "seen-message.v1.n."),
        ("watermarks", "seen-message.v1.w."),
    ]
    .map(|(family, prefix)| format!("{family} {}", count(database, prefix)))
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

/// Opens the profile five times, then times one batched read of the delivery states of the
/// worst page (`STATE_CALLS` messages whose copies are the largest queued ones) and of a page of
/// finished records, one send and the check before the seal of a message copy, and prints each
/// part and the sum with the worst page.
fn measure(label: &str, profile: &mut Profile, outbox: &mut Outbox) {
    let opens = timed_opens(profile);
    let median = opens[REOPENS / 2];
    let bytes = std::fs::metadata(&profile.path).unwrap().len();
    println!(
        "{label}: rows: {}; file of {bytes} bytes in {:?}",
        rows_of_families(&profile.database),
        profile.path.parent().unwrap().display()
    );
    let worst = time_states(&profile.database, &worst_page(outbox));
    let finished: Vec<MessageId> = finished_ids().take(STATE_CALLS).collect();
    let cheap = time_states(&profile.database, &finished);
    let (check, enqueue) = outbox.send(&profile.database);
    let message_check = outbox.message_check(&profile.database);
    let send = check + enqueue;
    println!(
        "{label}: open median {median:?} of {REOPENS} (range {:?} to {:?}), {STATE_CALLS} delivery \
         states in one batch: worst page (the largest queued copies) {worst:?}, finished records \
         {cheap:?}; one send {send:?} (check_room {check:?}, enqueue_in {enqueue:?}), check_room \
         of a message copy {message_check:?}; open plus worst page plus the larger of the two \
         sends {:?}",
        opens[0],
        opens[REOPENS - 1],
        median + worst + send.max(message_check)
    );
}

/// A profile with the history and the seen message ids full, and the outbox full to `settings`;
/// prints the open of the first two alone and the open of the whole, then the calls and the send.
fn measure_full_profile(label: &str, settings: OutboxSettings) {
    let total = Instant::now();
    let mut profile = Profile::new();
    fill_history(&profile.database);
    println!("{label}: history filled at {:?}", total.elapsed());
    fill_seen(&profile.database);
    let alone = timed_opens(&mut profile);
    println!(
        "{label}: open of the history and the seen ids alone, median {:?}",
        alone[REOPENS / 2]
    );
    let mut outbox = Outbox::new(settings, 0);
    outbox.fill(&profile.database);
    outbox.next_id = 1 << 40;
    measure(label, &mut profile, &mut outbox);
    println!("{label}: total {:?}", total.elapsed());
}

#[test]
#[ignore = "measurement of the open time of a full profile, run by hand in the release profile"]
fn measure_the_open_of_a_full_profile_at_the_default_caps() {
    measure_full_profile("default caps", OutboxSettings::default());
}

#[test]
#[ignore = "measurement of the open time of a full profile, run by hand in the release profile"]
fn measure_the_open_of_a_full_profile_at_the_range_maximum_of_every_cap() {
    measure_full_profile("range maximum of every outbox cap", range_maxima());
}
