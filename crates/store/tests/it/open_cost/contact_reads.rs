// SPDX-License-Identifier: AGPL-3.0-only
//! What the reads of the contacts cost beside `Database::open` (ADR 0028 section 2.10, "Cost of
//! the whole open"): the reads of the profile open, the first screens and the conversation page,
//! on message requests and accepted contacts whose records are at their largest and read back. An
//! account with a device list of 1 024 revoked keys can fill every one of them.
//!
//! Each timed read asserts how many rows it returned, so no figure is the time of an empty list.
//! `measure_the_reads_of_the_largest_contacts` measures them on a profile of requests and contacts
//! alone, with 16 accepted contacts and with 64, which gives the cost of each further one.

use std::hint::black_box;

use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_store::sessions;

use super::*;

/// The variable that sets how many accepted contacts at the largest record a fill holds; unset,
/// the rows of one conversation page.
const CONTACTS_VARIABLE: &str = "OPEN_COST_CONTACTS";

/// The accepted contacts of the longer fill, which gives the cost of each further contact.
const MORE_CONTACTS: usize = 64;

/// The first account number of the accepted contacts, above every number of a request.
pub(super) const CONTACT_ACCOUNT_BASE: u32 = 1 << 16;

/// How many accepted contacts at the largest record a fill holds.
pub(super) fn accepted_contacts_in_fill() -> usize {
    env_number(CONTACTS_VARIABLE).unwrap_or(CONVERSATION_PAGE_ROWS)
}

/// Fills `count` accepted contacts, each the largest contact record with its device notices at
/// their maximum, its correspondent record and the session of one device (an account with no
/// session is not read by the sweep of revoked keys). Returns their accounts.
pub(super) fn fill_accepted_contacts(
    database: &Database,
    count: usize,
    keys: &SharedKeys,
) -> Vec<AccountId> {
    add_accepted_contacts(database, 0..count, keys)
}

/// The accepted contacts of the numbers `range`.
fn add_accepted_contacts(
    database: &Database,
    range: std::ops::Range<usize>,
    keys: &SharedKeys,
) -> Vec<AccountId> {
    range
        .map(|index| {
            let number = CONTACT_ACCOUNT_BASE + u32::try_from(index).unwrap();
            let contact = Stranger::new(number, keys);
            database
                .transaction(|transaction| {
                    contacts::replace_in(
                        transaction,
                        &contact.id,
                        None,
                        &worst_contact(&contact, keys),
                    )?;
                    raise_worst_notices(transaction, &contact, keys)?;
                    let address = SessionRecordAddress::of(&contact.devices[0]).unwrap();
                    SessionRows::new(transaction)
                        .write_record(&address, &[0x5A; 1])
                        .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
                    correspondents::add_in(transaction, &contact.id)
                })
                .unwrap();
            contact.id
        })
        .collect()
}

/// The median time of `CALL_READS` calls of `read`, each of which must return `rows` rows.
fn timed_rows(rows: usize, read: impl Fn() -> usize) -> Duration {
    median_of(|_| {
        let (read, elapsed) = timed(&read);
        assert_eq!(read, rows, "the timed read returned another number of rows");
        elapsed
    })
}

/// The removed devices that the line about `account` counts.
fn removed_of(database: &Database, account: &AccountId) -> usize {
    let lines = contact_device_notices::device_changes(database, account).unwrap();
    let removed = lines.removed;
    removed.map_or(0, |line| usize::try_from(line.count()).unwrap())
}

/// The reads of the sweep of revoked keys: the contact of every account that holds a session, its
/// revoked keys against the session names. No revoked key of the fill holds a session, so nothing
/// is deleted. Returns the accounts it looked up.
fn read_as_the_sweep(database: &Database) -> usize {
    let held = sessions::held_session_keys(database).unwrap();
    held.by_account()
        .map(|(account, hashes)| {
            let found = contacts::revoked_keys_held_in(database, account, hashes).unwrap();
            assert!(found.is_none(), "no revoked key holds a session");
        })
        .count()
}

/// The rows of the names `names`, their bytes alone.
fn read_bytes(database: &Database, names: &[String]) -> usize {
    names
        .iter()
        .filter(|name| black_box(database.get(name).unwrap()).is_some())
        .count()
}

/// Prints each read of the contacts of `database` and returns the sum of those the profile open
/// makes after `Database::open`. `own_accounts` is 1 when the fill holds the own account, whose
/// session the sweep walks past like that of any account, else 0.
pub(super) fn print_contact_reads(
    label: &str,
    database: &Database,
    own_accounts: usize,
) -> Duration {
    let rows_of = |prefix: &str| database.names_with_prefix(prefix).unwrap();
    let contact_rows = rows_of("contact.v1.");
    let notice_rows = rows_of("contact.device_notices.v1.");
    let contacts = contact_rows.len();
    let requests = count(database, "message-request.v1.a.");
    let accepted = contacts - requests;
    let session_names = count(database, "session.v1.");

    let own_layout =
        median_of(|_| timed(|| own_device_notices::check_notices_layout(database).unwrap()).1);
    assert_eq!(notice_rows.len(), contacts, "the check reads one a contact");
    let notices =
        median_of(|_| timed(|| contact_device_notices::check_notices_layout(database).unwrap()).1);
    let sweep = timed_rows(contacts + own_accounts, || read_as_the_sweep(database));
    let accounts = timed_rows(accepted, || {
        let listed = correspondents::accepted_account_ids(database).unwrap();
        assert_eq!(listed.skipped, 0);
        listed.accounts.len()
    });
    let requests_listed = timed_rows(requests.min(REQUEST_PAGE_ROWS), || {
        rows_of_the_request_page(database, 0)
    });
    let contact_bytes = timed_rows(contacts, || read_bytes(database, &contact_rows));
    let notice_bytes = timed_rows(contacts, || read_bytes(database, &notice_rows));
    let name_walk = timed_rows(session_names, || count(database, "session.v1."));
    let held_keys = median_of(|_| timed(|| sessions::held_session_keys(database).unwrap()).1);
    let empty =
        median_of(|_| timed(|| database.transaction(|_| Ok::<_, StoreError>(())).unwrap()).1);
    println!(
        "{label}: contacts: {requests} requests and {accepted} accepted contacts, {session_names} \
         sessions; reads of the profile open: layout of the own notices {own_layout:?}, notices of \
         the contacts {notices:?}; before the first receive: sweep of the revoked keys {sweep:?}; \
         calls: accounts of the \
         accepted contacts {accounts:?}, page of the requests {requests_listed:?}; bytes alone: \
         contact records {contact_bytes:?}, notice records {notice_bytes:?}, session names \
         {name_walk:?} (parsed {held_keys:?}); an empty transaction {empty:?}"
    );
    own_layout + notices
}

/// Writes one sent message of `text` to each of `accounts`, so they are the newest conversations.
fn send_to_each(database: &Database, accounts: &[AccountId], text: &[u8]) {
    database
        .transaction(|transaction| {
            for account in accounts {
                history::record_sent(
                    transaction,
                    &HistorySettings::default(),
                    account,
                    1,
                    text,
                    &history::SentRow::to_one_device(),
                )?;
            }
            Ok::<_, StoreError>(())
        })
        .unwrap();
}

/// The rows of the first page of the conversation list.
fn rows_of_the_first_page(database: &Database) -> usize {
    database
        .transaction(|transaction| {
            history::conversations_in(transaction, 0, CONVERSATION_PAGE_ROWS)
        })
        .unwrap()
        .rows()
        .len()
}

/// The page of 16 conversations with a newest message of one byte, so the read of the contacts is
/// most of it: with contacts at the largest record and with small ones.
fn measure_the_page(database: &Database, contacts: &[AccountId]) {
    let small: Vec<AccountId> = (PAGE_ACCOUNT_BASE..)
        .take(CONVERSATION_PAGE_ROWS)
        .map(|number| store_real_contact(database, number))
        .collect();
    let mut pages = Vec::new();
    for page in [&contacts[..CONVERSATION_PAGE_ROWS], &small] {
        send_to_each(database, page, b"a");
        pages.push(timed_rows(CONVERSATION_PAGE_ROWS, || {
            rows_of_the_first_page(database)
        }));
        database
            .transaction(|transaction| {
                for account in page {
                    history::delete_conversation(
                        transaction,
                        account,
                        &OutboxSettings::default(),
                        NOW,
                    )?;
                }
                Ok::<_, StoreError>(())
            })
            .unwrap();
    }
    println!(
        "contacts: page of {CONVERSATION_PAGE_ROWS} conversations with a newest message of one \
         byte: contacts at the largest record {:?}, small contacts {:?}",
        pages[0], pages[1]
    );
}

#[test]
fn the_fill_reads_back_every_row() {
    let keys = SharedKeys::new();
    let profile = Profile::new();
    let database = &profile.database;
    fill_requests(database, 2, &keys);
    let accounts = fill_accepted_contacts(database, 3, &keys);
    send_to_each(database, &accounts, b"a");

    let listed = contacts::stored_account_ids(database).unwrap();
    assert_eq!(listed.len(), 5);
    for account in listed {
        let account = account.expect("the row names its account");
        let record = contacts::load(database, &account).unwrap().unwrap();
        assert_eq!(
            record.revoked_keys().len(),
            MAX_DEVICE_ENTRIES - MAX_ALLOWED_PAIRS
        );
        let doc = VerifiedIdentityDoc::verify(
            record.identity_doc().bytes(),
            &account,
            Some(record.identity_pq()),
            None,
        )
        .expect("the document is signed by the account");
        assert_eq!(doc.network_ids().len(), MAX_NETWORKS);
        assert_eq!(doc.extras().extensions().len(), MAX_EXTENSIONS);
    }
    assert_eq!(rows_of_the_request_page(database, 0), 2);
    let accepted = correspondents::accepted_account_ids(database).unwrap();
    assert_eq!((accepted.accounts.len(), accepted.skipped), (3, 0));
    assert_eq!(rows_of_the_first_page(database), 3);
    for account in contacts::stored_account_ids(database).unwrap() {
        assert_eq!(
            removed_of(database, &account.unwrap()),
            MAX_REVOKED_KEYS + 1,
            "each revoked key and the one that no notice names"
        );
    }
    for name in database
        .names_with_prefix("contact.device_notices.v1.")
        .unwrap()
    {
        assert_eq!(value_len(database, &name), 44_061, "the largest record");
    }
    assert_eq!(read_as_the_sweep(database), 5);
}

/// The families of the full fill beside each other, few of each: the row counts that the timed
/// reads assert hold for them too, so the long run does not end at one of them.
#[test]
fn the_timed_reads_count_the_rows_of_every_family_of_the_full_fill() {
    let keys = SharedKeys::new();
    let profile = Profile::new();
    let database = &profile.database;
    fill_requests(database, 2, &keys);
    fill_accepted(database);
    let contacts = fill_accepted_contacts(database, 3, &keys);
    assert_request_rows(database, 2, contacts.len());
    let own = fill_own_account(database);

    let reads = print_contact_reads("fill", database, 1) + print_own_reads("fill", database, &own);
    assert!(reads > Duration::ZERO);
}

#[test]
#[ignore = "measurement of the reads of the largest contacts, run by hand in the release profile"]
fn measure_the_reads_of_the_largest_contacts() {
    let keys = SharedKeys::new();
    let mut profile = Profile::new();
    fill_requests(&profile.database, requests_in_fill(), &keys);
    let first = accepted_contacts_in_fill();
    let contacts = fill_accepted_contacts(&profile.database, first, &keys);
    let few = timed_opens(&mut profile);
    let few_reads = print_contact_reads("contacts", &profile.database, 0);

    add_accepted_contacts(&profile.database, first..MORE_CONTACTS, &keys);
    let more = timed_opens(&mut profile);
    let more_reads = print_contact_reads("contacts", &profile.database, 0);
    let further = f64::from(u32::try_from(MORE_CONTACTS - first).unwrap());
    let each = |few: Duration, more: Duration| (millis(more) - millis(few)) / further;
    println!(
        "contacts: opens with {first} accepted contacts {few:?}, with {MORE_CONTACTS} {more:?}; \
         each further contact adds {:.3} ms to `Database::open` and {:.3} ms to the reads after it",
        each(few[REOPENS / 2], more[REOPENS / 2]),
        each(few_reads, more_reads)
    );
    measure_the_page(&profile.database, &contacts);
    let key = keys.0[0].serialize();
    let checks = median_of(|_| {
        timed(|| {
            for _ in 0..MAX_DEVICE_ENTRIES {
                black_box(DeviceAuthPublicKey::from_serialized(&key).unwrap());
            }
        })
        .1
    });
    println!("contacts: {MAX_DEVICE_ENTRIES} key checks alone {checks:?}");
}
