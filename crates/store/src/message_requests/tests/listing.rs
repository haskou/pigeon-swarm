// SPDX-License-Identifier: AGPL-3.0-only
//! The list of the open requests: the order of the heads that read back, apart from the accepted
//! accounts and from the accounts that hold a contact and no head, and the page that reads its own
//! contacts and no other. What does not read back is counted: a head for the whole list, a contact
//! on its page. Each request that a delete can be asked for has a name, and no other.

use pigeon_core::message_requests::AccountBytes;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::work_count;

use super::fixtures::{
    NOW, Stranger, accept, accepted_with_its_head_kept, plant_bad_device_key, plant_request,
    plant_text, plant_tombstone_beside,
};
use crate::contacts;
use crate::database::{Database, RawRecords};
use crate::error::{MessageRequestError, StoreError};
use crate::message_requests::{
    REQUEST_PAGE_ROWS, RequestName, RequestPage, delete_named_in, names, open_accounts_in, page_in,
    set_refuses_strangers_in,
};
use crate::test_fixture::Profile;

fn page(database: &Database, start: usize, size: usize) -> RequestPage {
    database
        .transaction(|transaction| page_in(transaction, start, size))
        .unwrap()
}

fn whole(database: &Database) -> RequestPage {
    page(database, 0, REQUEST_PAGE_ROWS)
}

/// The accounts of the rows, in their order.
fn accounts(page: &RequestPage) -> Vec<AccountBytes> {
    page.rows()
        .iter()
        .map(|row| *row.contact().account_id().as_bytes())
        .collect()
}

/// The rows, the counts and the order of a page: all that a caller can see.
fn seen(page: RequestPage) -> (Vec<AccountBytes>, usize, usize, Vec<AccountBytes>) {
    let (rows, left_out, unreadable) = (accounts(&page), page.left_out(), page.unreadable());
    (rows, left_out, unreadable, page.into_order())
}

/// Plants the requests of the accounts `numbers`, the later one first seen later.
fn planted(database: &Database, numbers: std::ops::RangeInclusive<u8>) -> Vec<Stranger> {
    numbers
        .map(|number| {
            let stranger = Stranger::new(number);
            plant_request(database, &stranger, u64::from(number), false, &[]);
            stranger
        })
        .collect()
}

fn overwrite(database: &Database, name: &str, value: &[u8]) {
    database
        .transaction(|transaction| RawRecords::put(transaction, name, value))
        .unwrap();
}

fn delete_contact_row(database: &Database, stranger: &Stranger) {
    let name = format!("contact.v1.{}", stranger.digits());
    database
        .transaction(|transaction| RawRecords::delete(transaction, &name))
        .unwrap();
}

#[test]
fn the_page_is_newest_first_and_ties_go_by_account() {
    let profile = Profile::new();
    let database = &profile.database;
    let (oldest, newest) = (Stranger::new(1), Stranger::new(2));
    let mut tied = [Stranger::new(3), Stranger::new(4), Stranger::new(5)];
    tied.sort_by_key(Stranger::bytes);
    plant_request(database, &oldest, 10, true, &[]);
    plant_request(database, &newest, 30, false, &[]);
    for stranger in &tied {
        plant_request(database, stranger, 20, false, &[]);
    }
    let held_contact_only = Stranger::new(6);
    contacts::replace(
        database,
        &held_contact_only.account,
        None,
        &held_contact_only.contact(),
    )
    .unwrap();

    let page = whole(database);

    let [low, middle, high] = &tied;
    let expected = [&newest, low, middle, high, &oldest].map(Stranger::bytes);
    let heads: Vec<(u64, bool)> = page
        .rows()
        .iter()
        .map(|row| (row.head().first_seen(), row.head().tombstone_removed()))
        .collect();
    assert_eq!(
        heads,
        [
            (30, false),
            (20, false),
            (20, false),
            (20, false),
            (10, true)
        ],
        "each row has the head of its own request"
    );
    assert_eq!(seen(page), (expected.to_vec(), 0, 0, expected.to_vec()));
}

#[test]
fn a_row_holds_who_the_contact_of_the_request_is() {
    let profile = Profile::new();
    let stranger = Stranger::new(1);
    plant_request(&profile.database, &stranger, NOW, false, &[]);

    let page = whole(&profile.database);

    let (row, record) = (page.rows()[0].contact(), stranger.contact());
    assert_eq!(row.account_id(), &stranger.account);
    assert_eq!(row.identity_pq(), record.identity_pq());
    assert_eq!(row.identity_doc().bytes(), record.identity_doc().bytes());
}

#[test]
fn pages_join_to_the_whole_order() {
    let profile = Profile::new();
    let database = &profile.database;
    planted(database, 1..=5);
    let whole_order = whole(database).into_order();

    let pages: Vec<RequestPage> = [0, 2, 4]
        .into_iter()
        .map(|start| page(database, start, 2))
        .collect();

    let lengths: Vec<usize> = pages.iter().map(|page| page.rows().len()).collect();
    assert_eq!(lengths, [2, 2, 1]);
    let joined: Vec<AccountBytes> = pages.iter().flat_map(accounts).collect();
    assert_eq!(joined, whole_order);
    for page in pages {
        assert_eq!(
            page.into_order(),
            whole_order,
            "a page gives the whole order"
        );
    }
}

#[test]
fn a_size_of_0_or_above_the_maximum_is_refused_before_any_read() {
    let profile = Profile::new();
    let database = &profile.database;
    planted(database, 1..=1);
    let ask = |size: usize| {
        work_count::reset();
        let read = database.transaction(|transaction| page_in(transaction, 0, size));
        (
            read.map(|page| page.rows().len()),
            work_count::take().canonical_key_checks,
        )
    };
    let refused: StoreError = MessageRequestError::PageSizeOutOfRange.into();

    for size in [0, REQUEST_PAGE_ROWS + 1, usize::MAX] {
        assert_eq!(ask(size), (Err(refused), 0), "{size}");
    }

    assert_eq!(ask(1), (Ok(1), 1));
    assert_eq!(ask(REQUEST_PAGE_ROWS), (Ok(1), 1));
}

#[test]
fn a_start_past_the_end_is_an_empty_page() {
    let profile = Profile::new();
    let database = &profile.database;
    planted(database, 1..=2);
    let order = whole(database).into_order();

    for start in [2, 3, usize::MAX] {
        assert_eq!(
            seen(page(database, start, REQUEST_PAGE_ROWS)),
            (Vec::new(), 0, 0, order.clone()),
            "{start}"
        );
    }
}

#[test]
fn a_damaged_contact_outside_the_page_changes_nothing_and_on_its_page_is_left_out_and_counted() {
    type Damage = fn(&Database, &Stranger);
    let damages: [(&str, Damage); 3] = [
        ("missing", delete_contact_row),
        ("malformed", |database, stranger| {
            let name = format!("contact.v1.{}", stranger.digits());
            contacts::plant_bytes_for_a_test(database, &name, &[0xFF; 3]).unwrap();
        }),
        ("beside a tombstone", plant_tombstone_beside),
    ];
    for (what, damage) in damages {
        let profile = Profile::new();
        let database = &profile.database;
        let strangers = planted(database, 1..=4);
        let newest_two = seen(page(database, 0, 2));
        let order = newest_two.3.clone();

        damage(database, &strangers[1]);

        assert_eq!(seen(page(database, 0, 2)), newest_two, "{what}");
        assert_eq!(
            seen(page(database, 2, 2)),
            (vec![strangers[0].bytes()], 1, 0, order.clone()),
            "{what}: the request keeps its place and has no row"
        );
        assert_eq!(
            seen(page(database, 2, 1)),
            (Vec::new(), 1, 0, order),
            "{what}: a page of that request alone"
        );
    }
}

#[test]
fn a_contact_whose_only_fault_is_a_device_key_is_listed() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=1);
    plant_bad_device_key(database, &strangers[0]);

    let page = whole(database);

    assert_eq!(accounts(&page), [strangers[0].bytes()]);
    assert_eq!((page.left_out(), page.unreadable()), (0, 0));
    assert!(contacts::load(database, &strangers[0].account).is_err());
}

#[test]
fn a_page_checks_the_identity_key_of_each_of_its_rows_and_no_other_key() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=5);
    for stranger in &strangers {
        plant_bad_device_key(database, stranger);
    }

    for (start, size, rows) in [(0, 1, 1), (0, 3, 3), (3, 3, 2), (5, 3, 0)] {
        work_count::reset();
        let read = page(database, start, size);
        let work = work_count::take();
        assert_eq!(read.rows().len(), rows);
        assert_eq!(
            work.canonical_key_checks,
            u32::try_from(rows).unwrap(),
            "{rows} rows"
        );
        assert_eq!(
            (
                work.classical_signature_checks,
                work.post_quantum_signature_checks
            ),
            (0, 0)
        );
    }
}

#[test]
fn a_malformed_head_or_correspondent_has_no_position_and_is_counted() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=3);
    let [open, damaged_head, damaged_correspondent] = strangers.as_slice() else {
        unreachable!()
    };
    overwrite(database, &names::head(&damaged_head.bytes()), &[0xFF; 3]);
    overwrite(
        database,
        &crate::correspondents::record_name(&damaged_correspondent.account),
        &[0xFF; 3],
    );
    overwrite(database, "message-request.v1.a.NOT-AN-ACCOUNT", &[1; 10]);

    let only = vec![open.bytes()];
    assert_eq!(seen(whole(database)), (only.clone(), 0, 3, only.clone()));
    assert_eq!(
        seen(page(database, 1, 1)),
        (Vec::new(), 0, 3, only),
        "every page counts the heads of the whole list"
    );
}

#[test]
fn an_accepted_account_has_no_position_even_when_its_head_was_left_behind() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=3);
    accept(database, &strangers[1]);
    accepted_with_its_head_kept(database, &strangers[2]);

    let only = vec![strangers[0].bytes()];
    assert_eq!(
        seen(whole(database)),
        (only.clone(), 0, 0, only),
        "an accepted account is not damage"
    );
}

#[test]
fn malformed_text_rows_and_the_strangers_setting_change_no_page() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=2);
    let before = seen(whole(database));

    plant_text(database, &strangers[0]);
    overwrite(database, &names::text(&strangers[1].bytes(), 0), &[0xFF; 3]);
    database
        .transaction(|transaction| set_refuses_strangers_in(transaction, true))
        .unwrap();
    assert_eq!(seen(whole(database)), before);

    overwrite(database, names::REFUSE_STRANGERS, &[0xFF; 3]);
    assert_eq!(seen(whole(database)), before);
}

#[test]
fn the_open_accounts_are_the_readable_heads_with_no_correspondent_and_no_contact_is_read() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=5);
    let [
        open,
        accepted,
        no_contact,
        damaged_head,
        damaged_correspondent,
    ] = strangers.as_slice()
    else {
        unreachable!()
    };
    accept(database, accepted);
    overwrite(database, &names::head(&damaged_head.bytes()), &[0xFF; 3]);
    overwrite(
        database,
        &crate::correspondents::record_name(&damaged_correspondent.account),
        &[0xFF; 3],
    );
    delete_contact_row(database, no_contact);

    let open_accounts = database.transaction(open_accounts_in).unwrap();

    let mut expected = [open.bytes(), no_contact.bytes()];
    expected.sort_unstable();
    assert_eq!(
        open_accounts, expected,
        "ascending, a request with no contact included"
    );
}

#[test]
fn a_profile_with_no_request_lists_nothing() {
    let profile = Profile::new();

    let open = profile.database.transaction(open_accounts_in).unwrap();

    assert_eq!(open.len(), 0);
    assert_eq!(
        seen(whole(&profile.database)),
        (Vec::new(), 0, 0, Vec::new())
    );
}

/// The delete of the requests `named`: how many went, stay unreadable and are gone.
fn deleted(database: &Database, named: &[RequestName]) -> (usize, usize, usize) {
    let named = named.iter().copied().collect();
    let settings = OutboxSettings::default();
    let report = database
        .transaction(|transaction| delete_named_in(transaction, &settings, &named, NOW, || false))
        .unwrap();
    (report.removed().len(), report.unreadable(), report.gone())
}

#[test]
fn a_row_gives_the_name_that_deletes_its_request_and_no_other() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=3);
    let page = whole(database);
    let [_, middle, _] = page.rows() else {
        panic!("three rows");
    };

    assert_eq!(deleted(database, &[middle.name()]), (1, 0, 0));

    let left = [&strangers[2], &strangers[0]].map(Stranger::bytes);
    assert_eq!(accounts(&whole(database)), left);
}

#[test]
fn every_page_names_each_damaged_head_of_a_request_and_its_name_deletes_it() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=4);
    for damaged in &strangers[..2] {
        overwrite(database, &names::head(&damaged.bytes()), &[0xFF; 3]);
    }

    for (start, size) in [(0, 1), (1, 1), (9, 1)] {
        let page = page(database, start, size);
        assert_eq!((page.unreadable(), page.damaged_heads().len()), (2, 2));
    }
    let named = whole(database).damaged_heads().to_vec();

    assert_eq!(deleted(database, &named), (2, 0, 0));
    let left = [&strangers[3], &strangers[2]].map(Stranger::bytes);
    assert_eq!(
        seen(whole(database)),
        (left.to_vec(), 0, 0, left.to_vec()),
        "nothing is unreadable any more"
    );
}

#[test]
fn what_no_delete_removes_has_no_name() {
    type Damage = fn(&Database, &Stranger);
    let damage_correspondent: Damage = |database, stranger| {
        let record = crate::correspondents::record_name(&stranger.account);
        overwrite(database, &record, &[0xFF; 3]);
    };
    let damage_head: Damage =
        |database, stranger| overwrite(database, &names::head(&stranger.bytes()), &[0xFF; 3]);
    let cases: [(&str, &[Damage], (usize, usize)); 6] = [
        ("damaged contact", &[delete_contact_row], (1, 0)),
        (
            "accepted, head left",
            &[accepted_with_its_head_kept],
            (0, 0),
        ),
        (
            "accepted, head damaged",
            &[accepted_with_its_head_kept, damage_head],
            (0, 1),
        ),
        ("damaged correspondent", &[damage_correspondent], (0, 1)),
        (
            "damaged correspondent and head",
            &[damage_correspondent, damage_head],
            (0, 1),
        ),
        (
            "a head that names no account",
            &[|database, stranger| {
                database
                    .transaction(|transaction| {
                        RawRecords::delete(transaction, &names::head(&stranger.bytes()))
                    })
                    .unwrap();
                overwrite(database, "message-request.v1.a.NOT-AN-ACCOUNT", &[0xFF; 3]);
            }],
            (0, 1),
        ),
    ];
    for (what, damages, counted) in cases {
        let profile = Profile::new();
        let database = &profile.database;
        let strangers = planted(database, 1..=1);
        for damage in damages {
            damage(database, &strangers[0]);
        }

        let page = whole(database);

        assert_eq!((page.left_out(), page.unreadable()), counted, "{what}");
        assert_eq!(page.rows().len(), 0, "{what}");
        assert!(page.damaged_heads().is_empty(), "{what}");
    }
}

/// The page reads no contact outside its rows, so only the delete finds that this one is damaged.
#[test]
fn a_damaged_head_over_a_damaged_contact_is_named_and_its_delete_leaves_and_counts_it() {
    let profile = Profile::new();
    let database = &profile.database;
    let strangers = planted(database, 1..=1);
    overwrite(database, &names::head(&strangers[0].bytes()), &[0xFF; 3]);
    delete_contact_row(database, &strangers[0]);
    work_count::reset();
    let named = whole(database).damaged_heads().to_vec();
    assert_eq!(
        work_count::take().canonical_key_checks,
        0,
        "no contact read"
    );

    assert_eq!(deleted(database, &named), (0, 1, 0));

    assert_eq!(whole(database).damaged_heads().len(), 1);
}
