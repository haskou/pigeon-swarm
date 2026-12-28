// SPDX-License-Identifier: AGPL-3.0-only
//! Which requests a delete of many takes: exactly the ones that were named, by the account and the
//! time each was first seen, and that are still there. The others keep every row, and a name that
//! fits none is counted.

use pigeon_core::message_requests::REQUEST_CAP;

use super::*;
use crate::message_requests::tests::fixtures::{accept, request_name};

/// The names of the requests of `strangers` as they are stored now.
fn names_of<'a>(
    database: &Database,
    strangers: impl IntoIterator<Item = &'a Stranger>,
) -> BTreeSet<RequestName> {
    strangers
        .into_iter()
        .map(|stranger| request_name(database, stranger))
        .collect()
}

/// How many of the named requests were removed, stay unreadable and are gone.
fn counts(report: &DeletedRequests) -> (usize, usize, usize) {
    (report.removed().len(), report.unreadable(), report.gone())
}

fn is_removed(database: &Database, stranger: &Stranger) -> bool {
    every_row_naming(database, &stranger.digits())
        .iter()
        .all(|(name, _)| may_stay(name))
}

#[test]
fn a_delete_of_two_named_requests_leaves_a_later_one_and_a_damaged_one_whole() {
    let (profile, strangers) = requests(&[1, 2, 3, 4]);
    let database = &profile.database;
    let [first, second, later, damaged] = strangers.as_slice() else {
        unreachable!()
    };
    let named = names_of(database, [first, second]);
    damage_head(database, damaged);
    let kept_before = [later, damaged].map(|kept| every_row_naming(database, &kept.digits()));

    let report = delete_named(database, &named).unwrap();

    let kept_after = [later, damaged].map(|kept| every_row_naming(database, &kept.digits()));
    assert_eq!(kept_after, kept_before, "what was not named stays whole");
    assert_eq!(counts(&report), (2, 0, 0));
    assert!(is_removed(database, first) && is_removed(database, second));
}

#[test]
fn with_no_name_nothing_is_deleted() {
    let (profile, _strangers) = requests(&[1, 2]);
    let before = everything(&profile.database);

    let report = delete_named(&profile.database, &BTreeSet::new()).unwrap();

    assert_eq!(counts(&report), (0, 0, 0));
    assert_eq!(everything(&profile.database), before);
}

/// What happens to a named request before the delete comes.
type Event = fn(&Database, &Stranger);

#[test]
fn a_named_request_that_is_gone_is_counted_changes_nothing_and_does_not_stop_the_others() {
    let events: [(&str, Event); 4] = [
        ("evicted", |database, account| {
            assert_eq!(evict_oldest(database), Ok(account.bytes()));
        }),
        ("deleted", |database, account| {
            delete(database, account).unwrap();
        }),
        ("accepted", accept),
        ("accepted with its head left", accepted_with_its_head_kept),
    ];
    for (event, happens) in events {
        let profile = Profile::new();
        let database = &profile.database;
        let (gone, other) = (Stranger::new(1), Stranger::new(2));
        plant_request(database, &gone, 10, false, &[entry(1)]);
        plant_request(database, &other, 20, false, &[entry(2)]);
        let named = names_of(database, [&gone, &other]);
        happens(database, &gone);
        let gone_before = every_row_naming(database, &gone.digits());

        let report = delete_named(database, &named).unwrap();

        assert_eq!(report.removed(), [other.account], "{event}");
        assert_eq!(counts(&report), (1, 0, 1), "{event}");
        assert_eq!(
            every_row_naming(database, &gone.digits()),
            gone_before,
            "{event}"
        );
        assert!(is_removed(database, &other), "{event}");
    }
}

#[test]
fn a_newer_request_of_a_named_account_stays_whole() {
    let (profile, strangers) = requests(&[1, 2]);
    let database = &profile.database;
    let (replaced, other) = (&strangers[0], &strangers[1]);
    let older = names_of(database, &strangers);
    delete(database, replaced).unwrap();
    plant_request(database, replaced, 11, false, &[entry(9)]);
    let newer_before = every_row_naming(database, &replaced.digits());

    let report = delete_named(database, &older).unwrap();

    assert_eq!(report.removed(), [other.account]);
    assert_eq!(counts(&report), (1, 0, 1));
    assert_eq!(every_row_naming(database, &replaced.digits()), newer_before);

    // Named by both of its times, the request that is there goes, whatever the order of the names.
    let mut both = older;
    both.insert(request_name(database, replaced));
    let report = delete_named(database, &both).unwrap();
    assert_eq!(report.removed(), [replaced.account]);
    assert_eq!(counts(&report), (1, 0, 2), "the older one and the other");
}

#[test]
fn at_the_cap_the_requests_that_evicted_named_ones_stay_and_the_rest_of_the_named_go() {
    const NEW: u8 = 3;
    let cap = u8::try_from(REQUEST_CAP).unwrap();
    let profile = Profile::new();
    let database = &profile.database;
    let arrives = |number: u8| {
        let stranger = Stranger::new(number);
        plant_request(database, &stranger, u64::from(number), false, &[]);
        stranger
    };
    let listed: Vec<Stranger> = (1..=cap).map(arrives).collect();
    let named = names_of(database, &listed);
    let newer: Vec<Stranger> = (cap + 1..=cap + NEW)
        .map(|number| {
            evict_oldest(database).unwrap();
            arrives(number)
        })
        .collect();
    let rows_of_the_newer = || -> Vec<_> {
        newer
            .iter()
            .map(|stranger| every_row_naming(database, &stranger.digits()))
            .collect()
    };
    let before = rows_of_the_newer();

    let (report, asked) = delete_asking(database, &named, |_| false);

    let new = usize::from(NEW);
    assert_eq!(counts(&report.unwrap()), (REQUEST_CAP - new, 0, new));
    assert_eq!(asked, REQUEST_CAP, "one question for each stored head");
    assert_eq!(rows_of_the_newer(), before);
    assert!(listed.iter().all(|stranger| is_removed(database, stranger)));
}

#[test]
fn the_name_of_a_damaged_head_fits_no_head_that_reads_back_and_the_other_way_round() {
    let (profile, strangers) = requests(&[1]);
    let database = &profile.database;
    let request = &strangers[0];
    let head = names::head(&request.bytes());
    let sound = database.get(&head).unwrap().unwrap().to_vec();
    let while_sound = names_of(database, [request]);
    damage_head(database, request);
    let while_damaged = names_of(database, [request]);
    let stays = |named: &BTreeSet<RequestName>| {
        let before = everything(database);
        let report = delete_named(database, named).unwrap();
        assert_eq!(counts(&report), (0, 0, 1));
        assert_eq!(everything(database), before);
    };

    stays(&while_sound);
    database
        .transaction(|transaction| RawRecords::put(transaction, &head, &sound))
        .unwrap();
    stays(&while_damaged);

    // The control: each name removes the request that it was taken from.
    damage_head(database, request);
    assert_eq!(
        counts(&delete_named(database, &while_damaged).unwrap()),
        (1, 0, 0)
    );
}

#[test]
fn the_stop_is_asked_before_a_head_that_was_not_named_too_and_leaves_every_row() {
    let (profile, strangers) = requests(&[1, 2, 3]);
    let database = &profile.database;
    let mut in_order: Vec<&Stranger> = strangers.iter().collect();
    in_order.sort_by_key(|stranger| stranger.bytes());
    let named = names_of(database, [in_order[0]]);
    let before = everything(database);

    let (stopped, asked) = delete_asking(database, &named, |question| question == 3);

    assert_eq!(stopped, Err(DeleteAllError::Stopped));
    assert_eq!(asked, 3, "the last head was not named");
    assert_eq!(everything(database), before, "the named one is back");
}
