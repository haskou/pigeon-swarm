// SPDX-License-Identifier: AGPL-3.0-only
//! The new use of a network whose use ended: the same mailbox at the next version with a new write
//! key, the resting record and its refusals, and the mailbox that is not made beside it.

use pigeon_store::own_mailboxes::{is_in_use_in, is_resting, is_resting_in, load, wake_in};

use super::{
    Database, ENDED, MailboxError, OTHER, Profile, SEED_A, StoreError, account, address, copy_id,
    end, ended, hex, key, mailbox_key, network, own_mailboxes, plant_copies, plant_owed,
    plant_unsent, profile, rows, write_key,
};

const MALFORMED: StoreError = StoreError::Mailbox(MailboxError::OwnMailboxMalformed);

/// Takes the network `id` back into use with a new write key, in a transaction of its own.
fn wake(profile: &Profile, id: &[u8]) -> Result<Option<u64>, StoreError> {
    let (root, write) = (&profile.root_key, write_key(&profile.root_key));
    profile
        .database
        .transaction(|transaction| wake_in(transaction, root, &network(id), &write))
}

/// Whether the network `id` is in use and whether its mailbox rests, read three ways.
fn standing(database: &Database, id: &[u8]) -> (bool, bool, bool) {
    let id = network(id);
    let read = database.transaction(|transaction| {
        let resting = is_resting_in(transaction, &id)?;
        Ok::<_, StoreError>((is_in_use_in(transaction, &id)?, resting))
    });
    let (in_use, resting) = read.unwrap();
    (in_use, resting, is_resting(database, &id).unwrap())
}

#[test]
fn a_new_use_takes_the_same_mailbox_back_one_version_higher_with_a_new_write_key() {
    let profile = profile();
    let database = &profile.database;
    let device = address(SEED_A, 1, key());
    plant_copies(database, &device, 1, ENDED);
    plant_owed(database, &account(SEED_A), copy_id(1, 9), ENDED);
    plant_unsent(database, &account(SEED_A), 1, ENDED);
    let read = |id| load(database, &profile.root_key, &network(id)).unwrap();
    let old = read(ENDED).unwrap();
    assert_eq!(standing(database, ENDED), (true, false, false));
    ended(end(database, ENDED));
    assert_eq!(standing(database, ENDED), (false, true, true));
    assert!(read(ENDED).is_none());
    let resting = rows(database);

    assert_eq!(wake(&profile, ENDED), Ok(Some(5)));

    assert_eq!(standing(database, ENDED), (true, false, false));
    let new = read(ENDED).unwrap();
    assert_eq!(new.mailbox_id(), old.mailbox_id());
    assert_eq!(
        new.mailbox_key().public_key().unwrap(),
        old.mailbox_key().public_key().unwrap()
    );
    assert_eq!(new.registration_version(), 5);
    assert_ne!(
        new.write_key().public_key().unwrap(),
        old.write_key().public_key().unwrap()
    );
    // No old row comes back: the new use changes the rows of the mailbox and nothing else.
    let of_no_mailbox = |(name, _): &&(String, Vec<u8>)| !name.starts_with("mailbox.");
    let after = rows(database);
    assert!(
        after
            .iter()
            .filter(of_no_mailbox)
            .eq(resting.iter().filter(of_no_mailbox))
    );
    let registered = database
        .names_with_prefix("mailbox.registered.v1.")
        .unwrap();
    assert_eq!(registered.len(), 1, "the one of the other network");
}

#[test]
fn a_network_whose_use_did_not_end_has_nothing_to_take_back() {
    let profile = profile();
    let before = rows(&profile.database);
    assert_eq!(wake(&profile, ENDED), Ok(None));
    assert_eq!(wake(&profile, b"never used"), Ok(None));
    assert_eq!(rows(&profile.database), before);

    ended(end(&profile.database, ENDED));
    assert_eq!(wake(&profile, ENDED), Ok(Some(5)));
    let after = rows(&profile.database);
    assert_eq!(wake(&profile, ENDED), Ok(None));
    assert_eq!(rows(&profile.database), after);
}

#[test]
fn an_end_and_a_new_use_can_follow_each_other_and_the_version_never_goes_back() {
    let profile = profile();
    for version in 5..8 {
        ended(end(&profile.database, ENDED));
        assert_eq!(wake(&profile, ENDED), Ok(Some(version)));
    }
}

#[test]
fn no_second_mailbox_is_made_beside_a_resting_one() {
    let profile = profile();
    let (database, root) = (&profile.database, &profile.root_key);
    ended(end(database, ENDED));
    let before = rows(database);

    let made = own_mailboxes::create(
        database,
        root,
        &network(ENDED),
        &mailbox_key(root),
        &write_key(root),
        1,
    );

    assert_eq!(
        made.map(drop),
        Err(StoreError::Mailbox(MailboxError::NetworkNotInUse))
    );
    assert_eq!(rows(database), before);
}

#[test]
fn a_resting_record_that_is_not_exactly_one_is_refused_and_left() {
    let profile = profile();
    let database = &profile.database;
    ended(end(database, ENDED));
    let name = format!("mailbox.rest.v1.{}", hex(ENDED));
    let good = database.get(&name).unwrap().unwrap().to_vec();
    let with = |at: usize, byte: u8| {
        let mut value = good.clone();
        value[at] = byte;
        value
    };
    for (what, value) in [
        ("empty", Vec::new()),
        ("cut", good[..102].to_vec()),
        ("a trailing byte", [good.clone(), vec![0]].concat()),
        ("another format", with(0, 2)),
        ("another key type", with(1, 4)),
    ] {
        database.put(&name, &value).unwrap();
        let before = rows(database);
        assert_eq!(wake(&profile, ENDED), Err(MALFORMED), "{what}");
        assert_eq!(rows(database), before, "{what}");
    }

    let mut last = good.clone();
    last[34..42].copy_from_slice(&u64::MAX.to_be_bytes());
    database.put(&name, &last).unwrap();
    assert_eq!(
        wake(&profile, ENDED),
        Err(StoreError::Mailbox(
            MailboxError::OwnMailboxVersionExhausted
        ))
    );
    assert_eq!(database.get(&name).unwrap().unwrap().to_vec(), last);
}

#[test]
fn a_new_use_beside_a_mailbox_in_use_is_refused_and_nothing_moves() {
    let profile = profile();
    let database = &profile.database;
    let other = format!("mailbox.own.v1.{}", hex(OTHER));
    let stored = database.get(&other).unwrap().unwrap().to_vec();
    ended(end(database, ENDED));
    let own = format!("mailbox.own.v1.{}", hex(ENDED));
    database.put(&own, &stored).unwrap();
    let before = rows(database);

    assert_eq!(wake(&profile, ENDED), Err(MALFORMED));

    assert_eq!(rows(database), before);
}
