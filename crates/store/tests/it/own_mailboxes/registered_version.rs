// SPDX-License-Identifier: AGPL-3.0-only
//! The registered-version record.

use super::support::{NODE, OTHER_NODE, address, fixture, version_at};
use crate::mailbox_common::{
    error_of, hex, mailbox_key, network, new_database, real_keys, reopen, write_key,
};
use pigeon_crypto::{mothers::flipped_byte, write_grant::GrantNode};
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes::{
    advance, advance_in, create, discard_stale_registrations_in, discard_superseded_write_key_in,
    holds_registration, load, mark_registered, move_registered_with, registered_version,
    stale_registrations, stored_version,
};

fn registered_record_name(network_bytes: &[u8], peer_id: &[u8]) -> String {
    format!(
        "mailbox.registered.v1.{}.{}",
        hex(network_bytes),
        hex(peer_id)
    )
}

#[test]
fn nothing_is_registered_before_a_node_accepted_a_version() {
    let fixture = fixture();

    assert_eq!(version_at(&fixture.database, &fixture.mailbox, NODE), None);
}

#[test]
fn a_registered_record_is_named_by_the_peer_id_and_carries_the_address() {
    let fixture = fixture();

    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();

    let mut expected = vec![1];
    expected.extend_from_slice(fixture.mailbox.mailbox_id().as_bytes());
    expected.extend_from_slice(&1_u64.to_be_bytes());
    expected.push(11);
    expected.extend_from_slice(b"the address");
    let name = registered_record_name(b"public", NODE);
    let stored = fixture.database.get(&name).unwrap().unwrap();
    assert_eq!(stored.to_vec(), expected);
    assert_eq!(
        fixture
            .database
            .names_with_prefix("mailbox.registered.")
            .unwrap(),
        vec![name]
    );
    let read = registered_version(&fixture.database, &fixture.mailbox, NODE).unwrap();
    let read = read.expect("the record reads back");
    assert_eq!((read.version(), read.address()), (1, &address()));
}

#[test]
fn a_record_takes_a_peer_id_and_an_address_of_up_to_255_bytes() {
    let fixture = fixture();
    let longest = GrantNode::new(&[7; 255]).unwrap();

    mark_registered(&fixture.database, &fixture.mailbox, &[9; 255], &longest).unwrap();

    let read = registered_version(&fixture.database, &fixture.mailbox, &[9; 255]).unwrap();
    assert_eq!(read.unwrap().address(), &longest);
    for refused in [&[][..], &[9; 256]] {
        let malformed = StoreError::Mailbox(MailboxError::OwnMailboxMalformed);
        assert_eq!(
            mark_registered(&fixture.database, &fixture.mailbox, refused, &longest),
            Err(malformed)
        );
        assert_eq!(
            registered_version(&fixture.database, &fixture.mailbox, refused),
            Err(malformed)
        );
    }
}

/// The address of the record at `NODE`.
fn recorded_address(fixture: &super::support::Fixture) -> GrantNode {
    let read = registered_version(&fixture.database, &fixture.mailbox, NODE).unwrap();
    read.unwrap().address().clone()
}

#[test]
fn a_move_replaces_the_address_and_commits_with_the_write_of_the_caller_or_not_at_all() {
    let fixture = fixture();
    let relay = GrantNode::new(b"the relay").unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();
    let (database, mailbox) = (&fixture.database, &fixture.mailbox);

    let failed = move_registered_with(database, mailbox, NODE, &relay, |_| {
        Err(StoreError::StorageMissingOrPresent)
    });
    assert_eq!(failed, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(recorded_address(&fixture), address());

    move_registered_with(database, mailbox, NODE, &relay, |transaction| {
        transaction
            .put_if_absent("a write of the caller", &[1])
            .map(drop)
    })
    .unwrap();
    assert_eq!(recorded_address(&fixture), relay);
    assert_eq!(version_at(database, mailbox, NODE), Some(1));
    assert!(database.get("a write of the caller").unwrap().is_some());
}

#[test]
fn a_move_is_refused_unless_the_node_holds_the_version_of_the_mailbox() {
    let fixture = fixture();
    let (database, changed) = (
        &fixture.database,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged)),
    );
    let refused = |mailbox| move_registered_with(database, mailbox, NODE, &address(), |_| Ok(()));

    assert_eq!(refused(&fixture.mailbox), changed, "no record");
    mark_registered(database, &fixture.mailbox, NODE, &address()).unwrap();
    let old_record = database
        .get(&registered_record_name(b"public", NODE))
        .unwrap()
        .unwrap();
    advance(
        database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();
    let rotated = load(database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();
    database
        .put(&registered_record_name(b"public", NODE), &old_record)
        .unwrap();
    assert_eq!(refused(&rotated), changed, "the record of an older version");
    assert_eq!(version_at(database, &rotated, NODE), Some(1));
}

#[test]
fn an_accepted_version_is_recorded_for_that_node_and_network_only() {
    let fixture = fixture();
    let private = network(b"private");
    create(
        &fixture.database,
        &fixture.root_key,
        &private,
        &mailbox_key(&fixture.root_key),
        &write_key(&fixture.root_key),
        1,
    )
    .unwrap();
    let private_mailbox = load(&fixture.database, &fixture.root_key, &private)
        .unwrap()
        .unwrap();

    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();

    assert_eq!(
        version_at(&fixture.database, &fixture.mailbox, NODE),
        Some(1)
    );
    assert_eq!(
        version_at(&fixture.database, &fixture.mailbox, OTHER_NODE),
        None
    );
    assert_eq!(version_at(&fixture.database, &private_mailbox, NODE), None);
}

#[test]
fn a_restart_finds_the_version_recorded_so_a_start_does_not_register_again() {
    let (root_key, database_key, wrapped) = real_keys("own mailboxes password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let public = network(b"public");
    create(
        &database,
        &root_key,
        &public,
        &mailbox_key(&root_key),
        &write_key(&root_key),
        1,
    )
    .unwrap();
    let mailbox = load(&database, &root_key, &public).unwrap().unwrap();
    mark_registered(&database, &mailbox, NODE, &address()).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let reloaded = load(&database, &root_key, &public).unwrap().unwrap();

    assert_eq!(
        version_at(&database, &reloaded, NODE),
        Some(reloaded.registration_version()),
        "the recorded version is the current one, so the start sends nothing"
    );
}

#[test]
fn a_registered_record_that_is_not_canonical_is_refused_whole() {
    let fixture = fixture();
    let name = registered_record_name(b"public", NODE);
    let valid = {
        mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();
        fixture.database.get(&name).unwrap().unwrap().to_vec()
    };
    let mut other_mailbox = valid.clone();
    other_mailbox[1] ^= 0x01;
    let mut long = valid.clone();
    long.push(0);
    let mut no_address = valid[..41].to_vec();
    no_address.push(0);
    let mut too_long = valid[..41].to_vec();
    too_long.extend_from_slice(&[0xff; 257]);
    let cases: [(&str, Vec<u8>); 9] = [
        ("empty", Vec::new()),
        ("short", valid[..40].to_vec()),
        ("the layout with no address", valid[..41].to_vec()),
        ("an address of no byte", no_address),
        ("longer than any record", too_long),
        ("long", long),
        ("unknown format byte", flipped_byte(&valid, 0)),
        ("another mailbox", other_mailbox),
        ("old layout without a format byte", valid[1..].to_vec()),
    ];

    for (label, value) in cases {
        fixture.database.put(&name, &value).unwrap();
        assert_eq!(
            registered_version(&fixture.database, &fixture.mailbox, NODE),
            Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed)),
            "{label}"
        );
    }
}

#[test]
fn an_advance_removes_the_registered_records_of_its_network_and_no_other() {
    let fixture = fixture();
    let private = network(b"private");
    create(
        &fixture.database,
        &fixture.root_key,
        &private,
        &mailbox_key(&fixture.root_key),
        &write_key(&fixture.root_key),
        1,
    )
    .unwrap();
    let private_mailbox = load(&fixture.database, &fixture.root_key, &private)
        .unwrap()
        .unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, OTHER_NODE, &address()).unwrap();
    mark_registered(&fixture.database, &private_mailbox, NODE, &address()).unwrap();

    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();

    let rotated = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(rotated.registration_version(), 2);
    assert_eq!(version_at(&fixture.database, &rotated, NODE), None);
    assert_eq!(version_at(&fixture.database, &rotated, OTHER_NODE), None);
    assert_eq!(
        version_at(&fixture.database, &private_mailbox, NODE),
        Some(1),
        "the other network keeps its record"
    );
}

#[test]
fn the_version_recorded_after_an_advance_is_the_new_one() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();
    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();
    let rotated = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();

    mark_registered(&fixture.database, &rotated, NODE, &address()).unwrap();

    assert_eq!(version_at(&fixture.database, &rotated, NODE), Some(2));
}

#[test]
fn a_failure_after_the_advance_keeps_the_registered_records_and_the_old_version() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, OTHER_NODE, &address()).unwrap();
    let stale = stale_registrations(&fixture.database, &fixture.mailbox).unwrap();
    assert_eq!(stale.len(), 2);

    let result: Result<(), StoreError> = fixture.database.transaction(|transaction| {
        let step = advance_in(
            transaction,
            &fixture.root_key,
            &fixture.mailbox,
            &write_key(&fixture.root_key),
        )?;
        discard_superseded_write_key_in(transaction, &step)?;
        assert_eq!(discard_stale_registrations_in(transaction, &stale)?, 2);
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    });

    assert_eq!(
        result,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    );
    let unchanged = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.registration_version(), 1);
    for node in [NODE, OTHER_NODE] {
        assert_eq!(
            version_at(&fixture.database, &unchanged, node),
            Some(1),
            "{node:?}"
        );
    }
}

#[test]
fn an_advance_from_a_stale_read_removes_no_registered_record() {
    let fixture = fixture();
    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();
    let current = load(&fixture.database, &fixture.root_key, &network(b"public"))
        .unwrap()
        .unwrap();
    mark_registered(&fixture.database, &current, NODE, &address()).unwrap();

    let refused = error_of(advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    ));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::OwnMailboxChanged)
    );
    assert_eq!(version_at(&fixture.database, &current, NODE), Some(2));
}

/// A rotation shuts out a revoked device, so no name may refuse it: a node part
/// that is an address text, the bytes of a peer id (no UTF-8) or no hex at all.
#[test]
fn a_rotation_removes_every_registered_record_of_its_network_whatever_its_node_part_is() {
    let fixture = fixture();
    let node_parts = [
        hex(b"/ip4/127.0.0.1/tcp/4001"),
        hex(NODE),
        "ABC".to_owned(),
        String::new(),
    ];
    let prefix = format!("mailbox.registered.v1.{}.", hex(b"public"));
    for node_part in &node_parts {
        let name = format!("{prefix}{node_part}");
        fixture.database.put(&name, &[1]).unwrap();
    }
    // The name of this network starts with the hex of the other one.
    let other_network = format!("mailbox.registered.v1.{}.{}", hex(b"public2"), hex(NODE));
    fixture.database.put(&other_network, &[1]).unwrap();

    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();

    assert_eq!(
        fixture.database.names_with_prefix(&prefix).unwrap(),
        Vec::<String>::new()
    );
    assert!(fixture.database.get(&other_network).unwrap().is_some());
}

/// The hex of one name starts with the hex of the other, so a prefix that did not end the name of
/// the network would answer for both.
#[test]
fn whether_a_node_accepted_a_mailbox_is_answered_for_the_whole_name_of_its_network() {
    let fixture = fixture();
    let holds = |name: &[u8]| holds_registration(&fixture.database, &network(name)).unwrap();
    assert!(
        !holds(b"public"),
        "a created mailbox was accepted by nobody"
    );

    mark_registered(&fixture.database, &fixture.mailbox, NODE, &address()).unwrap();

    assert!(holds(b"public"));
    assert!(!holds(b"publi"));
    assert!(!holds(b"public2"));
}

#[test]
fn the_stored_version_is_the_one_of_the_mailbox_of_that_network() {
    let fixture = fixture();
    let stored = |name: &[u8]| stored_version(&fixture.database, &network(name));
    assert_eq!(stored(b"public"), Ok(Some(1)));
    assert_eq!(stored(b"publi"), Ok(None));

    advance(
        &fixture.database,
        &fixture.root_key,
        &fixture.mailbox,
        &write_key(&fixture.root_key),
    )
    .unwrap();

    assert_eq!(stored(b"public"), Ok(Some(2)));
    let name = super::support::mailbox_record_name(b"public");
    let record = fixture.database.get(&name).unwrap().unwrap().to_vec();
    fixture.database.put(&name, &record[1..]).unwrap();
    assert_eq!(
        stored(b"public"),
        Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
    );
}
