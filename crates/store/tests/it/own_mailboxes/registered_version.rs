// SPDX-License-Identifier: AGPL-3.0-only
//! The registered-version record.

use super::support::{NODE, OTHER_NODE, fixture};
use crate::mailbox_common::{
    error_of, hex, mailbox_key, network, new_database, real_keys, reopen, write_key,
};
use pigeon_crypto::mothers::flipped_byte;
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::own_mailboxes::{
    advance, advance_in, create, discard_stale_registrations_in, discard_superseded_write_key_in,
    load, mark_registered, registered_version, stale_registrations,
};

fn registered_record_name(network_bytes: &[u8], node_address: &str) -> String {
    format!(
        "mailbox.registered.v1.{}.{}",
        hex(network_bytes),
        hex(node_address.as_bytes())
    )
}

#[test]
fn nothing_is_registered_before_a_node_accepted_a_version() {
    let fixture = fixture();

    assert_eq!(
        registered_version(&fixture.database, &fixture.mailbox, NODE).unwrap(),
        None
    );
}

#[test]
fn the_registered_record_follows_the_documented_layout() {
    let fixture = fixture();

    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();

    let stored = fixture
        .database
        .get(&registered_record_name(b"public", NODE))
        .unwrap()
        .expect("the record is under its documented name");
    assert_eq!(stored.len(), 41);
    assert_eq!(stored[0], 1, "format byte");
    assert_eq!(&stored[1..33], fixture.mailbox.mailbox_id().as_bytes());
    assert_eq!(&stored[33..], &1_u64.to_be_bytes());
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

    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();

    assert_eq!(
        registered_version(&fixture.database, &fixture.mailbox, NODE).unwrap(),
        Some(1)
    );
    assert_eq!(
        registered_version(&fixture.database, &fixture.mailbox, OTHER_NODE).unwrap(),
        None
    );
    assert_eq!(
        registered_version(&fixture.database, &private_mailbox, NODE).unwrap(),
        None
    );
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
    mark_registered(&database, &mailbox, NODE).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    let reloaded = load(&database, &root_key, &public).unwrap().unwrap();

    assert_eq!(
        registered_version(&database, &reloaded, NODE).unwrap(),
        Some(reloaded.registration_version()),
        "the recorded version is the current one, so the start sends nothing"
    );
}

#[test]
fn a_registered_record_that_is_not_canonical_is_refused_whole() {
    let fixture = fixture();
    let name = registered_record_name(b"public", NODE);
    let valid = {
        mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
        fixture.database.get(&name).unwrap().unwrap().to_vec()
    };
    let mut other_mailbox = valid.clone();
    other_mailbox[1] ^= 0x01;
    let mut long = valid.clone();
    long.push(0);
    let cases: [(&str, Vec<u8>); 6] = [
        ("empty", Vec::new()),
        ("short", valid[..40].to_vec()),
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
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, OTHER_NODE).unwrap();
    mark_registered(&fixture.database, &private_mailbox, NODE).unwrap();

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
    assert_eq!(
        registered_version(&fixture.database, &rotated, NODE).unwrap(),
        None
    );
    assert_eq!(
        registered_version(&fixture.database, &rotated, OTHER_NODE).unwrap(),
        None
    );
    assert_eq!(
        registered_version(&fixture.database, &private_mailbox, NODE).unwrap(),
        Some(1),
        "the other network keeps its record"
    );
}

#[test]
fn the_version_recorded_after_an_advance_is_the_new_one() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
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

    mark_registered(&fixture.database, &rotated, NODE).unwrap();

    assert_eq!(
        registered_version(&fixture.database, &rotated, NODE).unwrap(),
        Some(2)
    );
}

#[test]
fn a_failure_after_the_advance_keeps_the_registered_records_and_the_old_version() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
    mark_registered(&fixture.database, &fixture.mailbox, OTHER_NODE).unwrap();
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
            registered_version(&fixture.database, &unchanged, node).unwrap(),
            Some(1),
            "{node}"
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
    mark_registered(&fixture.database, &current, NODE).unwrap();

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
    assert_eq!(
        registered_version(&fixture.database, &current, NODE).unwrap(),
        Some(2)
    );
}

#[test]
fn a_registered_record_whose_node_part_is_not_canonical_hex_is_refused_in_the_advance() {
    let fixture = fixture();
    mark_registered(&fixture.database, &fixture.mailbox, NODE).unwrap();
    let bad_names = [
        format!("mailbox.registered.v1.{}.ABC", hex(b"public")),
        format!("mailbox.registered.v1.{}.0", hex(b"public")),
        format!("mailbox.registered.v1.{}.ff", hex(b"public")),
    ];

    for bad_name in bad_names {
        fixture.database.put(&bad_name, &[1]).unwrap();
        assert_eq!(
            error_of(advance(
                &fixture.database,
                &fixture.root_key,
                &fixture.mailbox,
                &write_key(&fixture.root_key),
            )),
            StoreError::Mailbox(MailboxError::OwnMailboxMalformed),
            "{bad_name}"
        );
        fixture.database.delete(&bad_name).unwrap();
    }
    assert_eq!(
        load(&fixture.database, &fixture.root_key, &network(b"public"))
            .unwrap()
            .unwrap()
            .registration_version(),
        1,
        "nothing was advanced"
    );
}
