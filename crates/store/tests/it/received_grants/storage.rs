// SPDX-License-Identifier: AGPL-3.0-only
//! Storing a received grant: the layout, replacement by a higher version and the canonical names.

use super::support::{fresh_mailbox_id, record_name, sender};
use crate::mailbox_common::{
    error_of, file_contains, network, new_database, real_keys, received_grant, received_grant_at,
    reopen,
};
use pigeon_store::error::{MailboxError, StoreError};
use pigeon_store::received_grants::{
    GrantOutcome, SenderDeviceAddress, held, held_version, held_with_nodes, load, store,
};

#[test]
fn an_account_without_grants_holds_none() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));

    assert!(
        load(&database, &root_key, &from, &public)
            .unwrap()
            .is_none()
    );
    assert_eq!(held_version(&database, &from, &public).unwrap(), None);
    assert_eq!(held(&database).unwrap().len(), 0);
    assert_eq!(held_with_nodes(&database).unwrap().len(), 0);
}

#[test]
fn a_stored_grant_loads_back_after_a_restart_with_a_working_key() {
    let (root_key, database_key, wrapped) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let received = received_grant(&public, mailbox_id, 3);

    let outcome = store(&database, &root_key, &from, &received).unwrap();
    drop(database);

    assert_eq!(outcome, GrantOutcome::Stored);
    let database = reopen(&path, &root_key, &wrapped);
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    assert_eq!(loaded.sender(), &from);
    assert_eq!(loaded.network(), &public);
    assert_eq!(loaded.mailbox_id(), &mailbox_id);
    assert_eq!(loaded.registration_version(), 3);
    assert_eq!(
        loaded.write_key().public_key().unwrap(),
        received.write_key().public_key().unwrap()
    );
    assert_eq!(held_version(&database, &from, &public).unwrap(), Some(3));
    assert_eq!(
        held_with_nodes(&database).unwrap(),
        vec![(from.clone(), public.clone(), loaded.node().clone())],
        "the listing names the node of the record with no key opened"
    );
    assert_eq!(held(&database).unwrap(), vec![(from, public)]);
}

#[test]
fn the_record_follows_the_documented_layout_and_the_file_holds_it_only_encrypted() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let received = received_grant(&public, mailbox_id, 3);
    store(&database, &root_key, &from, &received).unwrap();

    let record = database
        .get(&record_name(&from, b"public"))
        .unwrap()
        .unwrap()
        .to_vec();
    drop(database);

    assert_eq!(record.len(), 136 + b"node-a".len());
    assert_eq!(
        record[0], 3,
        "the format of the received kind (ADR 0012 V20)"
    );
    assert_eq!(&record[1..33], mailbox_id.as_bytes());
    assert_eq!(&record[33..41], &3_u64.to_be_bytes());
    assert_eq!(
        &record[41..74],
        &received.write_key().public_key().unwrap().serialize()
    );
    assert!(
        !file_contains(&path, &record[74..135]),
        "sealed received key in the file"
    );
    assert!(
        !file_contains(&path, from.as_str().as_bytes()),
        "sender address in the file"
    );
}

#[test]
fn a_node_of_one_byte_and_one_of_255_bytes_both_load_back_with_their_node() {
    for node in [vec![7_u8], vec![9_u8; 255]] {
        let (root_key, database_key, wrapped) = real_keys("received grants password");
        let directory = tempfile::tempdir().unwrap();
        let (path, database) = new_database(&directory, &database_key);
        let (from, public) = (sender('a', 'b'), network(b"public"));
        let mailbox_id = fresh_mailbox_id(&root_key);
        let received = received_grant_at(&public, mailbox_id, 3, &node);

        store(&database, &root_key, &from, &received).unwrap();
        let record_len = database
            .get(&record_name(&from, b"public"))
            .unwrap()
            .unwrap()
            .len();
        drop(database);

        assert_eq!(
            record_len,
            135 + 1 + node.len(),
            "fixed part, length byte, node"
        );
        let database = reopen(&path, &root_key, &wrapped);
        let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
        assert_eq!(loaded.node().as_bytes(), node.as_slice());
    }
}

#[test]
fn a_higher_version_of_the_same_mailbox_replaces_the_grant() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, mailbox_id, 1),
    )
    .unwrap();
    let rotated = received_grant(&public, mailbox_id, 2);

    let outcome = store(&database, &root_key, &from, &rotated).unwrap();

    assert_eq!(outcome, GrantOutcome::Replaced);
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    assert_eq!(loaded.registration_version(), 2);
    assert_eq!(
        loaded.write_key().public_key().unwrap(),
        rotated.write_key().public_key().unwrap()
    );
    assert_eq!(
        held(&database).unwrap().len(),
        1,
        "replaced in place, not added"
    );
}

#[test]
fn a_lower_version_is_ignored_and_the_held_grant_is_untouched() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, mailbox_id, 5),
    )
    .unwrap();
    let before = database
        .get(&record_name(&from, b"public"))
        .unwrap()
        .unwrap()
        .to_vec();

    let outcome = store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, mailbox_id, 4),
    )
    .unwrap();

    assert_eq!(outcome, GrantOutcome::Ignored);
    assert_eq!(
        database
            .get(&record_name(&from, b"public"))
            .unwrap()
            .unwrap()
            .to_vec(),
        before
    );
}

#[test]
fn the_same_grant_again_is_ignored_and_another_key_at_the_same_version_is_a_conflict() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let mailbox_id = fresh_mailbox_id(&root_key);
    let first = received_grant(&public, mailbox_id, 2);
    store(&database, &root_key, &from, &first).unwrap();
    let before = database
        .get(&record_name(&from, b"public"))
        .unwrap()
        .unwrap()
        .to_vec();

    assert_eq!(
        store(&database, &root_key, &from, &first).unwrap(),
        GrantOutcome::Ignored
    );
    let conflict = error_of(store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, mailbox_id, 2),
    ));

    assert_eq!(
        conflict,
        StoreError::Mailbox(MailboxError::ReceivedGrantConflict)
    );
    assert_eq!(
        database
            .get(&record_name(&from, b"public"))
            .unwrap()
            .unwrap()
            .to_vec(),
        before
    );
}

#[test]
fn a_grant_for_another_mailbox_of_the_same_sender_and_network_is_refused() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (from, public) = (sender('a', 'b'), network(b"public"));
    let held_id = fresh_mailbox_id(&root_key);
    store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, held_id, 1),
    )
    .unwrap();

    let refused = error_of(store(
        &database,
        &root_key,
        &from,
        &received_grant(&public, fresh_mailbox_id(&root_key), 9),
    ));

    assert_eq!(
        refused,
        StoreError::Mailbox(MailboxError::ReceivedGrantMailboxChanged)
    );
    let loaded = load(&database, &root_key, &from, &public).unwrap().unwrap();
    assert_eq!(
        (loaded.mailbox_id(), loaded.registration_version()),
        (&held_id, 1)
    );
}

#[test]
fn grants_of_other_senders_and_other_networks_are_independent() {
    let (root_key, database_key, _) = real_keys("received grants password");
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let (first, second) = (sender('a', 'b'), sender('a', 'c'));
    let (public, private) = (network(b"public"), network(b"private-1"));
    for (from, net, version) in [
        (&first, &public, 1),
        (&first, &private, 2),
        (&second, &public, 3),
    ] {
        let outcome = store(
            &database,
            &root_key,
            from,
            &received_grant(net, fresh_mailbox_id(&root_key), version),
        )
        .unwrap();
        assert_eq!(outcome, GrantOutcome::Stored);
    }

    assert_eq!(held_version(&database, &first, &public).unwrap(), Some(1));
    assert_eq!(held_version(&database, &first, &private).unwrap(), Some(2));
    assert_eq!(held_version(&database, &second, &public).unwrap(), Some(3));
    assert_eq!(held_version(&database, &second, &private).unwrap(), None);
    assert_eq!(held(&database).unwrap().len(), 3);
}

#[test]
fn a_sender_address_must_be_the_canonical_name() {
    let digits = "a".repeat(64);
    let good = format!("{digits}.{digits}");

    assert!(SenderDeviceAddress::parse(&good).is_ok());
    for bad in [
        String::new(),
        digits.clone(),
        format!("{digits}{digits}"),
        format!("{digits}.{}", "A".repeat(64)),
        format!("{digits}.{}", "g".repeat(64)),
        format!("{digits}-{digits}"),
        format!("{digits}.{digits}.{digits}"),
        format!("{}.{digits}", "a".repeat(63)),
        format!("{digits}.{}", "a".repeat(62)),
        format!("{digits}.{}g", "a".repeat(63)),
        format!("{}.{}", "a".repeat(62), "a".repeat(66)),
        format!("{}.{digits}", "A".repeat(64)),
        format!("{good} "),
    ] {
        assert_eq!(
            SenderDeviceAddress::parse(&bad).err(),
            Some(StoreError::Mailbox(MailboxError::SenderAddressInvalid)),
            "{bad:?}"
        );
    }
}
