// SPDX-License-Identifier: AGPL-3.0-only
//! The node a received grant names, at the one gate every grant passes before it is stored and
//! on load (ADR 0021 section 2.16.1, item 3), on a real profile over a `SQLCipher` file. Each
//! refusal leaves the held grant as it was, is a typed store error, and writes no log line.

use pigeon_crypto::write_grant::{GrantNode, ReceivedWriteGrant, WriteGrant};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    received_grants::{GrantOutcome, SenderDeviceAddress, plant_row_for_a_test},
};

use crate::{
    grant_node::{append_node_for_tests, node_for_tests, node_of_address},
    profile::Profile,
    test_network::fixed_peer_id,
};

const SEED: &[u8] = pigeon_crypto::mothers::provisioning_b();
const PASSWORD: &str = "grant node test password";

fn profile(directory: &tempfile::TempDir) -> Profile {
    Profile::open_or_create(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        SEED,
    )
    .unwrap()
}

fn sender() -> SenderDeviceAddress {
    SenderDeviceAddress::parse(&format!("{}.{}", "aa".repeat(32), "bb".repeat(32))).unwrap()
}

fn public() -> NetworkId {
    NetworkId::new(b"public".to_vec()).unwrap()
}

/// A grant of the mailbox `[7; 32]` in `public` at `version` with the write key `scalar`, whose
/// node field is `node` (the length byte and the bytes).
fn grant_with(version: u64, scalar: u8, node: &[u8]) -> ReceivedWriteGrant {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[7_u8; 32]);
    record.extend_from_slice(&[scalar; 32]);
    record.extend_from_slice(&version.to_be_bytes());
    record.push(u8::try_from(node.len()).unwrap());
    record.extend_from_slice(node);
    WriteGrant::parse(&record).unwrap()
}

/// As [`grant_with`], naming the test node `index`.
fn grant_at(version: u64, scalar: u8, index: u8) -> ReceivedWriteGrant {
    let mut field = Vec::new();
    append_node_for_tests(&mut field, index);
    grant_with(version, scalar, &field[1..])
}

/// Another address of the node of `node_for_tests(1)`.
fn relay_of_node_one() -> GrantNode {
    let relay = format!("/dns4/relay.example/tcp/9/p2p/{}", fixed_peer_id(1));
    node_of_address(&relay).unwrap()
}

fn store(profile: &Profile, grant: &ReceivedWriteGrant) -> Result<GrantOutcome, StoreError> {
    profile
        .vault
        .store_received_grant(&profile.database, &sender(), grant)
}

/// The node of the grant held for the sender in `public`, and its version.
fn held(profile: &Profile) -> Option<(GrantNode, u64)> {
    profile
        .vault
        .received_grant(&profile.database, &sender(), &public())
        .unwrap()
        .map(|grant| (grant.node().clone(), grant.registration_version()))
}

#[test]
fn a_grant_that_names_a_canonical_node_is_stored_with_it() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);

    assert_eq!(
        store(&profile, &grant_at(1, 9, 1)).unwrap(),
        GrantOutcome::Stored
    );

    assert_eq!(held(&profile), Some((node_for_tests(1), 1)));
}

/// Killer: a node field that is no canonical address is refused before the store, so the held
/// grant keeps its node and no `Put` can ever be sent to bytes a sender made up.
#[test]
fn a_grant_whose_node_is_not_a_canonical_address_is_refused_and_the_held_grant_stays() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);
    store(&profile, &grant_at(1, 9, 1)).unwrap();

    for (case, node) in [
        ("text, not an address", b"node-a".as_slice()),
        ("one byte", &[0x04]),
        ("the longest field, not an address", &[0x04; 255]),
    ] {
        let refused = store(&profile, &grant_with(2, 9, node));

        assert_eq!(
            refused,
            Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)),
            "{case}"
        );
        assert_eq!(held(&profile), Some((node_for_tests(1), 1)), "{case}");
    }
}

/// The contact reaches the same node at another address: the write key is good there, so the held
/// grant takes the address, in both directions.
#[test]
fn the_held_version_at_another_address_of_its_node_takes_the_address_received_last() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);
    store(&profile, &grant_at(3, 9, 1)).unwrap();

    for node in [relay_of_node_one(), node_for_tests(1)] {
        assert_eq!(
            store(&profile, &grant_with(3, 9, node.as_bytes())),
            Ok(GrantOutcome::Replaced)
        );
        assert_eq!(held(&profile), Some((node, 3)));
    }
}

/// Killer: the same network, mailbox and version with another node or another key is a conflict,
/// not a move: neither can change under a version the contact already holds.
#[test]
fn the_held_version_at_another_node_or_with_another_key_is_a_conflict_and_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);
    store(&profile, &grant_at(3, 9, 1)).unwrap();

    for (case, other) in [
        ("another node", grant_at(3, 9, 2)),
        ("another key", grant_at(3, 8, 1)),
        (
            "another key at another address of the node",
            grant_with(3, 8, relay_of_node_one().as_bytes()),
        ),
    ] {
        assert_eq!(
            store(&profile, &other),
            Err(StoreError::Mailbox(MailboxError::ReceivedGrantConflict)),
            "{case}"
        );
        assert_eq!(held(&profile), Some((node_for_tests(1), 3)), "{case}");
    }
    // The very same grant again is ignored.
    assert_eq!(
        store(&profile, &grant_at(3, 9, 1)).unwrap(),
        GrantOutcome::Ignored
    );
}

#[test]
fn a_lower_version_is_ignored_whatever_node_it_names() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);
    store(&profile, &grant_at(3, 9, 1)).unwrap();

    for lower in [
        grant_at(2, 8, 2),
        grant_with(2, 9, relay_of_node_one().as_bytes()),
    ] {
        assert_eq!(store(&profile, &lower), Ok(GrantOutcome::Ignored));
        assert_eq!(held(&profile), Some((node_for_tests(1), 3)));
    }
}

/// A higher version replaces the grant and names its own node: the contact moved its mailbox.
#[test]
fn a_higher_version_replaces_the_grant_and_names_its_node() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);
    store(&profile, &grant_at(1, 9, 1)).unwrap();

    assert_eq!(
        store(&profile, &grant_at(2, 8, 2)).unwrap(),
        GrantOutcome::Replaced
    );

    assert_eq!(held(&profile), Some((node_for_tests(2), 2)));
}

/// Killer: the node is checked again on load, before every `Put`: a stored record whose node
/// bytes were changed on disk is refused, not used.
#[test]
fn a_stored_grant_whose_node_was_changed_on_disk_is_refused_on_load() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);
    store(&profile, &grant_at(1, 9, 1)).unwrap();
    let name = profile
        .database
        .names_with_prefix("grant.v1.")
        .unwrap()
        .remove(0);
    let mut record = profile.database.get(&name).unwrap().unwrap();
    let node_len = node_for_tests(1).as_bytes().len();
    let at = record.len() - node_len;
    record[at..].fill(0x04);
    plant_row_for_a_test(&profile.database, &name, &record).unwrap();

    let loaded = profile
        .vault
        .received_grant(&profile.database, &sender(), &public());

    assert_eq!(
        loaded.err(),
        Some(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))
    );
}

/// The store of a grant inside a caller's transaction: the path of the grants of a sibling device
/// and of the own grants kept by the gate.
fn store_in_a_transaction(
    profile: &Profile,
    grant: &ReceivedWriteGrant,
) -> Result<GrantOutcome, StoreError> {
    profile
        .database
        .transaction::<_, StoreError>(|transaction| {
            profile
                .vault
                .store_received_grant_in(transaction, &sender(), grant)
        })
}

/// Killer: a node field that is no canonical address is refused before the store inside the
/// transaction too, and nothing is stored for it.
#[test]
fn a_grant_in_a_transaction_whose_node_is_not_a_canonical_address_is_refused_and_not_stored() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);

    let refused = store_in_a_transaction(&profile, &grant_with(1, 9, b"node-a"));

    assert_eq!(
        refused,
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))
    );
    assert_eq!(held(&profile), None);
}

/// The positive twin: the same grant naming a canonical node is stored by the same call.
#[test]
fn a_grant_in_a_transaction_that_names_a_canonical_node_is_stored() {
    let directory = tempfile::tempdir().unwrap();
    let profile = profile(&directory);

    let stored = store_in_a_transaction(&profile, &grant_at(1, 9, 1));

    assert_eq!(stored.unwrap(), GrantOutcome::Stored);
    assert_eq!(held(&profile), Some((node_for_tests(1), 1)));
}
