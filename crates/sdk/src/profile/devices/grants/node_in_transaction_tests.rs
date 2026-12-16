// SPDX-License-Identifier: AGPL-3.0-only
//! The canonical check of the node a received grant names, on the store of a grant inside a
//! caller's transaction (ADR 0021 section 2.16.1, item 3): the path of the grants of a sibling
//! device and of the own grants kept by the gate. `node_tests` holds the same rule on the
//! store of its own transaction and on load.

use pigeon_crypto::write_grant::{ReceivedWriteGrant, WriteGrant};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    received_grants::{GrantOutcome, SenderDeviceAddress},
};

use crate::{grant_node::node_for_tests, profile::Profile};

const SEED: &[u8] = pigeon_crypto::mothers::provisioning_b();
const PASSWORD: &str = "grant node in transaction test password";

fn sender() -> SenderDeviceAddress {
    SenderDeviceAddress::parse(&format!("{}.{}", "aa".repeat(32), "bb".repeat(32))).unwrap()
}

/// A grant of the mailbox `[7; 32]` in `public` at version 1, whose node field is `node`.
fn grant_naming(node: &[u8]) -> ReceivedWriteGrant {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[7_u8; 32]);
    record.extend_from_slice(&[9_u8; 32]);
    record.extend_from_slice(&1_u64.to_be_bytes());
    record.push(u8::try_from(node.len()).unwrap());
    record.extend_from_slice(node);
    WriteGrant::parse(&record).unwrap()
}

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

fn holds_a_grant(profile: &Profile) -> bool {
    let public = NetworkId::new(b"public".to_vec()).unwrap();
    profile
        .vault
        .received_grant(&profile.database, &sender(), &public)
        .unwrap()
        .is_some()
}

/// Killer: a node field that is no canonical address is refused before the store, inside the
/// transaction too, and nothing is stored for it.
#[test]
fn a_grant_in_a_transaction_whose_node_is_not_a_canonical_address_is_refused_and_not_stored() {
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        SEED,
    )
    .unwrap();

    let refused = store_in_a_transaction(&profile, &grant_naming(b"node-a"));

    assert_eq!(
        refused,
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))
    );
    assert!(!holds_a_grant(&profile));
}

/// The positive twin: the same grant naming a canonical node is stored by the same call.
#[test]
fn a_grant_in_a_transaction_that_names_a_canonical_node_is_stored() {
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        SEED,
    )
    .unwrap();

    let stored = store_in_a_transaction(&profile, &grant_naming(node_for_tests(1).as_bytes()));

    assert_eq!(stored.unwrap(), GrantOutcome::Stored);
    assert!(holds_a_grant(&profile));
}
