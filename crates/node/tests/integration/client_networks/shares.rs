// SPDX-License-Identifier: AGPL-3.0-only
//! One private network at its share of the stored bytes takes nothing from the
//! others (ADR 0038 section 2.4).

use std::path::Path;

use pigeon_node::{networks::NetworksError, store::MAILBOX_DB_FILE};
use pigeon_proto::mailbox_v1::{ErrorCode, Request, Response};
use rusqlite::Connection;

use super::support::{
    NOW_MS, ONE, TWO, admitted_register, ask_set, flags, folder, id, with_tokens,
};
use crate::common::{
    intro_node::IntroNode,
    mailbox_owner::{Owner, register_request},
};

/// A total of 48 MiB: 6 MiB for each private network, 36 MiB for the public one.
const TOTAL: u64 = 48 << 20;
const SHARE: usize = 6 << 20;
/// The largest blob of a mailbox.
const BLOB: usize = pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;

/// The node of the tests with [`TOTAL`] bytes, where a private network has at most
/// `mailboxes`.
fn small(mailboxes: &str) -> IntroNode {
    let total = TOTAL.to_string();
    let mut flags = flags();
    let at = flags
        .iter()
        .position(|flag| flag == "--private-max-mailboxes")
        .unwrap();
    flags[at + 1] = format!("6f6e65={mailboxes},74776f={mailboxes}");
    // So small a total has no default for the intro queues.
    let sizes = [
        "--max-total-bytes",
        &total,
        "--intro-budget-bytes",
        "134217728",
    ];
    flags.extend(sizes.map(str::to_owned));
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    IntroNode::new(&flags)
}

/// The bytes of the blobs in the mailboxes of `folder`.
fn stored(folder: &Path) -> usize {
    let bytes: i64 = Connection::open(folder.join(MAILBOX_DB_FILE))
        .unwrap()
        .query_row(
            "SELECT coalesce(sum(length(blob)), 0) FROM blobs",
            [],
            |row| row.get(0),
        )
        .unwrap();
    usize::try_from(bytes).unwrap()
}

/// A blob of the largest size that no other `n` gives.
fn blob(n: usize) -> Vec<u8> {
    let mut blob = vec![7; BLOB];
    blob[..8].copy_from_slice(&n.to_be_bytes());
    blob
}

#[test]
fn a_network_at_its_share_stores_no_more_while_the_others_do() {
    let node = with_tokens(small("1"), 1);
    let networks = node.networks.as_ref().unwrap();
    let set = |network: &str| networks.served(&id(network)).unwrap();
    let owner = Owner::new();
    for network in [ONE, TWO] {
        let request = admitted_register(&node, network, &owner);
        assert_eq!(ask_set(&node, set(network), &request), Response::Register);
    }
    let public = libp2p::PeerId::random();
    let register = register_request(&owner.record(1));
    assert_eq!(node.handle(&public, &register), Response::Register);

    let put = |n| Request::Put(owner.put(&blob(n), NOW_MS));
    for n in 0..SHARE / BLOB {
        assert_eq!(ask_set(&node, set(ONE), &put(n)), Response::Put, "blob {n}");
    }
    let more = put(SHARE / BLOB);
    assert_eq!(
        ask_set(&node, set(ONE), &more),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(stored(&folder(&node, ONE)), SHARE);

    assert_eq!(ask_set(&node, set(TWO), &more), Response::Put);
    assert_eq!(node.handle(&public, &more), Response::Put);
    for network in ["public", TWO] {
        assert_eq!(stored(&folder(&node, network)), BLOB, "{network}");
    }
}

/// The network holds more mailboxes than its share has room for, one floor each.
#[test]
fn a_share_too_small_for_the_mailboxes_of_a_network_refuses_the_start() {
    let node = small("1").with_networks();
    let held = |count: usize| {
        let mut database = Connection::open(folder(&node, ONE).join(MAILBOX_DB_FILE)).unwrap();
        let rows = database.transaction().unwrap();
        rows.execute("DELETE FROM mailbox_registrations", [])
            .unwrap();
        for _ in 0..count {
            let record = Owner::new().record(1);
            rows.execute(
                "INSERT INTO mailbox_registrations
                 (mailbox_id, mailbox_public_key, version, write_public_key, signature)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    record.mailbox_id().as_bytes().as_slice(),
                    record.mailbox_public_key().serialize().as_slice(),
                    record.version().to_be_bytes().as_slice(),
                    record.write_public_key().serialize().as_slice(),
                    record.signature().as_bytes().as_slice(),
                ],
            )
            .unwrap();
        }
        rows.commit().unwrap();
    };
    let floors = SHARE >> 20;
    for (count, starts) in [(floors - 1, true), (floors, true), (floors + 1, false)] {
        held(count);
        match node.open_networks() {
            Ok(networks) => {
                assert!(starts, "{count} mailboxes");
                assert!(networks.served(&id(ONE)).is_some());
            }
            Err(NetworksError::Mailboxes { .. }) => assert!(!starts, "{count} mailboxes"),
            Err(other) => panic!("{count} mailboxes: {other}"),
        }
    }
}
