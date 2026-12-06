// SPDX-License-Identifier: AGPL-3.0-only
//! `Debug` of the record database and of the four record stores prints the type
//! name and nothing of what they hold: not the path of the database file, not
//! the keys of the stored accounts and devices, not a stored record. The stores
//! carry real, published records, so a `Debug` that grew a field would show it.

use std::fmt::Debug;
use std::path::Path;

use pigeon_crypto::log_forms::{MATCH_PREFIX, Watched, assert_no_leaks, leaks};

use super::bundle::test_support::{Device, Node, set_of};
use super::database::RecordDatabase;
use super::profile::{ProfileStore as _, SqliteProfileStore};

/// What a `Debug` line must not hold: a label for the failure message and the
/// bytes.
type Secrets = Vec<(&'static str, Vec<u8>)>;

/// The label of the path of the database file and of its directory.
const FILE_PATH: &str = "the path of the database file";
const DIRECTORY_PATH: &str = "the directory of the database file";

/// The text that a log call searched by these tests can print of `value`: its
/// `{:?}` and its `{:#?}` print, one after the other.
fn printed(value: &dyn Debug) -> String {
    format!("{value:?}\n{value:#?}")
}

/// The path of the database file and its directory as text, and `secrets` as
/// bytes: every value a `Debug` line must not hold.
fn watched(secrets: &Secrets, path: &Path) -> Vec<Watched> {
    let mut watched = vec![
        Watched::text(FILE_PATH, path.to_str().unwrap()),
        Watched::text(DIRECTORY_PATH, path.parent().unwrap().to_str().unwrap()),
    ];
    watched.extend(
        secrets
            .iter()
            .map(|(label, bytes)| Watched::bytes(label, bytes)),
    );
    watched
}

/// A node with a published device list, bundle and profile of Alice, the stores
/// over one file, and everything a `Debug` must not show.
struct Held {
    node: Node,
    profiles: SqliteProfileStore,
    secrets: Secrets,
}

impl Held {
    fn watched(&self) -> Vec<Watched> {
        watched(&self.secrets, &self.node.path)
    }
}

fn held() -> Held {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let bundle = node.publish_bundle(&device, 1);
    let profiles =
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap();
    let profile = node.alice.profile(1, "a distinctive display name");
    assert!(matches!(
        profiles.publish(&profile).unwrap(),
        super::RecordPublishOutcome::Accepted { version: 1 }
    ));
    let keys = node.alice.keys();
    let secrets = vec![
        ("the account id", node.alice.account_id_bytes().to_vec()),
        (
            "the identity public key",
            keys.identity_public_key().serialize().to_vec(),
        ),
        (
            "the post-quantum public key",
            keys.identity_pq_public_key().as_bytes().to_vec(),
        ),
        ("the device key", device.public.serialize().to_vec()),
        ("the peer id of the node", node.peer.to_bytes()),
        ("a stored bundle", bundle),
        ("a stored profile", profile),
    ];
    Held {
        node,
        profiles,
        secrets,
    }
}

#[test]
fn debug_of_the_record_database_prints_only_its_name() {
    let held = held();
    let database = RecordDatabase::open(&held.node.path).unwrap();

    let shown = format!("{database:?}");

    assert_eq!(shown, "RecordDatabase { .. }");
    assert_no_leaks(&printed(&database), &held.watched());
}

#[test]
fn debug_of_the_identity_doc_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.node.docs);

    assert_eq!(shown, "SqliteIdentityDocStore { .. }");
    assert_no_leaks(&printed(&held.node.docs), &held.watched());
}

#[test]
fn debug_of_the_device_list_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.node.lists);

    assert_eq!(shown, "SqliteDeviceListStore { .. }");
    assert_no_leaks(&printed(&held.node.lists), &held.watched());
}

#[test]
fn debug_of_the_profile_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.profiles);

    assert_eq!(shown, "SqliteProfileStore { .. }");
    assert_no_leaks(&printed(&held.profiles), &held.watched());
}

#[test]
fn debug_of_the_bundle_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.node.store);

    assert_eq!(shown, "SqliteBundleStore { .. }");
    assert_no_leaks(&printed(&held.node.store), &held.watched());
}

#[test]
fn the_check_finds_each_watched_value_in_a_pretty_and_in_a_hex_debug_print() {
    // The positive twin of the tests above: a value printed through `{:#?}` (one
    // byte per line) and through `{:x?}` is reported under its label, so a pass
    // of the others means absence.
    let held = held();
    let watched = held.watched();
    let path = held.node.path.to_str().unwrap();
    let directory = held.node.path.parent().unwrap().to_str().unwrap();
    let texts = [(FILE_PATH, path), (DIRECTORY_PATH, directory)];
    for (label, text) in texts {
        for print in [format!("Leaky({text:#?})"), format!("Leaky({text:x?})")] {
            assert_reported(&print, label, &watched);
        }
    }
    for (label, bytes) in &held.secrets {
        assert!(bytes.len() >= MATCH_PREFIX, "{label}: too short to watch");
        assert!(
            bytes.iter().any(|byte| *byte != bytes[0]),
            "{label}: uniform"
        );
        for print in [format!("Leaky({bytes:#?})"), format!("Leaky({bytes:x?})")] {
            assert_reported(&print, label, &watched);
        }
    }
}

fn assert_reported(print: &str, label: &str, watched: &[Watched]) {
    let found = leaks(print, watched);
    assert!(
        found.iter().any(|leak| leak.label == label),
        "{label} in {print:.40}: {found:?}"
    );
}
