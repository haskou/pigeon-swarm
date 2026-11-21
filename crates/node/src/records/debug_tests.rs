// SPDX-License-Identifier: AGPL-3.0-only
//! `Debug` of the record database and of the four record stores prints the type
//! name and nothing of what they hold: not the path of the database file, not
//! the keys of the stored accounts and devices, not a stored record. The stores
//! carry real, published records, so a `Debug` that grew a field would show it.

use std::fmt::Write as _;
use std::path::Path;

use super::bundle::test_support::{Device, Node, set_of};
use super::database::RecordDatabase;
use super::profile::{ProfileStore as _, SqliteProfileStore};

/// What a `Debug` line must not hold: a label for the failure message and the
/// bytes.
type Secrets = Vec<(&'static str, Vec<u8>)>;

/// The forms a derived `Debug` or a hex dump would print for `bytes`: lowercase
/// and uppercase hex of the whole value and of its first eight bytes, the
/// decimal list of the whole value and the comma-joined run of the first
/// eight.
fn forms(bytes: &[u8]) -> Vec<String> {
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    };
    let head = &bytes[..8];
    vec![
        hex(bytes),
        hex(bytes).to_uppercase(),
        hex(head),
        hex(head).to_uppercase(),
        format!("{bytes:?}"),
        head.iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    ]
}

/// What `shown` holds of the path of the database file (the file and its
/// directory) and of `secrets`, each as the form that was found.
fn leaks(shown: &str, secrets: &Secrets, path: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for text in [path, path.parent().unwrap()] {
        let text = text.to_str().unwrap();
        if shown.contains(text) {
            found.push(format!("the path {text}"));
        }
    }
    for (label, bytes) in secrets {
        for form in forms(bytes) {
            if shown.contains(&form) {
                found.push(format!("{label} as {form}"));
            }
        }
    }
    found
}

fn assert_holds_none_of(shown: &str, secrets: &Secrets, path: &Path) {
    assert_eq!(leaks(shown, secrets, path), Vec::<String>::new(), "{shown}");
}

/// A node with a published device list, bundle and profile of Alice, the stores
/// over one file, and everything a `Debug` must not show.
struct Held {
    node: Node,
    profiles: SqliteProfileStore,
    secrets: Secrets,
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
        ("the account id", node.alice.bytes().to_vec()),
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
    assert_holds_none_of(&shown, &held.secrets, &held.node.path);
}

#[test]
fn debug_of_the_identity_doc_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.node.docs);

    assert_eq!(shown, "SqliteIdentityDocStore { .. }");
    assert_holds_none_of(&shown, &held.secrets, &held.node.path);
}

#[test]
fn debug_of_the_device_list_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.node.lists);

    assert_eq!(shown, "SqliteDeviceListStore { .. }");
    assert_holds_none_of(&shown, &held.secrets, &held.node.path);
}

#[test]
fn debug_of_the_profile_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.profiles);

    assert_eq!(shown, "SqliteProfileStore { .. }");
    assert_holds_none_of(&shown, &held.secrets, &held.node.path);
}

#[test]
fn debug_of_the_bundle_store_prints_only_its_name() {
    let held = held();

    let shown = format!("{:?}", held.node.store);

    assert_eq!(shown, "SqliteBundleStore { .. }");
    assert_holds_none_of(&shown, &held.secrets, &held.node.path);
}

#[test]
fn the_check_finds_the_path_and_every_form_of_every_secret_in_a_leaking_line() {
    // The positive twin of the tests above: a line that does hold what a
    // `Debug` must not show is reported, so a pass of the others means absence.
    let held = held();
    let path = held.node.path.to_str().unwrap();
    let directory = held.node.path.parent().unwrap().to_str().unwrap();
    assert_eq!(
        leaks(
            &format!("Leaky {{ path: {path} }}"),
            &Vec::new(),
            &held.node.path
        ),
        [format!("the path {path}"), format!("the path {directory}")]
    );
    for (label, bytes) in &held.secrets {
        for form in forms(bytes) {
            let found = leaks(&format!("Leaky({form})"), &held.secrets, &held.node.path);
            assert!(
                found.contains(&format!("{label} as {form}")),
                "{label} as {form}: {found:?}"
            );
        }
    }
}
