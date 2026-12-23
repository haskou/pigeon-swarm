// SPDX-License-Identifier: AGPL-3.0-only
//! The kept node of the account on a real profile (`SQLCipher`, real files): a
//! missing record, a kept one across a close and reopen, the layout it is
//! written in, every stored value the reader refuses, and what no log prints.

use pigeon_crypto::log_forms::Watched;
use pigeon_test_support::files;

use super::{FORMAT, MAX_NODE_ADDRESS_BYTES, RECORD_NAME, StoredNode};
use crate::{
    error::SdkError,
    node_address::KnownNode,
    profile::{Profile, environment::ProfileEnvironment, tests::log_capture::Capture},
    test_files::sibling,
    test_network::fixed_peer_id,
    test_support::seed::PASSWORD,
};

const SEED: &[u8] = pigeon_crypto::mothers::provisioning_a();

fn address(index: u8) -> String {
    format!("/ip4/10.0.0.{index}/tcp/4001/p2p/{}", fixed_peer_id(index))
}

fn binary(address: &str) -> Vec<u8> {
    let node = StoredNode::from_text(address).unwrap();
    node.address.as_ref().to_vec()
}

/// The node `index` as a person chose it.
fn chosen(index: u8) -> StoredNode {
    StoredNode::of_known(&KnownNode::parse(&address(index)).unwrap()).unwrap()
}

struct Disk {
    directory: tempfile::TempDir,
    profile: Profile,
}

fn disk() -> Disk {
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        SEED,
    )
    .unwrap();
    Disk { directory, profile }
}

impl Disk {
    /// The profile closed and opened again from its files.
    fn reopened(self) -> Self {
        let Self { directory, profile } = self;
        drop(profile);
        let profile = Profile::open_existing_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open(),
        )
        .unwrap();
        Self { directory, profile }
    }

    fn put(&self, record: &[u8]) {
        self.profile.database.put(RECORD_NAME, record).unwrap();
    }

    fn stored(&self) -> Option<Vec<u8>> {
        self.profile
            .database
            .get(RECORD_NAME)
            .unwrap()
            .map(|record| record.to_vec())
    }
}

/// A record in the layout the writer uses, around `address`.
fn record_of(address: &[u8]) -> Vec<u8> {
    let mut record = vec![FORMAT, u8::try_from(address.len()).unwrap()];
    record.extend_from_slice(address);
    record
}

#[test]
fn a_profile_that_kept_no_node_reads_none() {
    let disk = disk();

    assert_eq!(disk.profile.stored_node().unwrap(), None);
}

#[test]
fn a_kept_node_is_read_back_after_the_profile_is_closed_and_reopened() {
    let disk = disk();
    disk.profile.remember_node(&address(1));

    let reopened = disk.reopened();

    let node = reopened.profile.stored_node().unwrap().unwrap();
    assert_eq!(node.address().to_string(), address(1));
    assert_eq!(*node.peer_id(), fixed_peer_id(1));
}

#[test]
fn the_node_of_a_publication_replaces_the_kept_one() {
    let disk = disk();
    disk.profile.remember_node(&address(1));

    disk.profile.remember_node(&address(2));

    let node = disk.profile.stored_node().unwrap().unwrap();
    assert_eq!(node.address().to_string(), address(2));
}

#[test]
fn the_node_of_an_inbox_is_kept_only_when_no_node_is() {
    let disk = disk();

    disk.profile.remember_node_if_none(&address(1));
    let first = disk.stored();
    disk.profile.remember_node_if_none(&address(2));

    assert_eq!(first, Some(record_of(&binary(&address(1)))));
    assert_eq!(disk.stored(), first);
}

#[test]
fn a_damaged_record_is_not_replaced_by_the_node_of_an_inbox() {
    let disk = disk();
    disk.put(&[FORMAT, 0]);

    disk.profile.remember_node_if_none(&address(3));

    assert_eq!(disk.stored(), Some(vec![FORMAT, 0]));
}

#[test]
fn a_refused_write_is_an_error_and_keeps_the_old_bytes() {
    let disk = disk();
    disk.profile.keep_node(&chosen(1)).unwrap();
    let kept = disk.stored();
    // A directory where the database makes the journal of a write refuses the write.
    let journal = sibling(&disk.directory.path().join("profile.db"), "-journal");
    files::create_dir(&journal).unwrap();

    let refused = disk.profile.keep_node(&chosen(2));

    assert!(matches!(refused, Err(SdkError::Store(_))), "{refused:?}");
    files::remove_dir(&journal).unwrap();
    assert_eq!(disk.reopened().stored(), kept);
}

#[test]
fn the_record_is_the_format_byte_the_length_and_the_address_bytes() {
    let disk = disk();
    disk.profile.remember_node(&address(1));

    let bytes = binary(&address(1));
    let mut expected = vec![1, u8::try_from(bytes.len()).unwrap()];
    expected.extend_from_slice(&bytes);
    assert_eq!(disk.stored(), Some(expected));
}

#[test]
fn an_address_that_is_no_canonical_node_address_keeps_nothing() {
    let disk = disk();
    let long = format!(
        "/dns4/{}/tcp/4001/p2p/{}",
        "a".repeat(300),
        fixed_peer_id(1)
    );
    let refused = [
        "node-a".to_owned(),
        String::new(),
        "/ip4/10.0.0.1/tcp/4001".to_owned(),
        format!("/ip4/10.0.0.1/tcp/4001/p2p/{}/tcp/1", fixed_peer_id(1)),
        long,
    ];

    for text in &refused {
        disk.profile.remember_node(text);
    }

    assert_eq!(disk.stored(), None);
    assert!(
        refused
            .iter()
            .all(|text| StoredNode::from_text(text).is_none())
    );
}

#[test]
fn a_refused_address_leaves_the_kept_node_as_it_was() {
    let disk = disk();
    disk.profile.remember_node(&address(1));
    let kept = disk.stored();

    disk.profile.remember_node("/ip4/10.0.0.9/tcp/4001");

    assert_eq!(disk.stored(), kept);
}

#[test]
fn a_stored_value_the_writer_never_writes_is_refused_and_left_as_it_is() {
    let good = binary(&address(1));
    let mut wrong_format = record_of(&good);
    wrong_format[0] = 2;
    let mut short_length = record_of(&good);
    short_length[1] -= 1;
    let mut long_length = record_of(&good);
    long_length[1] += 1;
    let mut trailing = record_of(&good);
    trailing.push(0);
    let no_p2p = "/ip4/10.0.0.1/tcp/4001"
        .parse::<multiaddr::Multiaddr>()
        .unwrap()
        .as_ref()
        .to_vec();
    let rows: [(&str, Vec<u8>); 10] = [
        ("an empty value", Vec::new()),
        ("the format byte only", vec![FORMAT]),
        ("another format", wrong_format),
        ("a length below the address", short_length),
        ("a length above the record", long_length),
        ("bytes after the address", trailing),
        ("a zero length", vec![FORMAT, 0]),
        ("an address without a peer id", record_of(&no_p2p)),
        ("bytes that are no multiaddr", record_of(&[0xff; 40])),
        (
            "the longest length over an address with no peer id",
            record_of(&[0x04; 255]),
        ),
    ];

    for (label, record) in rows {
        let disk = disk();
        disk.put(&record);

        let read = disk.profile.stored_node();

        assert!(
            matches!(read, Err(SdkError::NodeAddressMalformed)),
            "{label}: {read:?}"
        );
        assert_eq!(disk.stored(), Some(record), "{label}: left as it was");
    }
}

#[test]
fn a_stored_value_over_the_size_limit_is_refused() {
    let disk = disk();
    let mut record = record_of(&binary(&address(1)));
    record.extend_from_slice(&[0; 1024]);
    disk.put(&record);

    assert!(matches!(
        disk.profile.stored_node(),
        Err(SdkError::NodeAddressMalformed)
    ));
}

#[test]
fn a_malformed_record_is_replaced_by_the_node_of_a_publication() {
    let disk = disk();
    disk.put(&[FORMAT, 0]);

    disk.profile.remember_node(&address(3));

    let node = disk.profile.stored_node().unwrap().unwrap();
    assert_eq!(node.address().to_string(), address(3));
}

#[test]
fn the_debug_text_of_a_node_hides_the_address_and_the_peer_id() {
    let node = StoredNode::from_text(&address(1)).unwrap();

    let text = format!("{node:?}");

    assert_eq!(text, "StoredNode { .. }");
    assert!(!text.contains("10.0.0.1"), "{text}");
    assert!(!text.contains(&fixed_peer_id(1).to_string()), "{text}");
}

#[test]
fn no_log_prints_the_node_address_or_its_peer_id() {
    let capture = Capture::install();
    let disk = disk();
    disk.put(&[FORMAT, 0]);
    let malformed = disk.profile.stored_node().unwrap_err();
    disk.profile.remember_node(&address(1));
    let node = disk.profile.stored_node().unwrap().unwrap();

    tracing::info!(node = ?node, error = %malformed, debug = ?malformed, "reads");
    tracing::info!(address = ?disk.reopened().profile.stored_node().map(|read| read.is_some()), "reopened");

    capture.assert_prints_none_of(&[
        Watched::text("the address", &address(1)),
        Watched::text("the peer id", &fixed_peer_id(1).to_string()),
        Watched::bytes("the address bytes", &binary(&address(1))),
    ]);
}

/// The text of the DNS address, with a host of `host` letters, that ends in
/// the peer id of `index`.
fn dns_address(host: usize, index: u8) -> String {
    format!(
        "/dns/{}/tcp/1/p2p/{}",
        "a".repeat(host),
        fixed_peer_id(index)
    )
}

/// The letters of the host of the address of [`MAX_NODE_ADDRESS_BYTES`] bytes
/// in the form of [`dns_address`]: the address is 43 bytes besides the letters
/// of a host of 128 letters or more, whose length takes two bytes.
const HOST_AT_CAP: usize = MAX_NODE_ADDRESS_BYTES - 43;

#[test]
fn a_node_address_of_the_cap_is_kept_and_read_back_and_one_byte_more_is_refused() {
    let at_cap = dns_address(HOST_AT_CAP, 3);
    let over = dns_address(HOST_AT_CAP + 1, 3);
    let bytes = |text: &str| text.parse::<multiaddr::Multiaddr>().unwrap().len();
    assert_eq!(bytes(&at_cap), MAX_NODE_ADDRESS_BYTES);
    assert_eq!(bytes(&over), MAX_NODE_ADDRESS_BYTES + 1);
    let disk = disk();
    disk.profile.remember_node(&at_cap);
    assert_eq!(
        disk.stored().map(|record| record[1] as usize),
        Some(MAX_NODE_ADDRESS_BYTES)
    );
    let read = disk.profile.stored_node().unwrap().unwrap();
    assert_eq!(read.address().to_string(), at_cap);

    assert!(StoredNode::from_text(&over).is_none());
    let refused = disk.reopened();
    refused.profile.remember_node(&over);
    assert_eq!(
        refused
            .profile
            .stored_node()
            .unwrap()
            .unwrap()
            .address()
            .to_string(),
        at_cap,
        "the node over the cap left the kept one as it was"
    );
}
