// SPDX-License-Identifier: AGPL-3.0-only
//! Reaching and saving a node, on a probe that answers as the test says. The
//! id of a node comes from the answer of the probe only.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use pigeon_platform::data_dir::private_tempdir;
use pigeon_platform::key_files::{read_settings_file, update_settings_file};
use pigeon_sdk::HandleError;
use pigeon_sdk::error::TransportError;
use pigeon_sdk::node_address::{KnownNode, NodeEndpoint};
use pigeon_sdk::port::{NodeProbe, ProbedNode};
use pigeon_test_support::files;

use super::{all_listed, of_account, reach, remove, save, saved_of};
use crate::backend::settings;
use crate::port::doubles::block_on;
use crate::port::first_run::{
    AccountNode, IdOrigin, NodeAddress, NodeEntry, NodeId, NodeRefusal, NotRemoved, ReachedNode,
    SavedNode,
};

const ID: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const OTHER_ID: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";
const NAME_AND_PORT: &str = "node.example.org:2049";
const BY_NAME: &str = "/dns/node.example.org/tcp/2049";
const BY_NUMBER: &str = "/ip4/192.0.2.7/tcp/2049";

/// The long address of the node `id` at `path`.
fn long(path: &str, id: &str) -> String {
    format!("{path}/p2p/{id}")
}

/// A node that answers with the id of `known`.
struct Answers(KnownNode);

impl NodeProbe for Answers {
    fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> {
        std::future::ready(Ok(ProbedNode::new(*self.0.peer_id(), endpoint.multiaddr())))
    }
}

/// A probe whose connection fails the way `fail` says.
struct Fails(fn() -> TransportError);

impl NodeProbe for Fails {
    fn authenticated_node(
        &self,
        _endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> {
        std::future::ready(Err((self.0)()))
    }
}

/// A probe that must not be asked: the typed text is no node. It counts the
/// questions it gets.
struct NotAsked(AtomicUsize);

impl NodeProbe for NotAsked {
    fn authenticated_node(
        &self,
        _endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Err(TransportError::TimedOut))
    }
}

/// The node that answers with `id`.
fn answering(id: &str) -> Answers {
    Answers(KnownNode::parse(&long(BY_NAME, id)).expect("a stored address"))
}

/// A private profile folder.
struct Profile {
    _folder: tempfile::TempDir,
    dir: PathBuf,
}

fn profile() -> Profile {
    let folder = private_tempdir().expect("a private folder");
    let dir = std::fs::canonicalize(folder.path()).expect("resolved");
    Profile {
        _folder: folder,
        dir,
    }
}

/// A profile whose settings file lists `nodes`.
fn profile_with(nodes: &[String]) -> Profile {
    let profile = profile();
    for node in nodes.iter().rev() {
        let known = KnownNode::parse(node).expect("a stored address");
        settings::save_node_addresses(&profile.dir, &known).expect("planted");
    }
    profile
}

fn listed(profile: &Profile) -> Vec<String> {
    settings::load(&profile.dir)
        .expect("loads")
        .node_addresses()
        .to_vec()
}

/// The node at the long address `text`, as the account keeps it.
fn kept_at(text: &str) -> SavedNode {
    saved_of(&KnownNode::parse(text).expect("a stored address"))
}

/// Reaches `typed` on `probe`, for an account that keeps no node.
fn reached<P: NodeProbe>(
    probe: &P,
    profile: &Profile,
    typed: &str,
) -> Result<ReachedNode, NodeRefusal> {
    reached_with(probe, profile, None, typed)
}

/// Reaches `typed` on `probe`, for an account that keeps `kept`.
fn reached_with<P: NodeProbe>(
    probe: &P,
    profile: &Profile,
    kept: Option<&SavedNode>,
    typed: &str,
) -> Result<ReachedNode, NodeRefusal> {
    block_on(reach(
        probe,
        &profile.dir,
        kept,
        &NodeEntry::typed(typed.to_owned()),
    ))
}

/// The two ids of a refusal for another id, as text.
fn ids_of(refusal: &NodeRefusal) -> (String, String) {
    let NodeRefusal::DifferentNode(different) = refusal else {
        panic!("not a different node: {refusal:?}");
    };
    (
        different.named().text().to_owned(),
        different.answered().text().to_owned(),
    )
}

#[test]
fn a_name_and_port_learn_the_id_the_handshake_proves() {
    let profile = profile();

    let node = reached(&answering(ID), &profile, NAME_AND_PORT).expect("reached");

    assert_eq!(node.address().text(), long(BY_NAME, ID));
    assert_eq!(node.name_and_port(), NAME_AND_PORT);
    assert_eq!(node.id().text(), ID);
    assert_eq!(node.origin(), IdOrigin::Learned);
    assert!(node.looked_up_by_name());
}

#[test]
fn white_space_around_the_typed_text_is_not_part_of_it() {
    let profile = profile();

    let node = reached(&answering(ID), &profile, "  node.example.org:2049 \n").expect("reached");

    assert_eq!(node.name_and_port(), NAME_AND_PORT);
}

#[test]
fn a_number_is_not_looked_up_by_name() {
    let profile = profile();
    let probe = Answers(KnownNode::parse(&long(BY_NUMBER, ID)).expect("stored"));

    let node = reached(&probe, &profile, "192.0.2.7:2049").expect("reached");

    assert!(!node.looked_up_by_name());
    assert_eq!(node.address().text(), long(BY_NUMBER, ID));
}

#[test]
fn reaching_a_node_writes_nothing() {
    let profile = profile();

    reached(&answering(ID), &profile, NAME_AND_PORT).expect("reached");

    assert!(
        read_settings_file(&profile.dir)
            .expect("readable")
            .is_none()
    );
}

#[test]
fn a_long_address_names_the_id_the_node_must_prove() {
    let profile = profile();

    let node = reached(&answering(ID), &profile, &long(BY_NAME, ID)).expect("reached");

    assert_eq!(node.origin(), IdOrigin::Typed);
    assert_eq!(node.id().text(), ID);
}

#[test]
fn a_node_that_proves_another_id_than_the_typed_one_is_refused_with_both() {
    let profile = profile();

    let refusal = reached(&answering(OTHER_ID), &profile, &long(BY_NAME, ID)).expect_err("refused");

    assert_eq!(ids_of(&refusal), (ID.to_owned(), OTHER_ID.to_owned()));
}

#[test]
fn the_saved_node_at_the_same_name_and_port_must_prove_its_saved_id() {
    let profile = profile();
    let kept = kept_at(&long(BY_NAME, ID));
    let reached = |id| reached_with(&answering(id), &profile, Some(&kept), NAME_AND_PORT);

    let same = reached(ID).expect("reached");
    let other = reached(OTHER_ID).expect_err("refused");

    assert_eq!(same.origin(), IdOrigin::Saved);
    assert_eq!(ids_of(&other), (ID.to_owned(), OTHER_ID.to_owned()));
}

#[test]
fn an_id_the_file_lists_can_refuse_a_node_and_never_makes_it_the_saved_one() {
    let profile = profile_with(&[long(BY_NAME, ID)]);

    let same = reached(&answering(ID), &profile, NAME_AND_PORT).expect("reached");
    let typed = reached(&answering(ID), &profile, &long(BY_NAME, ID)).expect("reached");
    let other = reached(&answering(OTHER_ID), &profile, NAME_AND_PORT).expect_err("refused");

    // The person compares the whole id, or typed it.
    assert_eq!(same.origin(), IdOrigin::Learned);
    assert_eq!(typed.origin(), IdOrigin::Typed);
    assert_eq!(ids_of(&other), (ID.to_owned(), OTHER_ID.to_owned()));
}

#[test]
fn a_file_with_another_id_at_the_name_of_the_saved_node_changes_nothing() {
    // The account keeps one id at the name; the file lists another one there.
    let profile = profile_with(&[long(BY_NAME, OTHER_ID)]);
    let kept = kept_at(&long(BY_NAME, ID));
    let reached = |id| reached_with(&answering(id), &profile, Some(&kept), NAME_AND_PORT);

    let own = reached(ID).expect("the saved node is taken");
    let planted = reached(OTHER_ID).expect_err("the id of the file is refused");

    assert_eq!(own.origin(), IdOrigin::Saved);
    assert_eq!(ids_of(&planted), (ID.to_owned(), OTHER_ID.to_owned()));
}

#[test]
fn the_saved_node_says_nothing_of_a_node_at_another_name() {
    let kept = kept_at(&long(BY_NUMBER, OTHER_ID));

    let node = reached_with(&answering(ID), &profile(), Some(&kept), NAME_AND_PORT);

    assert_eq!(node.expect("reached").origin(), IdOrigin::Learned);
}

#[test]
fn a_refused_id_is_never_stored() {
    let profile = profile_with(&[long(BY_NAME, ID)]);

    reached(&answering(OTHER_ID), &profile, NAME_AND_PORT).expect_err("refused");
    reached(&answering(OTHER_ID), &profile, &long(BY_NAME, OTHER_ID)).expect_err("refused");

    assert_eq!(listed(&profile), [long(BY_NAME, ID)]);
}

#[test]
fn a_typed_id_cannot_replace_the_saved_id_of_the_node_it_names() {
    // The node proves the saved id, the person typed another: the typed id is
    // not the node that answered.
    let profile = profile_with(&[long(BY_NAME, ID)]);

    let refusal = reached(&answering(ID), &profile, &long(BY_NAME, OTHER_ID)).expect_err("refused");

    assert_eq!(ids_of(&refusal), (OTHER_ID.to_owned(), ID.to_owned()));
}

#[test]
fn a_node_at_another_port_is_not_the_saved_node() {
    let profile = profile_with(&[long(BY_NAME, ID)]);

    let node = reached(&answering(OTHER_ID), &profile, "node.example.org:2050").expect("reached");

    assert_eq!(node.origin(), IdOrigin::Learned);
}

#[test]
fn a_text_that_is_no_node_is_not_sent_to_the_network() {
    let profile = profile();
    let probe = NotAsked(AtomicUsize::new(0));
    let cases = [
        ("", NodeRefusal::Port),
        ("node.example.org", NodeRefusal::Port),
        ("node.example.org:port", NodeRefusal::Port),
        ("node.example.org:70000", NodeRefusal::Port),
        ("no spaces.example.org:2049", NodeRefusal::Name),
        ("/ip4/127.0.0.1/tcp/2049", NodeRefusal::NoPeerId),
        (
            "/ip4/127.0.0.1/tcp/2049/p2p/not-an-id",
            NodeRefusal::Malformed,
        ),
    ];
    for (typed, expected) in cases {
        assert_eq!(reached(&probe, &profile, typed), Err(expected), "{typed:?}");
    }
    assert_eq!(probe.0.load(Ordering::SeqCst), 0);
}

#[test]
fn every_failure_of_the_connection_is_the_refusal_of_its_kind() {
    let profile = profile();
    let cases: [(fn() -> TransportError, NodeRefusal); 3] = [
        (|| TransportError::InvalidAddress, NodeRefusal::NoAddress),
        (|| TransportError::TimedOut, NodeRefusal::Unreachable),
        (|| TransportError::UnexpectedResponse, NodeRefusal::Refused),
    ];
    for (fail, expected) in cases {
        assert_eq!(
            reached(&Fails(fail), &profile, NAME_AND_PORT),
            Err(expected)
        );
    }
}

#[test]
fn a_saved_node_is_listed_first_and_the_file_reads_it_back() {
    let profile = profile_with(&[long(BY_NAME, ID)]);
    let node = reached(&answering(OTHER_ID), &profile, "node.example.org:2050").expect("reached");

    save(&profile.dir, &node).expect("saved");

    assert_eq!(
        listed(&profile),
        [
            long("/dns/node.example.org/tcp/2050", OTHER_ID),
            long(BY_NAME, ID)
        ]
    );
}

#[test]
fn a_node_is_not_saved_over_a_settings_file_that_breaks_a_rule() {
    let profile = profile();
    let node = reached(&answering(ID), &profile, NAME_AND_PORT).expect("reached");
    update_settings_file(&profile.dir, |_current| {
        Ok::<_, ()>(b"history_page_size = 0\n".to_vec())
    })
    .expect("planted");

    assert_eq!(save(&profile.dir, &node), Err(NodeRefusal::NotSaved));
}

#[test]
fn the_node_that_answered_with_another_id_is_the_one_to_save_and_names_that_id() {
    let profile = profile_with(&[long(BY_NAME, ID)]);

    let refusal = reached(&answering(OTHER_ID), &profile, NAME_AND_PORT).expect_err("refused");

    let NodeRefusal::DifferentNode(different) = refusal else {
        panic!("not a different node: {refusal:?}");
    };
    let node = different.answered_node();
    assert_eq!(node.id().text(), OTHER_ID);
    assert_eq!(node.address().text(), long(BY_NAME, OTHER_ID));
    // Saving it is the person's choice: nothing was written by the refusal.
    assert_eq!(listed(&profile), [long(BY_NAME, ID)]);
    save(&profile.dir, node).expect("saved");
    assert_eq!(listed(&profile)[0], long(BY_NAME, OTHER_ID));
}

/// A profile whose settings file holds `text` as it is.
fn profile_holding(text: &'static str) -> Profile {
    let profile = profile();
    update_settings_file(&profile.dir, |_current| {
        Ok::<_, ()>(text.as_bytes().to_vec())
    })
    .expect("planted");
    profile
}

#[test]
fn an_account_with_no_node_gets_the_first_node_of_the_file_as_a_start_value() {
    let profile = profile_with(&[long(BY_NAME, ID), long(BY_NUMBER, OTHER_ID)]);

    let AccountNode::None { listed: Some(node) } = of_account(Ok(None), &profile.dir) else {
        panic!("no start value")
    };

    assert_eq!(node.address().text(), long(BY_NAME, ID));
    assert_eq!(node.name_and_port(), NAME_AND_PORT);
    assert_eq!(node.id().text(), ID);
}

#[test]
fn an_account_with_no_node_starts_from_nothing_when_the_file_gives_none() {
    let damaged = profile_holding("history_page_size = 0\n");
    let no_node = profile_holding("node_addresses = [\"not a node\"]\n");
    for profile in [profile(), damaged, no_node] {
        assert_eq!(
            of_account(Ok(None), &profile.dir),
            AccountNode::None { listed: None }
        );
    }
}

#[test]
fn a_node_of_the_account_that_was_not_read_is_never_the_one_of_the_file() {
    let profile = profile_with(&[long(BY_NAME, ID)]);

    let node = of_account(Err(HandleError::Closed), &profile.dir);

    assert_eq!(node, AccountNode::Unreadable);
    assert_eq!(listed(&profile), [long(BY_NAME, ID)]);
}

/// The addresses of a file that has no room for another node.
fn four_nodes() -> Vec<String> {
    (1..=4)
        .map(|port| long(&format!("/dns/node.example.org/tcp/{port}"), ID))
        .collect()
}

#[test]
fn a_fifth_node_is_refused_for_the_full_list_and_not_for_the_folder() {
    let profile = profile_with(&four_nodes());
    let node = reached(&answering(OTHER_ID), &profile, NAME_AND_PORT).expect("reached");

    let refusal = save(&profile.dir, &node).expect_err("the list is full");

    assert_ne!(refusal, NodeRefusal::NotSaved);
    assert_eq!(refusal, NodeRefusal::ListFull);
    assert_eq!(listed(&profile), four_nodes(), "nothing is dropped");
}

#[test]
fn a_node_is_saved_in_a_full_list_after_one_removal() {
    let four = four_nodes();
    let profile = profile_with(&four);
    let node = reached(&answering(OTHER_ID), &profile, NAME_AND_PORT).expect("reached");
    save(&profile.dir, &node).expect_err("the list is full");

    remove(&profile.dir, &kept_at(&four[2]), &kept_at(&four[0])).expect("removed");
    save(&profile.dir, &node).expect("saved");

    assert_eq!(
        listed(&profile),
        [
            long(BY_NAME, OTHER_ID),
            four[0].clone(),
            four[1].clone(),
            four[3].clone()
        ]
    );
}

#[test]
fn the_node_of_the_account_is_not_removed_whatever_the_file_lists_first() {
    let four = four_nodes();
    let profile = profile_with(&four);
    let account = kept_at(&four[3]);

    assert_eq!(
        remove(&profile.dir, &account, &account),
        Err(NotRemoved::Refused)
    );
    assert_eq!(listed(&profile), four);

    // Another node of the same file can go, the first one too.
    remove(&profile.dir, &kept_at(&four[0]), &account).expect("removed");
    assert_eq!(listed(&profile), four[1..]);
}

#[test]
fn a_removal_says_whether_the_folder_or_a_rule_refused_it() {
    let nodes = [long(BY_NAME, ID), long(BY_NUMBER, OTHER_ID)];
    let (node, account) = (kept_at(&nodes[0]), kept_at(&nodes[1]));

    let gone = profile_with(&nodes);
    files::set_permissions(&gone.dir, Permissions::from_mode(0o755)).expect("chmod");
    assert_eq!(
        remove(&gone.dir, &node, &account),
        Err(NotRemoved::NotWritten)
    );

    let kept = profile_with(&nodes);
    let unusable = SavedNode::new(
        NodeAddress::checked("no address".to_owned()),
        NAME_AND_PORT.to_owned(),
        NodeId::new(ID.to_owned()),
    );
    assert_eq!(
        remove(&kept.dir, &node, &unusable),
        Err(NotRemoved::Refused)
    );
    assert_eq!(listed(&kept), nodes);

    let broken = profile();
    update_settings_file(&broken.dir, |_current| {
        Ok::<_, ()>(b"history_page_size = 0\n".to_vec())
    })
    .expect("planted");
    assert_eq!(
        remove(&broken.dir, &node, &account),
        Err(NotRemoved::Refused)
    );
}

#[test]
fn the_list_of_a_file_that_cannot_be_read_is_not_an_empty_one() {
    let nodes = [long(BY_NAME, ID), long(BY_NUMBER, OTHER_ID)];
    let profile = profile_with(&nodes);
    let all = [kept_at(&nodes[0]), kept_at(&nodes[1])];
    assert_eq!(all_listed(&profile.dir).as_deref(), Some(all.as_slice()));

    files::set_permissions(&profile.dir, Permissions::from_mode(0o755)).expect("chmod");

    assert_eq!(all_listed(&profile.dir), None);
}
