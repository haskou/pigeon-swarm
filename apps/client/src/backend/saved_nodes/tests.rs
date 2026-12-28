// SPDX-License-Identifier: AGPL-3.0-only
//! The check of the saved nodes on probes that answer as the test says. No
//! account is opened and no key store is reached.

use std::future::{Future, ready};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::time::Duration;

use pigeon_platform::data_dir::private_tempdir;
use pigeon_platform::key_files::read_settings_file;
use pigeon_sdk::error::TransportError;
use pigeon_sdk::node_address::{KnownNode, NodeEndpoint};
use pigeon_sdk::port::{NodeProbe, ProbedNode};

use super::{SettingsNodes, ask, node, word_of};
use crate::backend::settings;
use crate::port::doubles::block_on;
use crate::port::first_run::{IdOrigin, NodeAddress, NodeId, NodeRefusal, ReachedNode, SavedNode};
use crate::port::saved_nodes::{NodeAnswer, SavedNodes};

const ID: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const OTHER_ID: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";
const FIRST: &str = "/dns/mynode.example.org/tcp/2049/p2p/";
const SECOND: &str = "/ip4/192.0.2.20/tcp/4001/p2p/";

fn known(path: &str, id: &str) -> KnownNode {
    KnownNode::parse(&format!("{path}{id}")).expect("a stored address")
}

/// A private profile folder and the nodes its settings file names.
struct Profile {
    _folder: tempfile::TempDir,
    dir: PathBuf,
    nodes: SettingsNodes,
}

/// The nodes of a settings file that lists `listed`.
fn profile(listed: &[KnownNode]) -> Profile {
    let folder = private_tempdir().expect("a private folder");
    let dir = std::fs::canonicalize(folder.path()).expect("resolved");
    for node in listed.iter().rev() {
        settings::save_node_addresses(&dir, node).expect("planted");
    }
    let nodes = SettingsNodes::new(dir.clone(), &settings::load(&dir).expect("loads"));
    Profile {
        _folder: folder,
        dir,
        nodes,
    }
}

/// A node that answers every probe with the id of `0`.
struct Answers(KnownNode);

impl NodeProbe for Answers {
    fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> {
        std::future::ready(Ok(ProbedNode::new(*self.0.peer_id(), endpoint.multiaddr())))
    }
}

/// A node that never answers. It counts the probes that ran and says when one
/// was dropped.
struct Silent {
    asked: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
}

struct Gone(Arc<AtomicBool>);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl NodeProbe for Silent {
    async fn authenticated_node(
        &self,
        _endpoint: &NodeEndpoint,
    ) -> Result<ProbedNode, TransportError> {
        let _gone = Gone(Arc::clone(&self.dropped));
        self.asked.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

/// How the first node of a file that saved [`ID`] is told on `probe`.
fn told<P: NodeProbe>(probe: &P) -> NodeAnswer {
    let profile = profile(&[known(FIRST, ID)]);
    let node = profile.nodes.nodes().remove(0);
    block_on(ask(probe, &profile.dir, &node))
}

#[test]
fn the_nodes_are_those_of_the_file_in_its_order_with_their_whole_ids() {
    let profile = profile(&[known(FIRST, ID), known(SECOND, OTHER_ID)]);

    let nodes: Vec<_> = profile
        .nodes
        .nodes()
        .iter()
        .map(|node| (node.name_and_port().to_owned(), node.id().text().to_owned()))
        .collect();

    assert_eq!(
        nodes,
        [
            ("mynode.example.org:2049".to_owned(), ID.to_owned()),
            ("192.0.2.20:4001".to_owned(), OTHER_ID.to_owned()),
        ]
    );
}

#[test]
fn a_profile_with_no_settings_file_has_no_node() {
    assert_eq!(profile(&[]).nodes.nodes(), []);
}

#[test]
fn a_node_that_answers_with_the_saved_id_is_up() {
    assert_eq!(told(&Answers(known(FIRST, ID))), NodeAnswer::Up);
}

#[test]
fn a_node_that_answers_with_another_id_is_told_apart_from_one_that_is_down() {
    assert_eq!(told(&Answers(known(FIRST, OTHER_ID))), NodeAnswer::WrongId);
}

/// A probe whose connection fails.
struct Fails;

impl NodeProbe for Fails {
    fn authenticated_node(
        &self,
        _endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

#[test]
fn a_node_that_is_not_reached_is_down() {
    assert_eq!(told(&Fails), NodeAnswer::Down);
}

/// A saved node and a node that was reached, with the ids `saved` and `answered`.
fn outcome(saved: &str, answered: &str) -> NodeAnswer {
    let address = || NodeAddress::checked("/dns/a.example/tcp/1/p2p/x".to_owned());
    let node = SavedNode::new(
        address(),
        "a.example:1".to_owned(),
        NodeId::new(saved.to_owned()),
    );
    let reached = ReachedNode::new(
        address(),
        "a.example:1".to_owned(),
        NodeId::new(answered.to_owned()),
        IdOrigin::Saved,
        true,
    );
    word_of(&node, Ok(reached))
}

#[test]
fn ids_that_differ_before_their_last_characters_are_another_node() {
    let same_end = "12D3KooWXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXmweQAJU5SA";
    assert_eq!(&same_end[same_end.len() - 5..], &ID[ID.len() - 5..]);

    assert_eq!(outcome(ID, same_end), NodeAnswer::WrongId);
    assert_eq!(outcome(ID, ID), NodeAnswer::Up);
}

#[test]
fn an_id_that_the_transport_saw_change_is_the_wrong_id() {
    let node = profile(&[known(FIRST, ID)]).nodes.nodes().remove(0);

    assert_eq!(
        word_of(&node, Err(NodeRefusal::IdChanged)),
        NodeAnswer::WrongId
    );
    assert_eq!(
        word_of(&node, Err(NodeRefusal::Unreachable)),
        NodeAnswer::Down
    );
}

#[test]
fn a_check_changes_no_byte_of_the_settings_file() {
    let profile = profile(&[known(FIRST, ID)]);
    let read = || {
        let bytes = read_settings_file(&profile.dir).expect("readable");
        bytes.expect("a file").clone()
    };
    let before = read();
    let node = profile.nodes.nodes().remove(0);

    for id in [ID, OTHER_ID] {
        let answer = profile.nodes.start(Answers(known(FIRST, id)), node.clone());
        block_on(answer).expect("answered");
    }

    assert_eq!(read(), before);
}

/// A probe that answers only once as many probes as the barrier counts run at the same time.
struct Together(Arc<Barrier>);

impl NodeProbe for Together {
    fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> + Send {
        self.0.wait();
        ready(Ok(ProbedNode::new(
            *known(FIRST, ID).peer_id(),
            endpoint.multiaddr(),
        )))
    }
}

#[test]
fn the_checks_run_side_by_side() {
    let profile = profile(&[known(FIRST, ID), known(SECOND, ID)]);
    let both = Arc::new(Barrier::new(2));

    let answers: Vec<_> = profile
        .nodes
        .nodes()
        .into_iter()
        .map(|node| profile.nodes.start(Together(Arc::clone(&both)), node))
        .collect();

    // One after the other would wait here for ever.
    for answer in answers {
        assert_eq!(block_on(answer), Ok(NodeAnswer::Up));
    }
}

#[test]
fn dropping_the_nodes_stops_a_check_that_no_node_answered() {
    let profile = profile(&[known(FIRST, ID)]);
    let (asked, dropped) = (Arc::default(), Arc::default());
    let node = profile.nodes.nodes().remove(0);
    let silent = Silent {
        asked: Arc::clone(&asked),
        dropped: Arc::clone(&dropped),
    };
    let answer = profile.nodes.start(silent, node);
    while asked.load(Ordering::SeqCst) == 0 {
        std::thread::yield_now();
    }

    // The drop runs on a thread of its own, so a drop that hangs fails the test.
    let (done, ended) = mpsc::channel();
    std::thread::spawn(move || {
        drop(profile);
        let _ = done.send(());
    });

    ended
        .recv_timeout(Duration::from_secs(10))
        .expect("the drop does not wait for the node");
    assert!(dropped.load(Ordering::SeqCst), "the probe is gone");
    assert!(block_on(answer).is_err());
}

#[test]
fn a_place_with_no_node_asks_nothing_and_is_down() {
    let profile = profile(&[]);

    assert_eq!(block_on(profile.nodes.check(0)), NodeAnswer::Down);
    assert!(profile.nodes.running.borrow().is_empty());
}

/// A probe that writes down the name and port of every node it dials.
struct Counted(Arc<Mutex<Vec<String>>>);

impl NodeProbe for Counted {
    fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> + Send {
        let mut dialled = self.0.lock().expect("no probe panics");
        dialled.push(endpoint.to_string());
        ready(Err(TransportError::TimedOut))
    }
}

/// The nodes that a program started on `dir` dials with its checks, sorted.
fn dialled_by_a_start(dir: &Path) -> Vec<String> {
    let nodes = SettingsNodes::new(dir.to_owned(), &settings::load(dir).expect("loads"));
    let dialled = Arc::default();
    for node in nodes.nodes() {
        let answer = nodes.start(Counted(Arc::clone(&dialled)), node);
        assert_eq!(block_on(answer), Ok(NodeAnswer::Down));
    }
    let mut dialled = dialled.lock().expect("no probe panics").clone();
    dialled.sort_unstable();
    dialled
}

#[test]
fn after_a_removal_no_later_start_dials_the_node_and_each_other_one_is_dialled_once() {
    const THIRD: &str = "/dns/old.example.org/tcp/2049/p2p/";
    let (account, old) = (known(FIRST, ID), known(THIRD, OTHER_ID));
    let profile = profile(&[account.clone(), old.clone(), known(SECOND, OTHER_ID)]);
    let (kept, gone) = ("192.0.2.20:4001", "old.example.org:2049");
    assert_eq!(
        dialled_by_a_start(&profile.dir),
        [kept, "mynode.example.org:2049", gone]
    );

    node::remove(
        &profile.dir,
        &node::saved_of(&old),
        &node::saved_of(&account),
    )
    .expect("removed");

    for _start in 0..2 {
        assert_eq!(
            dialled_by_a_start(&profile.dir),
            [kept, "mynode.example.org:2049"]
        );
    }
}
