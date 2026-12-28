// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: the owner orders a pull with `pigeon-node object pull`, and the node
//! that runs on the same data directory fetches the object (ADR 0009 section 2.10). The rules of
//! one pull are in the unit tests of `objects::pull`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod forwarded_public;
mod private_forwarders;
mod served_paths;
mod support;

use std::{
    fs,
    time::{Duration, Instant},
};

use libp2p::{
    futures::{AsyncReadExt as _, AsyncWriteExt as _, future::join_all},
    identity::Keypair,
};
use pigeon_proto::{block_protocol::BlockRequest, object_manifest::ObjectRoot};

use crate::{
    block_serving::{
        ALL_ANSWER_BYTES, BLOCKS, Data, OBJECT_BYTES, STORE, UNAVAILABLE, all_blocks,
        blocks_stream, fetch, node_class, object, whole_answer,
    },
    common::{
        NodeProcess, WAIT,
        proof_peer::{FAST_77, FAST_153, assert_answered, negotiate},
        raw_streams::RawClient,
    },
    private_network_process::free_port,
};
use support::{Private, Running, Scripted, address_of, pull, pulled, rows, said, second, text};

/// Longer than the second in which a node looks for an order.
const TWO_LOOKS: Duration = Duration::from_millis(2_500);

#[tokio::test]
async fn an_order_is_pulled_by_the_running_node_and_the_file_is_equal() {
    let (there, here) = (Data::new(), second());
    let root = there.import(1, false);
    let (_holder, address) = there.serve(&STORE);
    let (_node, _) = here.serve(&STORE);

    let output = pull(&here, root, &address.to_string()).await;

    assert_eq!(said(&output), pulled(root), "{output:?}");
    let kept = fs::read(here.blocks_file(&root)).unwrap();
    assert!(kept == object(1), "other bytes");
    let listed = Running::start(&here, &[], &["list"]).ended().await;
    let line = format!("object={} bytes={OBJECT_BYTES} ", text(root));
    assert!(said(&listed).1.starts_with(&line), "{listed:?}");
}

#[tokio::test]
async fn the_proofs_of_a_pulled_object_serve_a_third_node() {
    let (there, here) = (Data::new(), second());
    let root = there.import(1, false);
    let (holder, address) = there.serve(&STORE);
    let (_node, own) = here.serve(&STORE);
    let output = pull(&here, root, &address.to_string()).await;
    assert_eq!(said(&output), pulled(root), "{output:?}");
    drop(holder);

    let third = node_class(&own, &FAST_77).await;

    let fetched = fetch(blocks_stream(&third).await, root, 1).await;
    assert!(fetched.is_ok(), "{fetched:?}");
    let whole = whole_answer(&third, &all_blocks(root)).await;
    assert_eq!(whole.len(), ALL_ANSWER_BYTES);
}

#[tokio::test]
async fn nobody_has_it() {
    let (there, here) = (Data::new(), second());
    let (_holder, address) = there.serve(&STORE);
    let (_node, _) = here.serve(&STORE);
    let root = ObjectRoot::new([0x5a; 32]);

    let output = pull(&here, root, &address.to_string()).await;

    let expected = (Some(1), "error=ObjectUnavailable\n".to_owned());
    assert_eq!(said(&output), expected, "{output:?}");
    let reason = String::from_utf8_lossy(&output.stderr);
    assert!(reason.contains("nodes asked: 1"), "{reason}");
}

/// Every protocol that a peer can ask the public instance with once its node proof passed. The
/// proof is made one time, when the connection begins, and an account proof is for a client.
const PROTOCOLS: [&str; 7] = [
    "/ipfs/id/1.0.0",
    "/ipfs/id/push/1.0.0",
    "/pigeon/directory/0",
    "/pigeon/mailbox/1",
    "/pigeon/mailbox-notify/1",
    "/pigeon/member-forwarding/1",
    BLOCKS,
];

/// The peer offers the object that it names, so a node that listened to it would have a source.
#[tokio::test]
async fn no_request_of_a_peer_starts_a_pull() {
    let here = Data::new();
    let (_node, address) = here.serve(&STORE);
    let before = rows(&here);
    let holder = Scripted::new(1, |_| false);
    let key = FAST_77.keypair();
    let (peer, streams) = RawClient::connect_tcp_taking(&address, &key).await;
    holder.serve_on(streams);
    assert_answered(&peer, &FAST_77).await;
    let root = holder.root();
    let requests = [BlockRequest::Manifest(root), all_blocks(root)];
    let sent = PROTOCOLS.map(async |protocol| {
        for request in &requests {
            let stream = negotiate(peer.open().await.unwrap(), protocol).await;
            let mut stream = stream.expect(protocol);
            // The node may end the stream at any byte.
            let _ = stream.write_all(&request.encode()).await;
            let _ = stream.close().await;
            let mut answer = Vec::new();
            let _ = tokio::time::timeout(TWO_LOOKS, stream.read_to_end(&mut answer)).await;
        }
    });
    join_all(sent).await;
    // The node is another process, so its clock cannot be stopped.
    tokio::time::sleep(TWO_LOOKS).await;
    assert_eq!((rows(&here), holder.asked()), (before, 0));

    // Control: the command of the owner.
    let output = pull(&here, root, &address_of(&key)).await;
    assert_eq!(said(&output), pulled(root), "{output:?}");
    assert_eq!(rows(&here), before + 1);
    assert!(holder.asked() > 0);
}

#[tokio::test]
async fn a_private_pull_takes_only_listed_peers() {
    let place = Private::new();
    let (_node, public, private) = place.serve();
    let (listed, unlisted) = (Scripted::new(1, |_| false), Scripted::new(1, |_| false));
    let stranger = Keypair::ed25519_from_bytes([0x22; 32]).unwrap();
    let _listed = place.member(&private, &place.listed, &listed).await;
    let member = place.member(&private, &stranger, &unlisted).await;
    let root = listed.root();

    let refused = place.pull(root, &stranger).ended().await;
    assert_eq!(said(&refused), (Some(1), String::new()), "{refused:?}");
    let reason = String::from_utf8_lossy(&refused.stderr);
    assert!(reason.contains("--private-peer"), "{reason}");
    assert_eq!(rows(&place.data), 0);

    let output = place.pull(root, &place.listed).ended().await;
    assert_eq!(said(&output), pulled(root), "{output:?}");
    assert_eq!(unlisted.asked(), 0, "a member that the owner does not list");

    let outside = node_class(&public, &FAST_153).await;
    let manifest = BlockRequest::Manifest(root);
    assert_eq!(whole_answer(&outside, &manifest).await, UNAVAILABLE);
    let fetched = fetch(blocks_stream(&member).await, root, 1).await;
    assert!(fetched.is_ok(), "control, a member: {fetched:?}");
}

/// The two pulls are of two networks, and the limit is one for the whole node.
#[tokio::test]
async fn one_pull_runs_at_once_and_the_next_begins_when_the_owner_removes_it() {
    let place = Private::new();
    let (_node, public, private) = place.serve();
    let (silent, quick) = (Scripted::new(1, |_| true), Scripted::new(2, |_| false));
    let _listed = place.member(&private, &place.listed, &silent).await;
    let key = FAST_77.keypair();
    let (outside, streams) = RawClient::connect_tcp_taking(&public, &key).await;
    quick.serve_on(streams);
    assert_answered(&outside, &FAST_77).await;

    let first = place.pull(silent.root(), &place.listed);
    assert!(silent.is_asked(1).await, "nobody took the order");
    let arguments = ["pull", "--peer", &address_of(&key), &text(quick.root())];
    let second = Running::start(&place.data, &[], &arguments);
    // The node is another process, so its clock cannot be stopped.
    tokio::time::sleep(TWO_LOOKS).await;
    assert_eq!(quick.asked(), 0, "two pulls run");

    let removed = place.command("remove", &[&text(silent.root())]);
    let removed = removed.ended().await;
    let line = format!("removed object={}\n", text(silent.root()));
    assert_eq!(said(&removed), (Some(0), line), "{removed:?}");

    let first = first.ended().await;
    assert_eq!(said(&first), (Some(1), String::new()), "{first:?}");
    let reason = String::from_utf8_lossy(&first.stderr);
    assert!(reason.contains("removed"), "{reason}");
    let second = second.ended().await;
    assert_eq!(said(&second), pulled(quick.root()), "{second:?}");
}

/// The first run finds only a node that has the manifest and gives no block. The one that has the
/// blocks runs when the node starts again.
#[tokio::test]
async fn a_node_that_starts_again_goes_on_with_its_pull_without_a_new_order() {
    let (there, here) = (Data::new(), second());
    let root = there.import(1, false);
    let port = format!("/ip4/127.0.0.1/tcp/{}", free_port());
    let options = [&["--listen", port.as_str()][..], &STORE].concat();
    let holder = NodeProcess::spawn(there.0.path(), &options);
    let address = holder.listen_addr("/tcp/").to_string();
    drop(holder);
    let (mut node, public) = here.serve(&STORE);
    let halting = Scripted::new(1, |request| matches!(request, BlockRequest::Range(..)));
    assert_eq!(halting.root(), root);
    let key = FAST_77.keypair();
    let (peer, streams) = RawClient::connect_tcp_taking(&public, &key).await;
    halting.serve_on(streams);
    assert_answered(&peer, &FAST_77).await;
    let peers = [address_of(&key), address];
    let arguments = [
        "pull",
        "--peer",
        &peers[0],
        "--peer",
        &peers[1],
        &text(root),
    ];
    let order = Running::start(&here, &[], &arguments);
    assert!(halting.is_asked(2).await, "no block was asked for");
    node.kill_abruptly();
    drop((order, peer));

    let holder = NodeProcess::spawn(there.0.path(), &options);
    holder.listen_addr("/tcp/");
    let (_node, _) = here.serve(&STORE);

    let line = format!("object={} bytes={OBJECT_BYTES} ", text(root));
    let deadline = Instant::now() + WAIT;
    let mut listed = String::new();
    while listed.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        listed = said(&Running::start(&here, &[], &["list"]).ended().await).1;
    }
    assert!(
        listed.starts_with(&line),
        "the pull does not go on: {listed:?}"
    );
}
