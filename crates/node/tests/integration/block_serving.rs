// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: what a node serves of its objects over `/pigeon/blocks/1`, and to whom
//! (ADR 0009 sections 2.9 and 2.10). The budgets are in the unit tests of `objects::serve`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    fs::{self, File},
    io::{self, Read as _, Write as _},
    net::TcpStream,
    path::PathBuf,
    pin::Pin,
    process::Command,
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    Multiaddr, StreamProtocol,
    core::muxing::SubstreamBox,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    identify,
    multiaddr::Protocol,
    swarm::SwarmEvent,
};
use pigeon_crypto::{hex, object_blocks::VerifiedManifest};
use pigeon_net::{
    blocks::{AnswerTimeouts, AskError, BlockStream, ask_manifest, ask_range},
    bulk::BulkEvent,
};
use pigeon_node::{node::BehaviourEvent, node_proof::GateEvent, objects::Checked};
use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::{
    block_protocol::{BlockRange, BlockRequest},
    object_manifest::ObjectRoot,
};

use crate::{
    common::{
        NodeProcess, OPERATOR_KEY_BYTES, WAIT,
        client_swarm::node_swarm,
        fixture::node_identity,
        is_probe_answer, probe_request,
        proof_peer::{FAST_77, FAST_153, FAST_252, FastKey, assert_answered, negotiate},
        raw_streams::{RawClient, ask, is_refused},
        small_gate, test_keypair,
    },
    private_network_process::{free_port, network_key, private_peer, seal_key_file},
};

/// The protocol id, written out: a test does not take it from the code under test.
pub(crate) const BLOCKS: &str = "/pigeon/blocks/1";
const MAILBOX: StreamProtocol = StreamProtocol::new("/pigeon/mailbox/1");
const LISTEN: [&str; 2] = ["--listen", "/ip4/127.0.0.1/tcp/0"];
pub(crate) const STORE: [&str; 4] = [
    "--data-plane-store-cap",
    "16777216",
    "--data-plane-block-kib",
    "64",
];
pub(crate) const PRIVATE: [&str; 2] = ["--private-network", "0a"];

const BLOCK: usize = 65_536;
/// 40 blocks of 64 KiB and one byte: ten times what a stream takes that nobody reads.
pub(crate) const OBJECT_BYTES: usize = 40 * BLOCK + 1;
const BLOCK_COUNT: u8 = 41;
/// The answer for an object that the node does not serve.
pub(crate) const UNAVAILABLE: [u8; 1] = [0x03];

/// The bytes of the object `name`.
pub(crate) fn object(name: u8) -> Vec<u8> {
    let bytes = (0..=250_u8).cycle();
    [name].into_iter().chain(bytes).take(OBJECT_BYTES).collect()
}

/// A stream that `RawClient` opened, as the block protocol takes it. Nothing counts its places
/// here.
pub(crate) struct Asking(SubstreamBox);

impl BlockStream for Asking {
    fn progress(&self) {}
}

impl AsyncRead for Asking {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Asking {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

/// The data directory of a node.
pub(crate) struct Data(pub(crate) tempfile::TempDir);

impl Data {
    pub(crate) fn new() -> Self {
        Self(private_tempdir().unwrap())
    }

    /// Stores the object `name` with the command of the owner, for the private network when
    /// `is_private`.
    pub(crate) fn import(&self, name: u8, is_private: bool) -> ObjectRoot {
        let files = private_tempdir().unwrap();
        let file = files.path().join("object");
        fs::write(&file, object(name)).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-node"));
        command.arg("--data-dir").arg(self.0.path()).args(STORE);
        if is_private {
            command.args(PRIVATE);
        }
        command.args(["object", "import"]);
        if is_private {
            command.args(["--network", "0a"]);
        }
        let output = command.arg(&file).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let printed = String::from_utf8(output.stdout).unwrap();
        let root = printed.split(['=', ' ']).nth(2).unwrap();
        ObjectRoot::new(bytes_of(root))
    }

    /// The file with the blocks of the object `root` of the public network.
    pub(crate) fn blocks_file(&self, root: &ObjectRoot) -> PathBuf {
        let name = format!("{}.blocks", hex::encode(root.as_bytes()));
        self.0.path().join("objects/public").join(name)
    }

    /// Starts the node with `options` and gives its public address.
    pub(crate) fn serve(&self, options: &[&str]) -> (NodeProcess, Multiaddr) {
        let options = [&LISTEN[..], options].concat();
        let node = NodeProcess::spawn(self.0.path(), &options);
        let address = node.listen_addr("/tcp/");
        (node, address)
    }
}

fn bytes_of(hex: &str) -> [u8; 32] {
    let byte = |at: usize| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap();
    assert_eq!(hex.len(), 64, "no root: {hex}");
    std::array::from_fn(byte)
}

/// A connection to `address` on which the proof of work of `key` verified.
pub(crate) async fn node_class(address: &Multiaddr, key: &FastKey) -> RawClient {
    let peer = RawClient::connect_tcp_as(address, &key.keypair()).await;
    assert_answered(&peer, key).await;
    peer
}

async fn is_not_offered(peer: &RawClient) -> bool {
    is_refused(peer.open().await.unwrap(), BLOCKS)
        .await
        .unwrap()
}

/// A stream of the block protocol.
pub(crate) async fn blocks_stream(peer: &RawClient) -> Asking {
    let stream = negotiate(peer.open().await.unwrap(), BLOCKS).await;
    Asking(stream.expect("the block protocol is not offered"))
}

/// Sends `request` and reads the first byte of the answer.
async fn first_byte(stream: &mut Asking, request: &BlockRequest) -> u8 {
    stream.write_all(&request.encode()).await.unwrap();
    stream.flush().await.unwrap();
    let mut code = [0xff];
    let read = tokio::time::timeout(WAIT, stream.read_exact(&mut code)).await;
    read.expect("no answer").expect("the stream ended");
    code[0]
}

/// Sends `request` as the only one of its stream and reads everything that comes back.
pub(crate) async fn whole_answer(peer: &RawClient, request: &BlockRequest) -> Vec<u8> {
    let mut stream = blocks_stream(peer).await;
    stream.write_all(&request.encode()).await.unwrap();
    stream.close().await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(WAIT, stream.read_to_end(&mut answer)).await;
    read.expect("the stream does not end").unwrap();
    answer
}

/// Every block of the object `root`.
pub(crate) fn all_blocks(root: ObjectRoot) -> BlockRequest {
    BlockRequest::Range(root, BlockRange::new(0, BLOCK_COUNT).unwrap())
}

/// The bytes of a whole answer to [`all_blocks`]: for each block the code, the proof and the
/// block. The tree has 32 blocks on its left, with six hashes each, and nine on its right:
/// eight with five hashes and the last one with two.
pub(crate) const ALL_ANSWER_BYTES: usize =
    32 * (1 + 6 * 32) + 8 * (1 + 5 * 32) + (1 + 2 * 32) + OBJECT_BYTES;

/// Asks on `stream` for the manifest of `root` and then for its last three blocks, and checks
/// them with the real verifier.
pub(crate) async fn fetch(mut stream: Asking, root: ObjectRoot, name: u8) -> Result<(), AskError> {
    let timeouts = AnswerTimeouts::default();
    let manifest = ask_manifest(&mut stream, &root, &timeouts).await?;
    let manifest = VerifiedManifest::open(&root, &manifest).expect("the manifest of the root");
    let verifier = Checked(manifest);
    let last = u64::from(BLOCK_COUNT) - 3;
    let range = BlockRange::new(last, 3).unwrap();
    let mut answer = ask_range(&mut stream, &root, range, &verifier, &timeouts).await?;
    let mut received = Vec::new();
    while let Some(block) = answer.next().await? {
        received.extend(block.into_bytes());
    }
    assert!(received == object(name)[38 * BLOCK..], "other bytes");
    Ok(())
}

#[tokio::test]
async fn a_node_answers_the_literal_id_pigeon_blocks_1() {
    let data = Data::new();
    let root = data.import(1, false);
    let (_node, address) = data.serve(&STORE);
    let peer = node_class(&address, &FAST_77).await;

    let fetched = fetch(blocks_stream(&peer).await, root, 1).await;

    assert!(fetched.is_ok(), "{fetched:?}");
    // An object that is stored while the node runs is served without a restart.
    let later = data.import(2, false);
    let fetched = fetch(blocks_stream(&peer).await, later, 2).await;
    assert!(fetched.is_ok(), "stored later: {fetched:?}");
}

/// The listener of a connection asks the node that dialed it.
#[tokio::test]
async fn a_node_serves_the_peer_that_it_dialed() {
    let second = Duration::from_secs(1);
    let mut asker = node_swarm(&node_identity(1), WAIT, 60 * second, small_gate(), 4);
    asker
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = asker.select_next_some().await {
            break address.with(Protocol::P2p(*asker.local_peer_id()));
        }
    };
    let data = Data::new();
    let root = data.import(1, false);
    let address = address.to_string();
    let options = [&STORE[..], &["--peer", &address]].concat();
    let _node = data.serve(&options);

    let opening = async {
        loop {
            let SwarmEvent::Behaviour(GateEvent::Inner(event)) = asker.select_next_some().await
            else {
                continue;
            };
            match event {
                // The node asks who we are only when our proof verified there.
                BehaviourEvent::Identify(identify::Event::Sent {
                    connection_id,
                    peer_id,
                }) => {
                    let bulk = &mut asker.behaviour_mut().inner_mut().bulk;
                    bulk.open_stream(peer_id, connection_id, StreamProtocol::new(BLOCKS));
                }
                BehaviourEvent::Bulk(BulkEvent::Opened(stream)) => return Ok(stream),
                BehaviourEvent::Bulk(BulkEvent::OpenFailed { failure, .. }) => {
                    return Err(failure);
                }
                _ => {}
            }
        }
    };
    let opened = tokio::time::timeout(WAIT, opening).await.unwrap();
    let mut stream = opened.expect("the node offers the block protocol");
    let running = tokio::spawn(async move {
        loop {
            asker.select_next_some().await;
        }
    });
    let answer = ask_manifest(&mut stream, &root, &AnswerTimeouts::default()).await;

    running.abort();
    assert!(answer.is_ok(), "{answer:?}");
}

#[tokio::test]
async fn without_a_cap_the_protocol_is_not_offered() {
    let data = Data::new();
    data.import(1, false);
    let empty = Data::new();
    for (label, data, options, is_offered) in [
        ("control", &data, &STORE[..], true),
        ("objects and no cap", &data, &STORE[2..], false),
        ("nothing", &empty, &[], false),
    ] {
        let (_node, address) = data.serve(options);
        let peer = node_class(&address, &FAST_77).await;
        assert_eq!(!is_not_offered(&peer).await, is_offered, "{label}");
    }
}

#[tokio::test]
async fn a_client_connection_gets_no_stream() {
    let data = Data::new();
    let root = data.import(1, false);
    let (_node, address) = data.serve(&STORE);
    // One key, so only the class of the connection tells them apart.
    let node = node_class(&address, &FAST_77).await;
    let client = RawClient::connect_tcp_as(&address, &FAST_77.keypair()).await;
    let request = ask(client.open().await.unwrap(), &MAILBOX, &probe_request()).await;
    assert!(request.as_ref().is_ok_and(is_probe_answer), "{request:?}");

    assert!(is_not_offered(&client).await, "offered to a client");

    let control = fetch(blocks_stream(&node).await, root, 1).await;
    assert!(control.is_ok(), "control, a node: {control:?}");
}

#[tokio::test]
async fn a_ninth_answer_of_a_peer_over_its_connections_is_busy() {
    let data = Data::new();
    let root = data.import(1, false);
    let (_node, address) = data.serve(&STORE);
    let mut peers = Vec::new();
    for _ in 0..3 {
        peers.push(node_class(&address, &FAST_77).await);
    }
    // Nobody reads more than the code, so each answer stays in progress.
    let mut held = Vec::new();
    for peer in [&peers[0], &peers[1]] {
        for _ in 0..4 {
            let mut stream = blocks_stream(peer).await;
            assert_eq!(first_byte(&mut stream, &all_blocks(root)).await, 0x00);
            held.push(stream);
        }
    }
    let mut ninth = blocks_stream(&peers[2]).await;
    assert_eq!(first_byte(&mut ninth, &all_blocks(root)).await, 0x01);
    let other = node_class(&address, &FAST_153).await;
    let fetched = fetch(blocks_stream(&other).await, root, 1).await;
    assert!(fetched.is_ok(), "another peer: {fetched:?}");

    // The end of the stream comes after the end of its last answer.
    let mut read = held.pop().unwrap();
    read.close().await.unwrap();
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(WAIT, read.read_to_end(&mut rest)).await;
    ended.expect("the answer does not end").unwrap();
    assert_eq!(first_byte(&mut ninth, &all_blocks(root)).await, 0x00);
}

/// The file loses its second half while the answer waits for the reader.
#[tokio::test]
async fn a_file_that_is_cut_during_an_answer_ends_the_stream_and_the_node_serves_on() {
    let data = Data::new();
    let (cut, whole) = (data.import(1, false), data.import(2, false));
    let (_node, address) = data.serve(&STORE);
    let peer = node_class(&address, &FAST_77).await;
    let mut stream = blocks_stream(&peer).await;
    assert_eq!(first_byte(&mut stream, &all_blocks(cut)).await, 0x00);

    let file = File::options().write(true).open(data.blocks_file(&cut));
    file.unwrap().set_len(OBJECT_BYTES as u64 / 2).unwrap();
    stream.close().await.unwrap();
    let mut rest = Vec::new();
    // An end or a reset: either way the answer is not whole.
    let ended = tokio::time::timeout(WAIT, stream.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the stream hangs");
    assert!(rest.len() < ALL_ANSWER_BYTES / 2, "{} bytes", rest.len());

    let manifest = BlockRequest::Manifest(cut);
    assert_eq!(whole_answer(&peer, &manifest).await, UNAVAILABLE);
    let fetched = fetch(blocks_stream(&peer).await, whole, 2).await;
    assert!(fetched.is_ok(), "another object: {fetched:?}");
}

/// What the listener of a private network sends to a host that says hello without the key.
fn bytes_without_the_key(address: &Multiaddr) -> Vec<u8> {
    let port = address.iter().find_map(|part| match part {
        Protocol::Tcp(port) => Some(port),
        _ => None,
    });
    let mut stream = TcpStream::connect(("127.0.0.1", port.unwrap())).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.write_all(&[0x5a; 24]).unwrap();
    stream.write_all(b"\x13/multistream/1.0.0\n").unwrap();
    let mut received = Vec::new();
    // The node may end the connection with a reset: what came before counts.
    let _ = stream.read_to_end(&mut received);
    received
}

#[tokio::test]
async fn a_peer_without_the_network_key_gets_no_byte() {
    let data = Data::new();
    let directory = data.0.path();
    seal_key_file(directory, &OPERATOR_KEY_BYTES, 0x0a, 0x0a);
    let root = data.import(1, true);
    let listen = format!("/ip4/127.0.0.1/tcp/{}", free_port());
    let listen_flag = format!("0a={listen}");
    let private = [
        "--private-listen",
        &listen_flag,
        "--handshake-timeout-secs",
        "2",
    ];
    let (node, public) = data.serve(&[&STORE[..], &PRIVATE, &private].concat());
    let peer = private_peer(&node.wait_log(&["private network listening"]));
    let private: Multiaddr = format!("{listen}{peer}").parse().unwrap();

    let address = private.clone();
    let without = tokio::task::spawn_blocking(move || bytes_without_the_key(&address));
    // The nonce that `pnet` sends before it reads.
    assert_eq!(without.await.unwrap().len(), 24);
    let stranger = node_class(&public, &FAST_252).await;
    for request in [BlockRequest::Manifest(root), all_blocks(root)] {
        let answer = whole_answer(&stranger, &request).await;
        assert_eq!(answer, UNAVAILABLE, "on the public network");
    }

    let key = network_key(directory, &OPERATOR_KEY_BYTES, 0x0a);
    let member = RawClient::connect_pnet_as(&private, &test_keypair(), key).await;
    let fetched = fetch(blocks_stream(&member).await, root, 1).await;
    assert!(fetched.is_ok(), "control, a member: {fetched:?}");
}
