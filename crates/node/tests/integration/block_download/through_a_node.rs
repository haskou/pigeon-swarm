// SPDX-License-Identifier: AGPL-3.0-only
//! A download through a running node: the binary forwards on a private network, and
//! the test holds the two members that have no connection to each other. A private
//! network is the one kind of instance whose links exist on a loopback address.

use std::{io, iter, path::Path, pin::Pin, sync::Arc, time::Duration};

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId,
    core::muxing::SubstreamBox,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    pnet::PreSharedKey,
};
use pigeon_net::{
    blocks::{BlockStream, DownloadError, DownloadLimits, download},
    bulk::OpenFailure,
    forwarding::{ForwardedSource, ForwarderHops, OwnPaths, answer_hop, ask_hop, read_hop},
};
use pigeon_node::{config::Config, objects::Checked};
use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopKind, InnerProtocol, PROTOCOL_NAME};
use tempfile::TempDir;
use tokio::{sync::mpsc::UnboundedReceiver, time::timeout};

use super::{
    OBJECT_BYTES,
    forwarded::{Only, inner, key, limits, peer, take_path},
    holder as holds,
    holder::{Holder, Kept, Shelf},
    object,
};
use crate::{
    common::{
        NodeProcess, OPERATOR_KEY_BYTES,
        proof_peer::{FAST_153, assert_answered, negotiate},
        raw_streams::{RawClient, is_refused, line},
    },
    private_network_process::{free_port, network_key, seal_key_file},
};

const REQUESTER: u8 = 1;
const TARGET: u8 = 2;
/// Two networks of one node.
const NETWORKS: [u8; 2] = [0x0a, 0x0b];
const SHORT: Duration = Duration::from_secs(5);

/// A stream of a connection to the node. The transport has no idle rule, so
/// progress is nothing to it.
pub(crate) struct Wire(pub(crate) SubstreamBox);

impl BlockStream for Wire {
    fn progress(&self) {}
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

/// A node with two private networks.
struct Forwarder {
    process: NodeProcess,
    listens: [Multiaddr; 2],
    keys: [PreSharedKey; 2],
    dir: TempDir,
}

impl Forwarder {
    /// Starts it with `more` options, which the program has to know.
    fn start(more: &[&str]) -> Self {
        let known = Config::try_parse_from(["pigeon-node"].iter().chain(more));
        assert!(known.is_ok(), "the node does not know {more:?}");
        let dir = private_tempdir().expect("a directory");
        let ports = NETWORKS.map(|_| free_port());
        let mut options = vec!["--listen".to_owned(), "/ip4/127.0.0.1/tcp/0".to_owned()];
        for (network, port) in NETWORKS.into_iter().zip(ports) {
            seal_key_file(dir.path(), &OPERATOR_KEY_BYTES, network, network);
            let listen = format!("{network:02x}=/ip4/127.0.0.1/tcp/{port}");
            options.extend(["--private-network".to_owned(), format!("{network:02x}")]);
            options.extend(["--private-listen".to_owned(), listen]);
        }
        options.extend(more.iter().map(|option| (*option).to_owned()));
        options.extend(["--status-interval-secs".to_owned(), "1".to_owned()]);
        let options: Vec<_> = options.iter().map(String::as_str).collect();
        let process = NodeProcess::spawn(dir.path(), &options);
        // The two networks may start in any order.
        for _ in NETWORKS {
            process.wait_log(&["private network listening"]);
        }
        let listens = ports.map(|port| {
            let address = format!("/ip4/127.0.0.1/tcp/{port}");
            address.parse().expect("an address")
        });
        let keys = NETWORKS.map(|network| network_key(dir.path(), &OPERATOR_KEY_BYTES, network));
        Self {
            process,
            listens,
            keys,
            dir,
        }
    }

    /// The member `name` in the network number `network`, with the streams that the
    /// node opens to it.
    async fn member(
        &self,
        name: u8,
        network: usize,
    ) -> (RawClient, UnboundedReceiver<SubstreamBox>) {
        let (listen, network_key) = (&self.listens[network], self.keys[network]);
        RawClient::connect_pnet_taking(listen, &key(name), network_key).await
    }

    /// The value of `name` in the node status, once it is at least `least`.
    async fn status(&self, name: &str, least: u64) -> Option<u64> {
        status(self.dir.path(), name, least).await
    }
}

/// The value of `name` in the status of the node on `data_dir`, once it is at least `least`, or
/// what it is after ten seconds.
pub(crate) async fn status(data_dir: &Path, name: &str, least: u64) -> Option<u64> {
    let file = data_dir.join("node-status.txt");
    let read = || {
        let text = std::fs::read_to_string(&file).ok()?;
        let line = text.lines().find_map(|line| line.strip_prefix(name))?;
        line.strip_prefix('=')?.parse::<u64>().ok()
    };
    let mut tries = tokio::time::interval(Duration::from_millis(100));
    for _ in 0..100 {
        tries.tick().await;
        if let Some(value) = read().filter(|value| *value >= least) {
            return Some(value);
        }
    }
    read()
}

pub(crate) fn request(target: PeerId) -> HopFrame {
    HopFrame {
        kind: HopKind::Request,
        inner: InnerProtocol::Blocks,
        peer: target.to_bytes().try_into().expect("38 bytes"),
    }
}

/// What the node answers when `member` asks for a path to `target`: the code, or
/// `None` when it does not speak the protocol.
async fn answer(member: &RawClient, target: PeerId) -> Option<HopCode> {
    let stream = member.open().await.ok()?;
    let stream = negotiate(stream, PROTOCOL_NAME).await.ok()?;
    let answer = ask_hop(&mut Wire(stream), &request(target), SHORT).await;
    answer.ok()
}

/// The target: it serves its object on each path that the node brings.
async fn serve_paths(mut streams: UnboundedReceiver<SubstreamBox>, shelf: Arc<Holder>) {
    while let Some(stream) = streams.recv().await {
        let shelf = Shelf(Arc::clone(&shelf));
        tokio::spawn(async move {
            if let Ok(stream) = listen(stream, PROTOCOL_NAME).await {
                take_path(Wire(stream), shelf).await;
            }
        });
    }
}

/// One line of multistream-select, with its length in front.
async fn read_line(stream: &mut SubstreamBox) -> io::Result<Vec<u8>> {
    let mut said = vec![0; 1];
    stream.read_exact(&mut said).await?;
    said.resize(1 + usize::from(said[0]), 0);
    stream.read_exact(&mut said[1..]).await?;
    Ok(said)
}

/// Takes `protocol` on a stream that the node opened. Another one, such as
/// `identify`, is an error.
pub(crate) async fn listen(mut stream: SubstreamBox, protocol: &str) -> io::Result<SubstreamBox> {
    for expected in ["/multistream/1.0.0", protocol] {
        if read_line(&mut stream).await? != line(expected) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        stream.write_all(&line(expected)).await?;
        stream.flush().await?;
    }
    Ok(stream)
}

/// The next path that the node brings.
async fn next_path(streams: &mut UnboundedReceiver<SubstreamBox>) -> Option<Wire> {
    while let Some(stream) = streams.recv().await {
        if let Ok(stream) = listen(stream, PROTOCOL_NAME).await {
            return Some(Wire(stream));
        }
    }
    None
}

/// Whether the node brings no path in half a second.
async fn brings_none(mut streams: UnboundedReceiver<SubstreamBox>) -> bool {
    let path = next_path(&mut streams);
    timeout(Duration::from_millis(500), path).await.is_err()
}

/// The connection of the requester to the node.
struct ToTheNode(RawClient);

impl ForwarderHops for ToTheNode {
    type Stream = Wire;

    async fn open(&self, _: PeerId) -> Result<Wire, OpenFailure> {
        let stream = self.0.open().await.map_err(|_| OpenFailure::Failed)?;
        let stream = negotiate(stream, PROTOCOL_NAME).await;
        stream.map(Wire).map_err(|_| OpenFailure::Unsupported)
    }
}

/// Downloads the object through the node on the connection `requester`.
async fn fetch(
    requester: RawClient,
) -> (Result<(), DownloadError<std::convert::Infallible>>, Kept) {
    let manifest = holds().manifest().clone();
    let source = ForwardedSource::new(
        peer(TARGET),
        vec![peer(REQUESTER + 9)],
        ToTheNode(requester),
        inner(REQUESTER),
        Only(peer(TARGET)),
        OwnPaths::default(),
        &limits(),
    );
    let mut kept = Kept::default();
    let whole = Vec::from_iter(iter::once(0..manifest.manifest().block_count()));
    let ended = download(
        manifest.object_root(),
        &Checked(manifest.clone()),
        &whole,
        &[source],
        &mut kept,
        &DownloadLimits::default(),
    )
    .await;
    (ended, kept)
}

const ON: [&str; 2] = ["--member-forwarding", "true"];

#[tokio::test]
async fn an_object_comes_through_a_running_node_and_its_status_counts_the_bytes() {
    let node = Forwarder::start(&ON);
    let (_target, streams) = node.member(TARGET, 0).await;
    tokio::spawn(serve_paths(streams, Arc::new(holds())));
    let (requester, _) = node.member(REQUESTER, 0).await;

    let (ended, kept) = fetch(requester).await;

    assert_eq!(ended, Ok(()));
    assert!(kept.object() == object(), "another object");
    let bytes = node.status("forwarded_bytes", OBJECT_BYTES as u64).await;
    let bytes = bytes.unwrap_or_default();
    assert!(bytes >= OBJECT_BYTES as u64, "{bytes} bytes forwarded");
    assert_eq!(node.status("relay_bytes", 0).await, Some(0));
}

#[tokio::test]
async fn a_node_without_the_option_answers_so_and_the_object_is_unavailable() {
    let node = Forwarder::start(&[]);
    let (_target, streams) = node.member(TARGET, 0).await;
    tokio::spawn(serve_paths(streams, Arc::new(holds())));
    let (requester, _) = node.member(REQUESTER, 0).await;
    assert_eq!(
        answer(&requester, peer(TARGET)).await,
        Some(HopCode::ForwardingOff)
    );

    let (ended, _) = fetch(requester).await;

    assert!(
        matches!(ended, Err(DownloadError::Unavailable(_))),
        "{ended:?}"
    );
    assert_eq!(node.status("forwarding_refused", 2).await, Some(2));
    assert_eq!(node.status("forwarded_bytes", 0).await, Some(0));
}

/// The target of another network has a connection to the same process, and still it
/// is as unknown as a peer that is nowhere.
#[tokio::test]
async fn a_node_in_two_networks_joins_no_path_between_them() {
    let node = Forwarder::start(&ON);
    let (_target, streams) = node.member(TARGET, 1).await;
    let (requester, _) = node.member(REQUESTER, 0).await;
    let unavailable = Some(HopCode::TargetUnavailable);
    assert_eq!(answer(&requester, peer(TARGET)).await, unavailable);
    assert_eq!(answer(&requester, peer(77)).await, unavailable);
    assert!(brings_none(streams).await);
}

#[tokio::test]
async fn a_node_opens_the_stream_of_a_target_only_after_a_whole_good_frame() {
    let node = Forwarder::start(&ON);
    let (_target, streams) = node.member(TARGET, 0).await;
    let (requester, _) = node.member(REQUESTER, 0).await;
    assert_eq!(
        answer(&requester, peer(REQUESTER)).await,
        Some(HopCode::NotAllowed)
    );
    let mut frame = request(peer(TARGET)).encode();
    frame[1] = 2;
    let stream = requester.open().await.expect("a stream");
    let mut stream = negotiate(stream, PROTOCOL_NAME).await.expect("a protocol");
    stream.write_all(&frame).await.expect("room");
    stream.flush().await.expect("room");
    let mut code = [0; 1];
    stream.read_exact(&mut code).await.expect("an answer");
    assert_eq!(code, [0x03]);

    assert!(brings_none(streams).await);
}

/// The target ends its connection, and the path of the requester ends with it.
#[tokio::test]
async fn a_path_ends_when_one_of_its_hops_does() {
    let node = Forwarder::start(&ON);
    let (target, mut streams) = node.member(TARGET, 0).await;
    let accepting = tokio::spawn(async move {
        let mut path = next_path(&mut streams).await?;
        let frame = read_hop(&mut path, SHORT).await.ok()?;
        answer_hop(&mut path, HopCode::Ok).await.ok()?;
        Some((frame.kind, frame.peer.to_vec(), path))
    });
    let (requester, _) = node.member(REQUESTER, 0).await;
    let stream = requester.open().await.expect("a stream");
    let mut path = Wire(negotiate(stream, PROTOCOL_NAME).await.expect("a protocol"));
    let answer = ask_hop(&mut path, &request(peer(TARGET)), SHORT).await;
    assert!(matches!(answer, Ok(HopCode::Ok)), "{answer:?}");
    let taken = accepting.await.expect("a target");
    let (kind, named, at_the_target) = taken.expect("a delivery");
    let expected = (HopKind::Delivery, peer(REQUESTER).to_bytes());
    assert_eq!((kind, named), expected);

    drop((at_the_target, target));
    let mut rest = Vec::new();
    let ended = timeout(SHORT, path.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the first hop stays open");
    assert_eq!(rest, [0; 0]);
}

/// On the public network only a connection of the node class has the protocol, and a
/// node that is no relay forwards there for nobody.
#[tokio::test]
async fn the_public_network_offers_paths_to_nodes_and_not_to_clients() {
    let node = Forwarder::start(&ON);
    let public = node.process.listen_addr("/tcp/");
    let client = RawClient::connect_tcp(&public).await;
    let stream = client.open().await.expect("a stream");
    let refused = is_refused(stream, PROTOCOL_NAME).await;
    assert!(!matches!(refused, Ok(false)), "a client has the protocol");

    let proven = RawClient::connect_tcp_as(&public, &FAST_153.keypair()).await;
    assert_answered(&proven, &FAST_153).await;
    assert_eq!(
        answer(&proven, peer(TARGET)).await,
        Some(HopCode::ForwardingOff)
    );
}
