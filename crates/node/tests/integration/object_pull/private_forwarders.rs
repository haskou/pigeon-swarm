// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary on a private network: which members the node asks for a path to a peer
//! that it cannot dial, when it asks them, and what it does when one fails (ADR 0040 section
//! 2.1). The test is the members, and the peer behind them.

use std::{
    collections::BTreeSet,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId,
    core::muxing::SubstreamBox,
    futures::{AsyncRead, AsyncWrite},
    identity::Keypair,
};
use pigeon_net::{
    blocks::{BlockProvider, BlockStream, Refusal, serve},
    forwarding::{InnerEnd, answer_hop, read_hop},
};
use pigeon_proto::{
    block_protocol::BlockRequest,
    member_forwarding::{HopCode, HopFrame, InnerProtocol, PROTOCOL_NAME},
};
use tokio::{net::TcpListener, sync::mpsc::UnboundedReceiver, time::Instant};

use super::support::{Private, Scripted, address_of, pulled, said, text};
use crate::{
    block_download::{
        forwarded::{Only, key},
        holder::Lent,
        through_a_node::{Wire, listen, request},
    },
    block_serving::BLOCKS,
    common::{
        OPERATOR_KEY_BYTES, WAIT, peer_of,
        raw_streams::{RawClient, is_refused},
    },
    private_network_process::network_key,
};

/// Every answer that is no path.
const REFUSALS: [HopCode; 5] = [
    HopCode::ForwardingOff,
    HopCode::Busy,
    HopCode::NotAllowed,
    HopCode::TargetUnavailable,
    HopCode::Malformed,
];

/// What a member does with a request for a path.
#[derive(Clone, Copy, Debug)]
enum Does {
    /// It answers this code, or each of [`REFUSALS`] in turn.
    Refuses(Option<HopCode>),
    /// It carries the path.
    Carries,
    /// It carries this many bytes from the target, and then ends the path.
    Cuts(usize),
}

/// The members of a network and the peer `target` behind them, which has a connection to each
/// of them and none to the node.
struct Members {
    target: Keypair,
    node: PeerId,
    object: Arc<Scripted>,
    /// What the member does that is asked first, and what all the others do.
    does: Mutex<(Does, Does)>,
    /// The member of each request, with its time.
    asked: Mutex<Vec<(u8, Instant)>>,
    /// The requests for another peer than the target.
    strays: Mutex<Vec<HopFrame>>,
}

impl Members {
    fn new(
        target: &Keypair,
        node: &Multiaddr,
        object: &Arc<Scripted>,
        does: (Does, Does),
    ) -> Arc<Self> {
        Arc::new(Self {
            target: target.clone(),
            node: peer_of(node),
            object: Arc::clone(object),
            does: Mutex::new(does),
            asked: Mutex::default(),
            strays: Mutex::default(),
        })
    }

    /// Forgets who was asked, and does something else from now on.
    fn restart(&self, does: (Does, Does)) {
        *self.does.lock().unwrap() = does;
        self.asked.lock().unwrap().clear();
    }

    /// Who was asked, in order.
    fn asked(&self) -> Vec<u8> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|(name, _)| *name).collect()
    }

    fn first_asked_at(&self) -> Option<Instant> {
        self.asked.lock().unwrap().first().map(|(_, at)| *at)
    }

    /// The members `names`, each with a connection to the node.
    async fn join(
        self: &Arc<Self>,
        place: &Private,
        node: &Multiaddr,
        names: &[u8],
    ) -> Vec<RawClient> {
        let network = network_key(place.data.0.path(), &OPERATOR_KEY_BYTES, 0x0a);
        let mut clients = Vec::new();
        for name in names {
            let joined = RawClient::connect_pnet_taking(node, &key(*name), network).await;
            clients.push(joined.0);
            tokio::spawn(Arc::clone(self).serve(*name, joined.1));
        }
        clients
    }

    async fn serve(self: Arc<Self>, name: u8, mut streams: UnboundedReceiver<SubstreamBox>) {
        while let Some(stream) = streams.recv().await {
            let members = Arc::clone(&self);
            tokio::spawn(async move {
                if let Ok(stream) = listen(stream, PROTOCOL_NAME).await {
                    members.carry(name, Wire(stream)).await;
                }
            });
        }
    }

    /// One request, and the end of the target on its path. A request for another peer than the
    /// target gets no answer.
    async fn carry(&self, name: u8, mut hop: Wire) {
        let target = self.target.public().to_peer_id();
        let wanted = request(target);
        let Ok(frame) = read_hop(&mut hop, WAIT).await else {
            return;
        };
        if frame != wanted {
            self.strays.lock().unwrap().push(frame);
            return;
        }
        let (number, is_first) = {
            let mut asked = self.asked.lock().unwrap();
            asked.push((name, Instant::now()));
            (asked.len() - 1, asked[0].0 == name)
        };
        let (first, others) = *self.does.lock().unwrap();
        let left = match if is_first { first } else { others } {
            Does::Refuses(code) => {
                let code = code.unwrap_or(REFUSALS[number % REFUSALS.len()]);
                let _ = answer_hop(&mut hop, code).await;
                return;
            }
            Does::Carries => usize::MAX,
            Does::Cuts(bytes) => bytes,
        };
        if answer_hop(&mut hop, HopCode::Ok).await.is_err() {
            return;
        }
        let end = InnerEnd::new(&self.target, None, WAIT).unwrap();
        let path = Cut { path: hop, left };
        let inner = InnerProtocol::Blocks;
        let judge = Only(self.node);
        if let Ok(channel) = end.accept(path, &self.node, inner, &judge).await {
            let _ = serve(channel, &*self.object).await;
        }
    }
}

/// A path that ends after some bytes to the node.
struct Cut {
    path: Wire,
    left: usize,
}

impl BlockStream for Cut {
    fn progress(&self) {}
}

impl AsyncRead for Cut {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.path).poll_read(cx, buf)
    }
}

impl AsyncWrite for Cut {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.left == 0 {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let room = buf.len().min(self.left);
        let written = Pin::new(&mut self.path).poll_write(cx, &buf[..room]);
        if let Poll::Ready(Ok(written)) = written {
            self.left -= written;
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.path).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.path).poll_close(cx)
    }
}

fn holder() -> Arc<Scripted> {
    Scripted::new(1, |_| false)
}

fn unavailable() -> (Option<i32>, String) {
    (Some(1), "error=ObjectUnavailable\n".to_owned())
}

/// None of the nine is in the list of the owner, which is no reason to pass one over: a
/// forwarder learns no object and serves none.
#[tokio::test]
async fn eight_members_are_asked_once_each_when_every_one_refuses() {
    let place = Private::new();
    let (_node, _, address) = place.serve();
    let refuse = Does::Refuses(None);
    let object = holder();
    let members = Members::new(&place.listed, &address, &object, (refuse, refuse));
    let _joined = members
        .join(&place, &address, &[1, 2, 3, 4, 5, 6, 7, 8, 9])
        .await;

    let output = place.pull(object.root(), &place.listed).ended().await;

    assert_eq!(said(&output), unavailable(), "{output:?}");
    let asked = members.asked();
    let once: BTreeSet<u8> = asked.iter().copied().collect();
    assert_eq!((asked.len(), once.len()), (8, 8), "asked: {asked:?}");
    assert_eq!(object.asked(), 0);
}

#[tokio::test]
async fn the_next_member_brings_the_object_when_one_refuses_is_full_or_cuts_the_path() {
    for first in [
        Does::Refuses(Some(HopCode::ForwardingOff)),
        Does::Refuses(Some(HopCode::Busy)),
        // In the middle of the second block.
        Does::Cuts(100_000),
    ] {
        let place = Private::new();
        let (_node, _, address) = place.serve();
        let object = holder();
        let does = (first, Does::Carries);
        let members = Members::new(&place.listed, &address, &object, does);
        let _joined = members.join(&place, &address, &[1, 2]).await;

        let output = place.pull(object.root(), &place.listed).ended().await;

        assert_eq!(
            said(&output),
            pulled(object.root()),
            "{first:?}: {output:?}"
        );
        let asked = members.asked();
        let after: Vec<_> = asked.iter().filter(|name| **name != asked[0]).collect();
        let of_the_first = asked.len() - after.len();
        let most = match first {
            // One path for the manifest and one for the blocks.
            Does::Cuts(_) => 2,
            _ => 1,
        };
        assert!(of_the_first <= most, "{first:?}, asked: {asked:?}");
        assert!(!after.is_empty(), "only one was asked: {asked:?}");
    }
}

/// The times at which somebody dialed the address of a peer that says nothing.
struct Silent {
    address: String,
    dialed: Arc<Mutex<Vec<Instant>>>,
}

impl Silent {
    async fn of(peer: &Keypair) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dialed = Arc::new(Mutex::new(Vec::new()));
        let times = Arc::clone(&dialed);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                times.lock().unwrap().push(Instant::now());
                held.push(stream);
            }
        });
        let peer = peer.public().to_peer_id();
        Self {
            address: format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}"),
            dialed,
        }
    }

    /// The first dial since `start`.
    fn dialed_since(&self, start: Instant) -> Option<Instant> {
        let dialed = self.dialed.lock().unwrap();
        dialed.iter().copied().find(|at| *at >= start)
    }
}

/// The node knows for a while that it cannot dial the peer, until the peer connects to it.
#[tokio::test]
async fn a_member_is_asked_only_after_the_direct_dial_failed_or_when_that_is_known() {
    let mut place = Private::new();
    let silent = Silent::of(&place.listed).await;
    place.addresses = vec![silent.address.clone()];
    let options = ["--handshake-timeout-secs", "2", "--redial-secs", "600"];
    let (_node, _, address) = place.serve_with(&options);
    let object = holder();
    let refuse = (Does::Refuses(None), Does::Refuses(None));
    let members = Members::new(&place.listed, &address, &object, refuse);
    let _joined = members.join(&place, &address, &[1]).await;
    // The dial that the node makes at its start ends.
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let root = object.root();
    let pull = || place.command("pull", &["--peer", &silent.address, &text(root)]);

    let start = Instant::now();
    assert_eq!(said(&pull().ended().await), unavailable());
    let asked = members.first_asked_at().expect("no member was asked");
    let dialed = silent.dialed_since(start).expect("no direct dial");
    let waited = asked.saturating_duration_since(dialed);
    assert!(waited > Duration::from_millis(1_500), "after {waited:?}");

    members.restart(refuse);
    let start = Instant::now();
    assert_eq!(said(&pull().ended().await), unavailable());
    assert_eq!(members.asked(), [1], "the second pull");
    assert!(silent.dialed_since(start).is_none(), "dialed again");

    let network = network_key(place.data.0.path(), &OPERATOR_KEY_BYTES, 0x0a);
    let (listed, node) = (place.listed.clone(), address.clone());
    // The connection ends with its runtime.
    let visit = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let direct = RawClient::connect_pnet_as(&node, &listed, network).await;
            is_refused(direct.open().await.unwrap(), "/pigeon/nothing/1").await
        })
    });
    assert_eq!(visit.await.unwrap().ok(), Some(true));
    tokio::time::sleep(Duration::from_millis(500)).await;
    members.restart((Does::Carries, Does::Carries));
    let start = Instant::now();
    assert_eq!(said(&pull().ended().await), pulled(root));
    let dialed = silent.dialed_since(start);
    assert!(dialed.is_some(), "it could be dialed again");
}

/// A node that gives the manifest and no block.
struct OnlyManifest(Arc<Scripted>);

impl BlockProvider for OnlyManifest {
    type Object = Lent;

    async fn admit(&self, request: &BlockRequest) -> Result<Lent, Refusal> {
        let lent = self.0.admit(request).await?;
        if matches!(request, BlockRequest::Manifest(_)) {
            Ok(lent)
        } else {
            Err(Refusal::Unavailable)
        }
    }
}

/// The first of two listed peers has a connection to the node, and only members reach the
/// second.
#[tokio::test]
async fn one_pull_takes_a_peer_with_a_connection_and_one_behind_a_member() {
    let mut place = Private::new();
    let second = key(0x33);
    place.addresses.push(address_of(&second));
    let (_node, _, address) = place.serve();
    let (near, far) = (holder(), holder());
    let members = Members::new(&second, &address, &far, (Does::Carries, Does::Carries));
    let _joined = members.join(&place, &address, &[1, 2]).await;
    let network = network_key(place.data.0.path(), &OPERATOR_KEY_BYTES, 0x0a);
    let (_direct, mut streams) =
        RawClient::connect_pnet_taking(&address, &place.listed, network).await;
    let of_the_direct = Arc::clone(&near);
    tokio::spawn(async move {
        while let Some(stream) = streams.recv().await {
            let provider = OnlyManifest(Arc::clone(&of_the_direct));
            tokio::spawn(async move {
                if let Ok(stream) = listen(stream, BLOCKS).await {
                    let _ = serve(Wire(stream), &provider).await;
                }
            });
        }
    });
    let root = near.root();
    let [first, second] = [&place.addresses[0], &place.addresses[1]];

    let arguments = ["--peer", first, "--peer", second, &text(root)];
    let output = place.command("pull", &arguments).ended().await;

    assert_eq!(said(&output), pulled(root), "{output:?}");
    assert!(near.asked() >= 2, "{} requests to the near", near.asked());
    assert!(far.asked() >= 1, "nobody asked the far one");
    let strays = members.strays.lock().unwrap();
    assert!(strays.is_empty(), "a path to the near one: {strays:?}");
}
