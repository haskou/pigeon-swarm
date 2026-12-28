// SPDX-License-Identifier: AGPL-3.0-only
//! A running instance as the target of a path (ADR 0040 sections 2.4 and 2.5): on which
//! connections it takes one, whom it serves there, and who pays. The test holds the member that
//! the instance dialed, which is its forwarder, and the requester behind it.

use libp2p::{
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
    identity::Keypair,
};
use pigeon_net::{
    bulk::BulkStream,
    forwarding::{InnerEnd, InnerStream, PathJudge, ask_hop},
};
use pigeon_proto::{
    block_protocol::BlockRequest,
    member_forwarding::{HopCode, HopFrame, HopKind, InnerProtocol},
    object_manifest::ObjectRoot,
};
use tokio::task::JoinHandle;

use super::{
    forwarding::{Joining, Member, request},
    serving::holding,
    *,
};
use crate::objects::ServeSettings;

const UNKNOWN: ObjectRoot = ObjectRoot::new([0x5a; 32]);
/// An eighth of the smallest day, 1 GiB, in requests of 64 KiB, the least that one counts.
const REQUESTS_OF_A_SHARE: usize = 2_048;

const OK: u8 = 0x00;
const BUSY: u8 = 0x01;
const UNAVAILABLE: u8 = 0x03;

/// The gate of the requester: one peer, which has no node proof on a private network.
struct Only(PeerId);

impl PathJudge for Only {
    fn admits_key(&self, _: &PeerId) -> bool {
        true
    }

    fn admits(&self, peer: &PeerId, proof: Option<&[u8; 9]>) -> bool {
        *peer == self.0 && proof.is_none()
    }
}

/// A running instance that dialed `forwarder`, and serves one object.
struct Target {
    id: PeerId,
    root: ObjectRoot,
    forwarder: Member,
    running: JoinHandle<InstanceEnded>,
    _kept: (Place, tempfile::TempDir),
}

impl Drop for Target {
    fn drop(&mut self) {
        self.running.abort();
    }
}

impl Target {
    /// With `more` options.
    async fn start(more: &[&str]) -> Self {
        let (forwarder, address) = Joining::new(7).listen().await;
        let mut place = Place::new();
        let flag = peer_flag(&address);
        let options = [&["--private-peer", &flag][..], more].concat();
        let instance = member(&mut place, 7, &options);
        let folder = pigeon_platform::data_dir::private_tempdir().unwrap();
        let settings = ServeSettings {
            gib_per_day: 1,
            ..ServeSettings::default()
        };
        let (instance, root) = holding(instance, &folder, settings);
        Self {
            id: instance.local_peer_id(),
            root,
            forwarder,
            running: tokio::spawn(instance.run()),
            _kept: (place, folder),
        }
    }

    /// Brings a path for `named` over the connection that the instance dialed.
    async fn deliver(&mut self, named: PeerId) -> Result<BulkStream, HopCode> {
        let mut stream = self.forwarder.stream().await;
        let frame = HopFrame {
            kind: HopKind::Delivery,
            ..request(named)
        };
        match ask_hop(&mut stream, &frame, WAIT).await.expect("an answer") {
            HopCode::Ok => Ok(stream),
            refused => Err(refused),
        }
    }

    /// The inner channel of `requester` on a path for `named`.
    async fn channel(
        &mut self,
        named: PeerId,
        requester: &Keypair,
    ) -> Option<InnerStream<BulkStream>> {
        let path = self.deliver(named).await.ok()?;
        let end = InnerEnd::new(requester, None, WAIT).unwrap();
        let inner = InnerProtocol::Blocks;
        let opened = end.request(path, &self.id, inner, &Only(self.id)).await;
        opened.ok()
    }
}

fn key(name: u8) -> Keypair {
    Keypair::ed25519_from_bytes([name; 32]).unwrap()
}

fn peer(key: &Keypair) -> PeerId {
    key.public().to_peer_id()
}

/// Asks for the manifest of `root`: the code of the answer. The stream is of no more use after
/// the code of success.
async fn ask(stream: &mut InnerStream<BulkStream>, root: ObjectRoot) -> u8 {
    let mut code = [0xff];
    let asking = async {
        stream
            .write_all(&BlockRequest::Manifest(root).encode())
            .await?;
        stream.flush().await?;
        stream.read_exact(&mut code).await
    };
    let answered = tokio::time::timeout(WAIT, asking).await;
    answered.expect("no answer").expect("the stream ended");
    code[0]
}

/// The owner lists the forwarder and the requester, and a listed peer has no share of its own.
#[tokio::test]
async fn a_path_is_charged_to_the_peer_that_its_channel_proves_and_to_the_share_of_all_paths() {
    let (requester, other) = (key(0x21), key(0x22));
    let listed = format!("0a=/ip4/127.0.0.1/tcp/9/p2p/{}", peer(&requester));
    let mut target = Target::start(&["--private-peer", &listed]).await;
    let held = target.root;
    let mut served = target.channel(peer(&requester), &requester).await;
    let served = served.as_mut().expect("a channel for a member");
    assert_eq!(ask(served, held).await, OK);

    let mut stream = target.channel(peer(&requester), &requester).await;
    let stream = stream.as_mut().expect("a second path");
    for number in 1..REQUESTS_OF_A_SHARE {
        assert_eq!(ask(stream, UNKNOWN).await, UNAVAILABLE, "request {number}");
    }

    assert_eq!(ask(stream, UNKNOWN).await, BUSY, "over the share");
    let mut stream = target.channel(peer(&other), &other).await;
    let stream = stream.as_mut().expect("a path of another peer");
    assert_eq!(ask(stream, UNKNOWN).await, BUSY, "the share of all paths");
}

#[tokio::test]
async fn a_path_opens_for_nobody_but_the_peer_that_the_forwarder_names() {
    let (named, other) = (key(0x21), key(0x22));
    let mut target = Target::start(&[]).await;

    let good = target.channel(peer(&named), &named).await;
    let swapped = target.channel(peer(&named), &other).await;

    assert!(good.is_some(), "control: no channel for the named peer");
    assert!(swapped.is_none(), "a channel for another peer");
}

#[tokio::test]
async fn one_requester_has_two_paths_to_a_target() {
    let requester = key(0x21);
    let mut target = Target::start(&[]).await;
    let mut held = Vec::new();
    for number in 0..2 {
        let channel = target.channel(peer(&requester), &requester).await;
        held.push(channel.unwrap_or_else(|| panic!("no path {number}")));
    }

    assert!(target.channel(peer(&requester), &requester).await.is_none());

    held.pop();
    let mut next = None;
    for _ in 0..20 {
        next = target.channel(peer(&requester), &requester).await;
        if next.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(next.is_some(), "the place of an ended path stays taken");
}

/// The one member dialed the instance, and the instance dialed the other one.
#[tokio::test]
async fn a_delivery_is_taken_only_on_a_connection_that_the_target_dialed() {
    let requester = peer(&key(0x21));
    let mut place = Place::new();
    let mut instance = member(&mut place, 7, &[]);
    let address = listening(&mut instance).await;
    let (mut dialer, _) = Member::join(&mut instance, &address).await;
    let running = tokio::spawn(instance.run());
    let frame = HopFrame {
        kind: HopKind::Delivery,
        ..request(requester)
    };
    let mut stream = dialer.stream().await;
    let answer = ask_hop(&mut stream, &frame, WAIT).await;
    running.abort();
    assert!(matches!(answer, Ok(HopCode::ForwardingOff)), "{answer:?}");

    let mut target = Target::start(&[]).await;
    let taken = target.deliver(requester).await;
    assert!(taken.is_ok(), "control: {:?}", taken.err());
}

/// A connection that a node dialed can carry both roles of that node. A request that comes
/// there is one for the forwarder, and it keeps no place of the target.
#[tokio::test]
async fn a_request_on_the_connection_of_a_target_is_answered_by_the_forwarder() {
    let requester = peer(&key(0x21));
    for (is_on, refusal) in [
        ("false", HopCode::ForwardingOff),
        ("true", HopCode::TargetUnavailable),
    ] {
        let mut target = Target::start(&["--member-forwarding", is_on]).await;
        for number in 0..5 {
            let refused = target.forwarder.path_to(requester).await.err();
            assert_eq!(refused, Some(refusal), "{is_on}, request {number}");
        }
        let taken = target.deliver(requester).await;
        assert!(taken.is_ok(), "{is_on}: {:?}", taken.err());
    }
}
