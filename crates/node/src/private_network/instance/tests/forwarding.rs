// SPDX-License-Identifier: AGPL-3.0-only
//! A running instance that passes data on between members (ADR 0040): what it answers,
//! what it opens, and which connections it keeps. The members are bare swarms with the
//! key of the network; the test drives the instance, so no other work goes on in it.

use libp2p::{
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
    swarm::ConnectionId,
};
use pigeon_net::{
    bulk::{BulkBehaviour, BulkEvent, BulkLimits, BulkStream, OpenFailure},
    forwarding::{answer_hop, ask_hop, protocol, read_hop},
};
use pigeon_proto::member_forwarding::{HOP_FRAME_BYTES, HopCode, HopFrame, HopKind, InnerProtocol};
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};

use super::*;

/// Enough for an answer that the instance gives without waiting for anybody, and below
/// the handshake timeout of [`ON`].
const AT_ONCE: Duration = Duration::from_secs(4);

/// A forwarder with the longest handshake timeout.
const ON: [&str; 4] = [
    "--member-forwarding",
    "true",
    "--handshake-timeout-secs",
    "10",
];

/// Another member of the network, whose swarm runs in a task.
pub(super) struct Member {
    pub(super) id: PeerId,
    asks: mpsc::UnboundedSender<()>,
    opened: mpsc::UnboundedReceiver<Result<BulkStream, OpenFailure>>,
    /// The streams that the instance opened to it.
    inbound: mpsc::UnboundedReceiver<BulkStream>,
    running: JoinHandle<()>,
    _place: Place,
}

impl Drop for Member {
    fn drop(&mut self) {
        self.running.abort();
    }
}

/// A member that has no connection yet.
pub(super) struct Joining {
    swarm: Swarm<BulkBehaviour>,
    place: Place,
}

impl Joining {
    /// With the network key of the byte `key`.
    pub(super) fn new(key: u8) -> Self {
        let mut place = Place::new();
        place.seal(&network(0x0a), key);
        let mut opened = place.open(&config(&LOOPBACK_A)).unwrap();
        let OpenedNetwork { keypair, key, .. } = opened.remove(0);
        // It may open more streams than the instance has places for.
        let limits = BulkLimits::new(8, 64, Duration::from_secs(60), 8).unwrap();
        let swarm = SwarmBuilder::with_existing_identity(keypair.for_swarm())
            .with_tokio()
            .with_other_transport(|keypair| {
                let tls = tls::Config::new(keypair)?;
                Ok(private_transport(key, tls, TransportWindows::node(8)))
            })
            .unwrap()
            .with_behaviour(|_| BulkBehaviour::new(vec![protocol()], limits))
            .unwrap()
            .with_swarm_config(|swarm| swarm.with_idle_connection_timeout(WAIT * 10))
            .build();
        Self { swarm, place }
    }

    fn id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Dials `address` and runs.
    fn run(mut self, address: &Multiaddr) -> Member {
        self.swarm.dial(address.clone()).unwrap();
        self.start()
    }

    /// Runs where another node dials it, at the address that comes with it.
    pub(super) async fn listen(mut self) -> (Member, Multiaddr) {
        let any = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        self.swarm.listen_on(any).unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = self.swarm.select_next_some().await {
                break with_local_peer_id(address, self.id());
            }
        };
        (self.start(), address)
    }

    fn start(mut self) -> Member {
        let id = self.id();
        let (asks, mut asked) = mpsc::unbounded_channel();
        let (opened, opened_here) = mpsc::unbounded_channel();
        let (inbound, inbound_here) = mpsc::unbounded_channel();
        let running = tokio::spawn(async move {
            let mut to = None;
            loop {
                tokio::select! {
                    Some(()) = asked.recv(), if to.is_some() => {
                        if let Some((peer, connection)) = to {
                            self.swarm.behaviour_mut().open_stream(peer, connection, protocol());
                        }
                    }
                    event = self.swarm.select_next_some() => match event {
                        SwarmEvent::ConnectionEstablished { peer_id, connection_id, .. } => {
                            to = Some((peer_id, connection_id));
                        }
                        SwarmEvent::Behaviour(BulkEvent::Opened(stream)) => {
                            let _ = opened.send(Ok(stream));
                        }
                        SwarmEvent::Behaviour(BulkEvent::OpenFailed { failure, .. }) => {
                            let _ = opened.send(Err(failure));
                        }
                        SwarmEvent::Behaviour(BulkEvent::Inbound(stream)) => {
                            let _ = inbound.send(stream);
                        }
                        _ => {}
                    },
                }
            }
        });
        Member {
            id,
            asks,
            opened: opened_here,
            inbound: inbound_here,
            running,
            _place: self.place,
        }
    }
}

impl Member {
    /// A new member with a connection to `instance` at `address`, and its connection.
    pub(super) async fn join(
        instance: &mut PrivateInstance,
        address: &Multiaddr,
    ) -> (Self, ConnectionId) {
        let member = Joining::new(7).run(address);
        let connection = connection_of(instance, member.id).await;
        (member, connection)
    }

    /// A stream to the instance on which nothing is written yet.
    pub(super) async fn stream(&mut self) -> BulkStream {
        self.asks.send(()).unwrap();
        self.opened.recv().await.unwrap().expect("a stream")
    }

    /// What the instance answers to `frame`, in the time that it needs for no other peer.
    async fn ask(&mut self, frame: &[u8; HOP_FRAME_BYTES]) -> Option<u8> {
        let mut stream = self.stream().await;
        stream.write_all(frame).await.unwrap();
        stream.flush().await.unwrap();
        first_byte(&mut stream).await
    }

    /// The path to `target` that the instance gives, or its refusal.
    pub(super) async fn path_to(&mut self, target: PeerId) -> Result<BulkStream, HopCode> {
        let mut stream = self.stream().await;
        let answer = ask_hop(&mut stream, &request(target), WAIT).await;
        match answer.expect("an answer") {
            HopCode::Ok => Ok(stream),
            refused => Err(refused),
        }
    }

    /// Takes the next path that the instance brings: the peer that it names.
    async fn take_path(&mut self) -> (PeerId, BulkStream) {
        let mut stream = self.inbound.recv().await.expect("a path");
        let frame = read_hop(&mut stream, WAIT).await.expect("a frame");
        assert_eq!(
            (frame.kind, frame.inner),
            (HopKind::Delivery, InnerProtocol::Blocks)
        );
        answer_hop(&mut stream, HopCode::Ok).await.unwrap();
        (PeerId::from_bytes(&frame.peer).unwrap(), stream)
    }

    fn was_brought_nothing(&mut self) -> bool {
        self.inbound.try_recv().is_err()
    }
}

pub(super) fn request(target: PeerId) -> HopFrame {
    HopFrame {
        kind: HopKind::Request,
        inner: InnerProtocol::Blocks,
        peer: target.to_bytes().try_into().unwrap(),
    }
}

/// A path from `requester` to `target`: its two ends, and the peer that its frame names
/// to the target.
async fn path_between(
    requester: &mut Member,
    target: &mut Member,
) -> (BulkStream, BulkStream, PeerId) {
    let id = target.id;
    let asking = async { requester.path_to(id).await.expect("a path") };
    let (near, (named, far)) = tokio::join!(asking, target.take_path());
    (near, far, named)
}

/// The one byte that the instance answers at once, if it does.
async fn first_byte(stream: &mut BulkStream) -> Option<u8> {
    let mut answer = [0; 1];
    let read = timeout(AT_ONCE, stream.read_exact(&mut answer)).await;
    read.ok()?.ok().map(|()| answer[0])
}

/// The connection to `peer`, once it is up.
async fn connection_of(instance: &mut PrivateInstance, peer: PeerId) -> ConnectionId {
    until(instance, |event| match event {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            ..
        } if *peer_id == peer => Some(*connection_id),
        _ => None,
    })
    .await
}

/// Runs `instance` as its loop does, without the dials to the listed peers, until
/// `scenario` ends.
async fn while_serving<T>(instance: &mut PrivateInstance, scenario: impl Future<Output = T>) -> T {
    let serving = async {
        loop {
            tokio::select! {
                event = instance.swarm.select_next_some() => {
                    assert!(instance.on_event(event).is_none(), "the instance ended");
                }
                work = instance.plane.next_work() => instance.work_for_the_plane(work),
            }
        }
    };
    let both = async {
        tokio::select! {
            () = serving => unreachable!("the instance serves for ever"),
            value = scenario => value,
        }
    };
    timeout(WAIT * 2, both)
        .await
        .expect("the scenario ended in time")
}

fn dials(instance: &PrivateInstance) -> u32 {
    let info = instance.swarm.network_info();
    let counters = info.connection_counters();
    counters.num_pending_outgoing() + counters.num_established_outgoing()
}

#[tokio::test]
async fn an_unknown_target_is_unavailable_and_nothing_is_dialed_for_it() {
    let mut place = Place::new();
    // The one peer whose address the instance knows, and it has no connection.
    let bait = TcpListener::bind("127.0.0.1:0").unwrap();
    bait.set_nonblocking(true).unwrap();
    let known = Joining::new(7).id();
    let port = bait.local_addr().unwrap().port();
    let listed = format!("0a=/ip4/127.0.0.1/tcp/{port}/p2p/{known}");
    let mut instance = member(
        &mut place,
        7,
        &[&ON[..], &["--private-peer", &listed]].concat(),
    );
    let address = listening(&mut instance).await;
    let (mut requester, _) = Member::join(&mut instance, &address).await;
    let nobody = Joining::new(7).id();

    let refusals = while_serving(&mut instance, async {
        [
            requester.path_to(known).await.err(),
            requester.path_to(nobody).await.err(),
        ]
    })
    .await;

    assert_eq!(refusals, [Some(HopCode::TargetUnavailable); 2]);
    assert_eq!(dials(&instance), 0);
    assert!(bait.accept().is_err(), "the instance dialed");
    // The bait does see the dial that the owner asked for.
    instance.dial_missing_peers();
    assert_eq!(dials(&instance), 1);
}

/// Each frame that is refused by itself, with a target that has a link.
#[tokio::test]
async fn a_frame_that_is_refused_opens_nothing_to_the_target() {
    let mut place = Place::new();
    let mut instance = member(&mut place, 7, &ON);
    let address = listening(&mut instance).await;
    let (mut requester, _) = Member::join(&mut instance, &address).await;
    let (mut target, _) = Member::join(&mut instance, &address).await;
    let good = request(target.id).encode();
    let changed = |at: usize, byte: u8| {
        let mut frame = good;
        frame[at] = byte;
        frame
    };
    let own = instance.local_peer_id();
    let delivery = HopFrame {
        kind: HopKind::Delivery,
        ..request(target.id)
    };
    let cases = [
        ("a kind that is none", changed(0, 3), 0x02),
        ("a target that is no PeerId", changed(2, 1), 0x02),
        ("a delivery", delivery.encode(), 0x02),
        ("an inner protocol that is none", changed(1, 2), 0x03),
        ("the requester itself", request(requester.id).encode(), 0x05),
        ("the forwarder itself", request(own).encode(), 0x05),
    ];

    while_serving(&mut instance, async {
        for (name, frame, code) in cases {
            assert_eq!(requester.ask(&frame).await, Some(code), "{name}");
        }
    })
    .await;

    assert!(target.was_brought_nothing());
    assert_eq!(
        (instance.forwarding_counts().bytes(), dials(&instance)),
        (0, 0)
    );
    // The same frame, unchanged, does open the second hop.
    let named = while_serving(&mut instance, async {
        let (_, _, named) = path_between(&mut requester, &mut target).await;
        named
    })
    .await;
    assert_eq!(named, requester.id);
}

/// Nobody writes a frame, so the four places of the connection stay taken while the
/// fifth stream comes.
#[tokio::test]
async fn a_stream_without_a_place_on_its_connection_is_refused_at_once() {
    for (options, code, refused) in [(&ON[..], 0x04, 0), (&ON[2..], 0x01, 5)] {
        let mut place = Place::new();
        let mut instance = member(&mut place, 7, options);
        let address = listening(&mut instance).await;
        let (mut requester, connection) = Member::join(&mut instance, &address).await;

        let answer = while_serving(&mut instance, async {
            let mut held = Vec::new();
            for _ in 0..4 {
                held.push(requester.stream().await);
            }
            // A lazy negotiation reaches the instance with the first read.
            for stream in &mut held {
                let _ = timeout(Duration::from_millis(300), stream.read(&mut [0; 1])).await;
            }
            let mut fifth = requester.stream().await;
            let answer = first_byte(&mut fifth).await;
            drop(held);
            answer
        })
        .await;

        assert_eq!(answer, Some(code), "{options:?}");
        assert_eq!(instance.forwarding_counts().refused(), refused);
        assert!(instance.swarm.is_connected(&requester.id), "{connection}");
    }
}

/// Opens every stream that the instance may have on the link and keeps them.
async fn take_all_streams(
    instance: &mut PrivateInstance,
    target: PeerId,
    link: ConnectionId,
) -> Vec<BulkStream> {
    let bulk = &mut instance.swarm.behaviour_mut().bulk;
    for _ in 0..4 {
        bulk.open_stream(target, link, protocol());
    }
    let mut held = Vec::new();
    let opening = async {
        while held.len() < 4 {
            let event = instance.swarm.select_next_some().await;
            if let SwarmEvent::Behaviour(PrivateBehaviourEvent::Bulk(BulkEvent::Opened(stream))) =
                event
            {
                held.push(stream);
            }
        }
    };
    timeout(WAIT, opening).await.expect("four streams");
    held
}

#[tokio::test]
async fn a_target_without_a_stream_left_is_unavailable_until_one_ends() {
    let mut place = Place::new();
    let mut instance = member(&mut place, 7, &ON);
    let address = listening(&mut instance).await;
    let (mut target, link) = Member::join(&mut instance, &address).await;
    let (mut requester, _) = Member::join(&mut instance, &address).await;
    let mut held = take_all_streams(&mut instance, target.id, link).await;

    let refused = while_serving(&mut instance, async {
        timeout(AT_ONCE, requester.path_to(target.id)).await
    })
    .await;
    assert_eq!(refused.unwrap().err(), Some(HopCode::TargetUnavailable));

    while_serving(&mut instance, async {
        // The place of a stream comes back at once only when the target answered it.
        for mut near in held.drain(..) {
            let mut far = target.inbound.recv().await.unwrap();
            answer_hop(&mut far, HopCode::TargetUnavailable)
                .await
                .unwrap();
            assert_eq!(first_byte(&mut near).await, Some(0x06));
        }
        let (_, _, named) = path_between(&mut requester, &mut target).await;
        assert_eq!(named, requester.id);
    })
    .await;
}

#[tokio::test]
async fn a_target_that_refuses_or_says_nothing_is_unavailable() {
    let mut place = Place::new();
    let mut options = ON;
    options[3] = "2";
    let mut instance = member(&mut place, 7, &options);
    let address = listening(&mut instance).await;
    let (mut target, _) = Member::join(&mut instance, &address).await;
    let (mut requester, _) = Member::join(&mut instance, &address).await;

    while_serving(&mut instance, async {
        let unavailable = Some(HopCode::TargetUnavailable);
        let refusing = async {
            let mut stream = target.inbound.recv().await.unwrap();
            answer_hop(&mut stream, HopCode::TargetUnavailable)
                .await
                .unwrap();
        };
        let (path, ()) = tokio::join!(requester.path_to(target.id), refusing);
        assert_eq!(path.err(), unavailable);
        assert_eq!(requester.path_to(target.id).await.err(), unavailable);
        // Its stream is still there: the silent target did not end it.
        assert!(target.inbound.recv().await.is_some());
    })
    .await;
}

#[tokio::test]
async fn a_path_carries_both_directions_counts_each_byte_once_and_names_nobody_in_the_log() {
    let mut place = Place::new();
    let mut instance = member(&mut place, 7, &ON);
    let address = listening(&mut instance).await;
    let (mut target, _) = Member::join(&mut instance, &address).await;
    let (mut requester, _) = Member::join(&mut instance, &address).await;
    let (forth, back) = (vec![0x5a; 200_000], vec![0xa5; 70_000]);
    let capture = Capture::default();
    let guard = tracing::subscriber::set_default(subscriber(capture.clone(), Some("info")));

    while_serving(&mut instance, async {
        // The place of the first path is free again for the second one.
        for _ in 0..2 {
            let (mut near, mut far, _) = path_between(&mut requester, &mut target).await;
            let (mut to_target, mut to_requester) = (vec![0; 200_000], vec![0; 70_000]);
            let (sent, received) = tokio::join!(
                async {
                    near.write_all(&forth).await?;
                    near.flush().await?;
                    near.read_exact(&mut to_requester).await
                },
                async {
                    far.read_exact(&mut to_target).await?;
                    far.write_all(&back).await?;
                    far.flush().await
                }
            );
            sent.unwrap();
            received.unwrap();
            assert!(to_target == forth && to_requester == back, "other bytes");
            near.close().await.unwrap();
            let mut rest = Vec::new();
            far.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, [0; 0]);
        }
        let nobody = Joining::new(7).id();
        assert_eq!(
            requester.path_to(nobody).await.err(),
            Some(HopCode::TargetUnavailable)
        );
    })
    .await;

    drop(guard);
    assert_eq!(instance.forwarding_counts().bytes(), 2 * 270_000);
    assert_eq!(instance.forwarding_counts().refused(), 0);
    let log = capture.text();
    for id in [requester.id, target.id] {
        assert!(!log.contains(&id.to_string()), "{log}");
    }
}

/// Runs `instance` until the connections to `leaving` have ended, and then for as long
/// again as an idle connection lives.
async fn outlive_the_idle_time(instance: &mut PrivateInstance, leaving: &[PeerId]) {
    let mut left = leaving.to_vec();
    if !left.is_empty() {
        until(instance, |event| {
            if let SwarmEvent::ConnectionClosed { peer_id, .. } = event {
                left.retain(|peer| peer != peer_id);
            }
            left.is_empty().then_some(())
        })
        .await;
    }
    while_serving(instance, tokio::time::sleep(Duration::from_secs(3))).await;
}

/// The connections that `peers` dialed, for a node with the switch in either position.
#[tokio::test]
async fn a_member_that_dialed_a_forwarder_stays_connected_while_nothing_runs() {
    for (is_on, stays) in [("true", true), ("false", false)] {
        let mut place = Place::new();
        let options = ["--member-forwarding", is_on, "--idle-timeout-secs", "1"];
        let mut instance = member(&mut place, 7, &options);
        let address = listening(&mut instance).await;
        let (peer, _) = Member::join(&mut instance, &address).await;

        let leaving = [peer.id];
        let leaving = if stays { &[][..] } else { &leaving };
        outlive_the_idle_time(&mut instance, leaving).await;

        assert_eq!(instance.connected.contains(&peer.id), stays, "{is_on}");
    }
}

/// Eight connections are links. A listed peer takes the place of the last one, which
/// goes back to the idle time.
#[tokio::test]
async fn a_listed_peer_takes_the_place_of_the_last_link_which_then_ends_when_it_is_idle() {
    let mut place = Place::new();
    let listed = Joining::new(7);
    let flag = format!("0a=/ip4/127.0.0.1/tcp/9/p2p/{}", listed.id());
    let options = [
        "--member-forwarding",
        "true",
        "--idle-timeout-secs",
        "1",
        "--private-peer",
        &flag,
    ];
    let mut instance = member(&mut place, 7, &options);
    let address = listening(&mut instance).await;
    let mut others = Vec::new();
    for _ in 0..8 {
        others.push(Member::join(&mut instance, &address).await.0);
    }
    let listed = listed.run(&address);
    connection_of(&mut instance, listed.id).await;

    outlive_the_idle_time(&mut instance, &[others[7].id]).await;

    let stay = |peer: &Member| instance.connected.contains(&peer.id);
    assert!(stay(&listed));
    assert_eq!(others.iter().filter(|peer| stay(peer)).count(), 7);
    // A free place goes to a connection that comes next.
    drop(others.remove(0));
    until(&mut instance, closed).await;
    let (next, _) = Member::join(&mut instance, &address).await;
    outlive_the_idle_time(&mut instance, &[]).await;
    assert!(instance.connected.contains(&next.id));
}

/// The connection that this instance dialed is no link of a target: the member at its end
/// can be reached. The instance keeps it open as a link of its own.
#[tokio::test]
async fn a_member_that_the_forwarder_dialed_is_no_target() {
    let (mut there, mut here) = (Place::new(), Place::new());
    let mut dialed = member(&mut there, 7, &[]);
    let peer = peer_flag(&listening(&mut dialed).await);
    let options = [
        "--member-forwarding",
        "true",
        "--idle-timeout-secs",
        "1",
        "--private-peer",
        &peer,
    ];
    let mut instance = member(&mut here, 7, &options);
    let address = listening(&mut instance).await;
    let (mut requester, _) = Member::join(&mut instance, &address).await;
    instance.dial_missing_peers();
    tokio::join!(
        until(&mut dialed, established),
        until(&mut instance, established)
    );
    let target = dialed.local_peer_id();
    let answer = while_serving(&mut instance, requester.path_to(target)).await;
    assert_eq!(answer.err(), Some(HopCode::TargetUnavailable));

    outlive_the_idle_time(&mut instance, &[]).await;
    assert_eq!(
        instance.connected,
        HashSet::from([target, requester.id]),
        "a connection that this instance dialed or keeps for its other end"
    );
}

/// The end that dialed keeps the connection, also with the option off. The other end does
/// not forward, so it ends the connection when it is idle, and the place comes back.
#[tokio::test]
async fn a_node_keeps_the_connections_that_it_dialed_until_the_other_end_leaves() {
    let (mut there, mut here) = (Place::new(), Place::new());
    let idle = ["--idle-timeout-secs", "1"];
    let mut patient = member(&mut there, 7, &[]);
    let peer = peer_flag(&listening(&mut patient).await);
    let options = [&idle[..], &["--private-peer", &peer]].concat();
    let mut instance = member(&mut here, 7, &options);
    instance.dial_missing_peers();
    tokio::join!(
        until(&mut patient, established),
        until(&mut instance, established)
    );
    let link = instance.plane.target().links().next().expect("a link");
    tokio::select! {
        () = outlive_the_idle_time(&mut instance, &[]) => {}
        () = while_serving(&mut patient, std::future::pending()) => {}
    }
    assert!(instance.connected.contains(&patient.local_peer_id()));

    patient
        .swarm
        .disconnect_peer_id(instance.local_peer_id())
        .unwrap();
    tokio::join!(until(&mut patient, closed), until(&mut instance, closed));
    let refused = instance
        .plane
        .target()
        .arrive(link, std::time::Instant::now());
    assert_eq!(refused.err(), Some(HopCode::TargetUnavailable));
}

#[tokio::test]
async fn a_peer_without_the_network_key_is_neither_a_requester_nor_a_target() {
    let mut place = Place::new();
    let mut options = ON;
    options[3] = "2";
    let mut instance = member(&mut place, 7, &options);
    let address = listening(&mut instance).await;
    let (mut requester, _) = Member::join(&mut instance, &address).await;
    let mut stranger = Joining::new(8).run(&address);
    until(&mut instance, handshake_failed).await;

    stranger.asks.send(()).unwrap();
    let answer = while_serving(&mut instance, requester.path_to(stranger.id)).await;

    assert_eq!(answer.err(), Some(HopCode::TargetUnavailable));
    assert!(stranger.was_brought_nothing());
    assert!(
        stranger.opened.try_recv().is_err(),
        "a stream without the key"
    );
    assert_eq!(instance.connected, HashSet::from([requester.id]));
}
