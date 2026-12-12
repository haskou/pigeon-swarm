// SPDX-License-Identifier: AGPL-3.0-only
//! The notify behaviour over two real swarms on loopback TCP: the streams a
//! connection holds are counted before a byte is read, each stream names its
//! connection id and remote address, and a held stream keeps its connection
//! open.

use std::{future::Future, pin::pin, time::Duration};

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    futures::{AsyncReadExt as _, AsyncWriteExt as _, StreamExt as _},
    noise,
    swarm::{ConnectionId, SwarmEvent},
    tcp, yamux,
};
use pigeon_proto::mailbox_v1::notify::NotifyKind;

use super::super::{NotifyBehaviour, NotifyEvent, NotifyRole, NotifyStream, OpenFailure};

/// How long a test waits for the swarms; loopback answers in milliseconds.
const WAIT: Duration = Duration::from_secs(10);

/// The idle time of a connection in the keep-alive tests.
const IDLE: Duration = Duration::from_millis(300);

fn swarm(role: NotifyRole, idle: Duration) -> Swarm<NotifyBehaviour> {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| NotifyBehaviour::new(role))
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(idle))
        .build()
}

/// What one end saw.
#[derive(Default)]
struct Log {
    events: Vec<NotifyEvent>,
    peer: Option<PeerId>,
    connection: Option<ConnectionId>,
    remote_addr: Option<Multiaddr>,
    closed: bool,
}

impl Log {
    fn record(&mut self, event: SwarmEvent<NotifyEvent>) {
        match event {
            SwarmEvent::Behaviour(event) => self.events.push(event),
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                self.peer = Some(peer_id);
                self.connection = Some(connection_id);
                self.remote_addr = Some(endpoint.get_remote_address().clone());
            }
            SwarmEvent::ConnectionClosed { .. } => self.closed = true,
            _ => {}
        }
    }

    fn connection(&self) -> ConnectionId {
        self.connection.expect("a connection")
    }

    fn peer(&self) -> PeerId {
        self.peer.expect("a peer")
    }

    /// The first event that `pick` takes, removed from the log.
    fn take<T>(
        &mut self,
        pick: impl Fn(&NotifyEvent) -> bool,
        into: impl Fn(NotifyEvent) -> T,
    ) -> Option<T> {
        let at = self.events.iter().position(pick)?;
        Some(into(self.events.remove(at)))
    }

    fn take_inbound(&mut self) -> Option<NotifyStream> {
        self.take(
            |event| matches!(event, NotifyEvent::Inbound(_)),
            |event| match event {
                NotifyEvent::Inbound(stream) => stream,
                other => panic!("{other:?}"),
            },
        )
    }

    fn take_opened(&mut self) -> Option<NotifyStream> {
        self.take(
            |event| matches!(event, NotifyEvent::Opened(_)),
            |event| match event {
                NotifyEvent::Opened(stream) => stream,
                other => panic!("{other:?}"),
            },
        )
    }

    fn take_open_failure(&mut self) -> Option<(NotifyKind, OpenFailure, ConnectionId)> {
        self.take(
            |event| matches!(event, NotifyEvent::OpenFailed { .. }),
            |event| match event {
                NotifyEvent::OpenFailed {
                    kind,
                    failure,
                    connection_id,
                    ..
                } => (kind, failure, connection_id),
                other => panic!("{other:?}"),
            },
        )
    }

    fn has_second_stream(&self) -> bool {
        self.events
            .iter()
            .any(|event| matches!(event, NotifyEvent::SecondStream { .. }))
    }
}

struct End {
    swarm: Swarm<NotifyBehaviour>,
    log: Log,
}

/// A client connected to a node.
struct Pair {
    node: End,
    client: End,
}

impl Pair {
    async fn connect(node_role: NotifyRole, idle: Duration) -> Self {
        let mut node = End {
            swarm: swarm(node_role, idle),
            log: Log::default(),
        };
        let mut client = End {
            swarm: swarm(NotifyRole::Client, idle),
            log: Log::default(),
        };
        node.swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = tokio::time::timeout(WAIT, async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    node.swarm.select_next_some().await
                {
                    return address;
                }
            }
        })
        .await
        .unwrap();
        client.swarm.dial(address).unwrap();
        let mut pair = Self { node, client };
        pair.run_until(|pair| {
            pair.node.log.connection.is_some() && pair.client.log.connection.is_some()
        })
        .await;
        pair
    }

    /// Drives both swarms until `done`.
    async fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        tokio::time::timeout(WAIT, async {
            while !done(self) {
                self.step().await;
            }
        })
        .await
        .expect("the swarms did not reach the state in time");
    }

    /// Drives both swarms for `time`.
    async fn run_for(&mut self, time: Duration) {
        let _ = tokio::time::timeout(time, async {
            loop {
                self.step().await;
            }
        })
        .await;
    }

    async fn step(&mut self) {
        tokio::select! {
            event = self.node.swarm.select_next_some() => self.node.log.record(event),
            event = self.client.swarm.select_next_some() => self.client.log.record(event),
        }
    }

    /// Drives both swarms until `future` ends, and gives its output.
    async fn drive<F: Future>(&mut self, future: F) -> F::Output {
        tokio::time::timeout(WAIT, async {
            let mut future = pin!(future);
            loop {
                tokio::select! {
                    output = &mut future => return output,
                    event = self.node.swarm.select_next_some() => self.node.log.record(event),
                    event = self.client.swarm.select_next_some() => self.client.log.record(event),
                }
            }
        })
        .await
        .expect("the future did not end in time")
    }

    /// The peer id of the node: what the client's connection names as its remote.
    fn node_peer(&self) -> PeerId {
        self.client.log.peer()
    }

    fn client_opens(&mut self, kind: NotifyKind) {
        let peer = self.node_peer();
        let connection = self.client.log.connection();
        self.client
            .swarm
            .behaviour_mut()
            .open_stream(peer, connection, kind);
    }

    fn client_has_opened(&self) -> bool {
        self.client
            .log
            .events
            .iter()
            .any(|event| matches!(event, NotifyEvent::Opened(_)))
    }

    fn node_has_inbound(&self) -> bool {
        self.node
            .log
            .events
            .iter()
            .any(|event| matches!(event, NotifyEvent::Inbound(_)))
    }
}

/// The client opens a stream of `kind` and both ends hold their half of it.
async fn open_pair(pair: &mut Pair, kind: NotifyKind) -> (NotifyStream, NotifyStream) {
    pair.client_opens(kind);
    pair.run_until(|pair| pair.client_has_opened() && pair.node_has_inbound())
        .await;
    (
        pair.client.log.take_opened().expect("an opened stream"),
        pair.node.log.take_inbound().expect("an inbound stream"),
    )
}

async fn connected() -> Pair {
    Pair::connect(NotifyRole::Node, Duration::from_secs(30)).await
}

#[tokio::test]
async fn an_inbound_stream_names_its_connection_peer_kind_and_remote_address() {
    let mut pair = connected().await;
    let (opened, inbound) = open_pair(&mut pair, NotifyKind::Mailbox).await;
    assert_eq!(inbound.kind(), NotifyKind::Mailbox);
    assert_eq!(inbound.connection_id(), pair.node.log.connection());
    assert_eq!(inbound.peer(), pair.node.log.peer());
    assert_eq!(
        Some(inbound.remote_addr()),
        pair.node.log.remote_addr.as_ref()
    );
    assert_eq!(opened.kind(), NotifyKind::Mailbox);
    assert_eq!(opened.connection_id(), pair.client.log.connection());
    assert_eq!(opened.peer(), pair.client.log.peer());
    assert_eq!(
        Some(opened.remote_addr()),
        pair.client.log.remote_addr.as_ref()
    );
}

#[tokio::test]
async fn a_stream_prints_its_connection_and_never_its_bytes() {
    let mut pair = connected().await;
    let (_opened, inbound) = open_pair(&mut pair, NotifyKind::Intro).await;
    let text = format!("{inbound:?}");
    assert!(text.starts_with("NotifyStream"), "{text}");
    assert!(text.contains("Intro"), "{text}");
    assert!(
        text.contains(&format!("{:?}", inbound.connection_id())),
        "{text}"
    );
    assert!(text.contains(&inbound.remote_addr().to_string()), "{text}");
}

#[tokio::test]
async fn each_protocol_is_negotiated_under_its_own_id() {
    for kind in NotifyKind::ALL {
        let mut pair = connected().await;
        let (opened, inbound) = open_pair(&mut pair, kind).await;
        assert_eq!((opened.kind(), inbound.kind()), (kind, kind));
    }
}

#[tokio::test]
async fn the_negotiated_stream_carries_the_bytes_of_the_client_untouched() {
    let mut pair = connected().await;
    let (mut opened, mut inbound) = open_pair(&mut pair, NotifyKind::Mailbox).await;
    opened.stream_mut().write_all(&[0xab; 96]).await.unwrap();
    opened.stream_mut().flush().await.unwrap();
    let mut received = [0_u8; 96];
    pair.drive(inbound.stream_mut().read_exact(&mut received))
        .await
        .unwrap();
    assert_eq!(received, [0xab; 96]);
}

#[tokio::test]
async fn a_second_stream_on_a_connection_is_dropped_before_a_byte_is_read() {
    let mut pair = connected().await;
    let (opened, mut first) = open_pair(&mut pair, NotifyKind::Mailbox).await;
    // The client gives its own place back and keeps the stream, so that the
    // client asks for a second stream and only the node's count refuses it.
    let mut client_first = opened.into_stream_freeing_the_place();
    pair.client_opens(NotifyKind::Intro);
    pair.run_until(|pair| pair.client_has_opened() && pair.node.log.has_second_stream())
        .await;
    let Some(NotifyEvent::SecondStream {
        peer,
        connection_id,
        remote_addr,
        kind,
    }) = pair
        .node
        .log
        .events
        .iter()
        .find(|event| matches!(event, NotifyEvent::SecondStream { .. }))
    else {
        panic!("no second stream event");
    };
    assert_eq!(*kind, NotifyKind::Intro);
    assert_eq!(*peer, pair.node.log.peer());
    assert_eq!(*connection_id, pair.node.log.connection());
    assert_eq!(Some(remote_addr), pair.node.log.remote_addr.as_ref());
    assert!(
        !pair.node_has_inbound(),
        "the second stream was handed to the owner"
    );
    let mut second = pair
        .client
        .log
        .take_opened()
        .expect("the client's second stream");
    let mut byte = [0_u8; 1];
    let read = pair.drive(second.stream_mut().read(&mut byte)).await;
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "the node left the second stream open: {read:?}"
    );
    // The first stream is untouched.
    client_first.write_all(b"x").await.unwrap();
    client_first.flush().await.unwrap();
    pair.drive(first.stream_mut().read_exact(&mut byte))
        .await
        .unwrap();
    assert_eq!(&byte, b"x");
}

#[tokio::test]
async fn the_place_stays_taken_while_the_stream_lives_and_is_free_when_it_is_dropped() {
    let mut pair = connected().await;
    let (opened, inbound) = open_pair(&mut pair, NotifyKind::Mailbox).await;
    // The client lets go of its end, so that only the node's count is left;
    // the node's stream is alive, so the node's connection is full.
    drop(opened);
    pair.client_opens(NotifyKind::Intro);
    pair.run_until(|pair| pair.client_has_opened() && pair.node.log.has_second_stream())
        .await;
    assert!(!pair.node_has_inbound());
    drop(pair.client.log.take_opened());
    // The stream of the node ends: its place is free again.
    drop(inbound);
    pair.node.log.events.clear();
    pair.client_opens(NotifyKind::Intro);
    pair.run_until(|pair| pair.client_has_opened() && pair.node_has_inbound())
        .await;
    assert!(!pair.node.log.has_second_stream());
}

#[tokio::test]
async fn a_slot_given_back_lets_the_connection_hold_the_next_stream() {
    let mut pair = connected().await;
    let (opened, inbound) = open_pair(&mut pair, NotifyKind::Mailbox).await;
    drop((opened, inbound));
    let (opened, inbound) = open_pair(&mut pair, NotifyKind::Intro).await;
    assert_eq!(
        (opened.kind(), inbound.kind()),
        (NotifyKind::Intro, NotifyKind::Intro)
    );
    assert!(!pair.node.log.has_second_stream());
}

#[tokio::test]
async fn a_client_asks_for_one_stream_per_connection_and_the_node_sees_one() {
    let mut pair = connected().await;
    let (_opened, _inbound) = open_pair(&mut pair, NotifyKind::Mailbox).await;
    pair.client_opens(NotifyKind::Intro);
    pair.run_until(|pair| {
        pair.client
            .log
            .events
            .iter()
            .any(|event| matches!(event, NotifyEvent::OpenFailed { .. }))
    })
    .await;
    let (kind, failure, connection) = pair.client.log.take_open_failure().expect("a failure");
    assert_eq!(
        (kind, failure, connection),
        (
            NotifyKind::Intro,
            OpenFailure::ConnectionFull,
            pair.client.log.connection()
        )
    );
    pair.run_for(Duration::from_millis(300)).await;
    assert!(!pair.node_has_inbound());
    assert!(!pair.node.log.has_second_stream());
}

#[tokio::test]
async fn a_node_that_serves_no_notify_protocol_is_unsupported_and_frees_the_place() {
    let mut pair = Pair::connect(NotifyRole::Client, Duration::from_secs(30)).await;
    for _ in 0..2 {
        pair.client_opens(NotifyKind::Mailbox);
        pair.run_until(|pair| {
            pair.client
                .log
                .events
                .iter()
                .any(|event| matches!(event, NotifyEvent::OpenFailed { .. }))
        })
        .await;
        let (kind, failure, _) = pair.client.log.take_open_failure().expect("a failure");
        assert_eq!(
            (kind, failure),
            (NotifyKind::Mailbox, OpenFailure::Unsupported)
        );
    }
    assert!(!pair.node_has_inbound());
}

#[tokio::test]
async fn a_held_stream_keeps_its_connection_open_and_its_end_lets_it_idle() {
    let mut pair = Pair::connect(NotifyRole::Node, IDLE).await;
    let (opened, inbound) = open_pair(&mut pair, NotifyKind::Mailbox).await;
    pair.run_for(IDLE * 4).await;
    assert!(!pair.node.log.closed && !pair.client.log.closed);
    drop((opened, inbound));
    pair.run_until(|pair| pair.node.log.closed && pair.client.log.closed)
        .await;
}

#[tokio::test]
async fn a_connection_without_a_stream_is_closed_after_the_idle_time() {
    let mut pair = Pair::connect(NotifyRole::Node, IDLE).await;
    pair.run_until(|pair| pair.node.log.closed && pair.client.log.closed)
        .await;
}
