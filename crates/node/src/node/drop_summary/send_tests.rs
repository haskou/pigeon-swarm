// SPDX-License-Identifier: AGPL-3.0-only
//! [`DropSummary::send_answer`], the one sender of answers of the node, against
//! two real swarms over loopback TCP: an answer to a requester that closed its
//! connection is counted under its own protocol, in the line of that protocol,
//! and writes no line of its own. The counting rule itself is tested in
//! `pigeon-net`. A failing send is only producible by a real swarm: a
//! `ResponseChannel` cannot be built outside the library.

use std::{io, time::Duration};

use libp2p::{
    StreamProtocol, Swarm, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    noise,
    request_response::{self, Message, ProtocolSupport, ResponseChannel},
    swarm::SwarmEvent,
    tcp, yamux,
};
use tokio::sync::oneshot;

use super::*;
use crate::logging::{subscriber, test_support::Capture};

/// How long a test waits for the swarms; loopback answers in milliseconds.
const WAIT: Duration = Duration::from_secs(10);

/// A request and a response that carry one byte each, so a stream is opened,
/// read to its end and answered.
#[derive(Clone, Default)]
struct OneByte;

impl request_response::Codec for OneByte {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = ();

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<()>
    where
        T: AsyncRead + Unpin + Send,
    {
        io.take(16).read_to_end(&mut Vec::new()).await.map(|_| ())
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<()>
    where
        T: AsyncRead + Unpin + Send,
    {
        io.take(16).read_to_end(&mut Vec::new()).await.map(|_| ())
    }

    async fn write_request<T>(&mut self, _: &StreamProtocol, io: &mut T, (): ()) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(b"?").await
    }

    async fn write_response<T>(&mut self, _: &StreamProtocol, io: &mut T, (): ()) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(b"!").await
    }
}

type Peer = Swarm<request_response::Behaviour<OneByte>>;

fn peer() -> Peer {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| {
            request_response::Behaviour::new(
                [(StreamProtocol::new("/test/answer/1"), ProtocolSupport::Full)],
                request_response::Config::default(),
            )
        })
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(30)))
        .build()
}

/// A server that holds the requests it has not answered yet, and the means to
/// make its requester go away.
struct Held {
    server: Peer,
    channels: Vec<ResponseChannel<()>>,
    requester_goes_away: oneshot::Sender<()>,
}

/// A client sends `requests` requests to a server, which receives them and
/// keeps their channels. The client runs in a task that ends when told to,
/// which closes its connection.
async fn requests_held_by_a_server(requests: usize) -> Held {
    let mut server = peer();
    server
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = tokio::time::timeout(WAIT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                return address;
            }
        }
    })
    .await
    .unwrap();
    let server_id = *server.local_peer_id();
    let mut client = peer();
    client.dial(address).unwrap();
    let (requester_goes_away, told_to_go) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut told_to_go = told_to_go;
        let mut sent = false;
        loop {
            tokio::select! {
                _ = &mut told_to_go => return,
                event = client.select_next_some() => {
                    if matches!(event, SwarmEvent::ConnectionEstablished { .. }) && !sent {
                        for _ in 0..requests {
                            client.behaviour_mut().send_request(&server_id, ());
                        }
                        sent = true;
                    }
                }
            }
        }
    });
    let channels = tokio::time::timeout(WAIT, async {
        let mut channels = Vec::new();
        while channels.len() < requests {
            if let SwarmEvent::Behaviour(request_response::Event::Message {
                message: Message::Request { channel, .. },
                ..
            }) = server.select_next_some().await
            {
                channels.push(channel);
            }
        }
        channels
    })
    .await
    .unwrap();
    Held {
        server,
        channels,
        requester_goes_away,
    }
}

/// Waits until the server sees its connection to the requester closed.
async fn until_the_connection_closes(server: &mut Peer) {
    tokio::time::timeout(WAIT, async {
        loop {
            if matches!(
                server.select_next_some().await,
                SwarmEvent::ConnectionClosed { .. }
            ) {
                return;
            }
        }
    })
    .await
    .unwrap();
}

/// What `work` writes at every level, and what the flush of `summary` writes.
fn written(summary: &mut DropSummary, work: impl FnOnce(&mut DropSummary)) -> (String, String) {
    let capture = Capture::default();
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("trace")), || {
        work(summary);
    });
    let during = capture.text();
    let flushed = Capture::default();
    tracing::subscriber::with_default(subscriber(flushed.clone(), Some("info")), || {
        summary.flush();
    });
    (during, flushed.text())
}

/// What the flush of `summary` writes, with no line written before it.
fn flushed_after(summary: &mut DropSummary, work: impl FnOnce(&mut DropSummary)) -> String {
    let (during, flushed) = written(summary, work);
    assert_eq!(during, "", "an answer wrote a line of its own");
    flushed
}

#[tokio::test]
async fn each_protocol_counts_its_own_answers_and_shares_its_line_with_its_drops() {
    let Held {
        mut server,
        channels,
        requester_goes_away,
    } = requests_held_by_a_server(5).await;
    requester_goes_away.send(()).unwrap();
    until_the_connection_closes(&mut server).await;
    let mut summary = DropSummary::new();
    let output = flushed_after(&mut summary, |summary| {
        for _ in 0..3 {
            summary.over_rate(Protocol::MailboxV1);
        }
        for channel in channels {
            summary.send_answer(Protocol::MailboxV1, server.behaviour_mut(), channel, ());
        }
        for _ in 0..7 {
            summary.over_rate(Protocol::Directory);
        }
    });
    let mailbox: Vec<&str> = output.lines().filter(|l| l.contains("mailbox/1")).collect();
    let directory: Vec<&str> = output
        .lines()
        .filter(|l| l.contains("directory/0"))
        .collect();
    assert_eq!(output.lines().count(), 2, "{output}");
    assert!(output.contains(" WARN "), "{output}");
    assert_eq!(mailbox.len(), 1, "{output}");
    assert!(mailbox[0].contains("dropped_over_rate=3"), "{output}");
    assert!(mailbox[0].contains("responses_not_sent=5"), "{output}");
    assert_eq!(directory.len(), 1, "{output}");
    assert!(directory[0].contains("dropped_over_rate=7"), "{output}");
    assert!(directory[0].contains("responses_not_sent=0"), "{output}");
}
