// SPDX-License-Identifier: AGPL-3.0-only
//! [`DropSummary::send_answer`], the one sender of answers of the node, against
//! two real swarms over loopback TCP: an answer to a requester that is still
//! there is not counted, and an answer to a requester that closed its
//! connection before the answer was ready is counted once and writes no line of
//! its own. The send failing is a thing only a real swarm can produce: a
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

/// A server that holds one request it has not answered yet, and the means to
/// make its requester go away.
struct Held {
    server: Peer,
    channel: ResponseChannel<()>,
    requester_goes_away: oneshot::Sender<()>,
}

/// A client sends one request to a server, which receives it and keeps its
/// channel. The client runs in a task that ends when told to, which closes its
/// connection.
async fn request_held_by_a_server() -> Held {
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
                        client.behaviour_mut().send_request(&server_id, ());
                        sent = true;
                    }
                }
            }
        }
    });
    let channel = tokio::time::timeout(WAIT, async {
        loop {
            if let SwarmEvent::Behaviour(request_response::Event::Message {
                message: Message::Request { channel, .. },
                ..
            }) = server.select_next_some().await
            {
                return channel;
            }
        }
    })
    .await
    .unwrap();
    Held {
        server,
        channel,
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

#[tokio::test]
async fn an_answer_to_a_requester_that_is_still_there_is_not_counted() {
    let Held {
        mut server,
        channel,
        requester_goes_away: _stay,
    } = request_held_by_a_server().await;
    let mut summary = DropSummary::new();
    let (during, summary_line) = written(&mut summary, |summary| {
        summary.send_answer(Protocol::MailboxV1, server.behaviour_mut(), channel, ());
    });
    assert_eq!(during, "");
    assert_eq!(summary_line, "");
}

#[tokio::test]
async fn an_answer_to_a_requester_that_went_away_is_counted_and_writes_no_line_of_its_own() {
    let Held {
        mut server,
        channel,
        requester_goes_away,
    } = request_held_by_a_server().await;
    requester_goes_away.send(()).unwrap();
    until_the_connection_closes(&mut server).await;
    let mut summary = DropSummary::new();
    let (during, summary_line) = written(&mut summary, |summary| {
        summary.send_answer(Protocol::Directory, server.behaviour_mut(), channel, ());
    });
    assert_eq!(during, "", "the failed send wrote a line of its own");
    assert_eq!(summary_line.lines().count(), 1, "{summary_line}");
    assert!(summary_line.contains("directory/0"), "{summary_line}");
    assert!(
        summary_line.contains("responses_not_sent=1"),
        "{summary_line}"
    );
    assert!(summary_line.contains(" WARN "), "{summary_line}");
}
