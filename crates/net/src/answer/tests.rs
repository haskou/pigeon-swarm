// SPDX-License-Identifier: AGPL-3.0-only
//! [`CountingSender`] against two real swarms over loopback TCP. A failed send
//! is a thing only a real swarm can produce: a `ResponseChannel` cannot be
//! built outside the library.

use std::{io, time::Duration};

use libp2p::{
    StreamProtocol, Swarm, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    noise,
    request_response::{self, Message, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use tokio::sync::oneshot;

use super::*;

/// How long a test waits for the swarms; loopback answers in milliseconds.
const WAIT: Duration = Duration::from_secs(10);

/// The requests a client opens in one test.
const REQUESTS: usize = 3;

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
/// make their requester go away.
struct Held {
    server: Peer,
    channels: Vec<ResponseChannel<()>>,
    requester_goes_away: oneshot::Sender<()>,
}

/// A client sends [`REQUESTS`] requests to a server, which receives them and
/// keeps their channels. The client runs in a task that ends when told to,
/// which closes its connection.
async fn requests_held_by_a_server() -> Held {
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
                        for _ in 0..REQUESTS {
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
        while channels.len() < REQUESTS {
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

/// Waits until the server sees its connection to the requester closed: from
/// then on every answer fails to send.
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

/// The check every answer must pass: the answers the swarm could not send are
/// the answers the sender counted.
fn assert_every_failed_answer_counted(failed: usize, counted: u64) {
    assert_eq!(
        u64::try_from(failed).unwrap(),
        counted,
        "answers that failed to send, and answers counted"
    );
}

#[tokio::test]
async fn an_answer_to_a_requester_that_is_still_there_is_not_counted() {
    let Held {
        mut server,
        channels,
        requester_goes_away: _stay,
    } = requests_held_by_a_server().await;
    let mut sender = CountingSender::new();
    for channel in channels {
        sender.send(server.behaviour_mut(), channel, ());
    }
    assert_eq!(sender.take_not_sent(), 0);
}

#[tokio::test]
async fn every_answer_to_a_requester_that_went_away_is_counted() {
    let Held {
        mut server,
        channels,
        requester_goes_away,
    } = requests_held_by_a_server().await;
    requester_goes_away.send(()).unwrap();
    until_the_connection_closes(&mut server).await;
    let mut sender = CountingSender::new();
    let failed = channels.len();
    for channel in channels {
        sender.send(server.behaviour_mut(), channel, ());
    }
    assert_every_failed_answer_counted(failed, sender.take_not_sent());
}

/// A planted send that does not go through the sender: the check above must
/// fail on it, so it would catch a send path that skips the count.
#[tokio::test]
#[should_panic(expected = "answers that failed to send, and answers counted")]
async fn an_answer_sent_around_the_sender_fails_the_check() {
    let Held {
        mut server,
        channels,
        requester_goes_away,
    } = requests_held_by_a_server().await;
    requester_goes_away.send(()).unwrap();
    until_the_connection_closes(&mut server).await;
    let mut sender = CountingSender::new();
    let mut failed = 0;
    for channel in channels {
        if server.behaviour_mut().send_response(channel, ()).is_err() {
            failed += 1;
        }
    }
    assert_every_failed_answer_counted(failed, sender.take_not_sent());
}

#[test]
fn a_count_starts_again_from_zero_after_it_is_taken() {
    let mut sender = CountingSender::new();
    sender.count(&Err::<(), ()>(()));
    sender.count(&Ok::<(), ()>(()));
    sender.count(&Err::<(), ()>(()));
    assert_eq!(sender.take_not_sent(), 2);
    assert_eq!(sender.take_not_sent(), 0);
}

#[test]
fn the_count_stops_at_its_maximum_instead_of_wrapping() {
    let mut sender = CountingSender { not_sent: u64::MAX };
    sender.count(&Err::<(), ()>(()));
    assert_eq!(sender.take_not_sent(), u64::MAX);
}
