// SPDX-License-Identifier: AGPL-3.0-only
//! A client of the notify streams (ADR 0036) for the tests of the node: it
//! opens a stream on a connection of a [`TestClient`], reads the nonce, writes
//! the subscribe bytes a test gives it and then reads the status and the frames
//! one byte at a time, answering as an honest client does or not at all.
//!
//! A stream moves bytes only while its swarm is polled, so every read and write
//! here runs inside [`TestClient::drive`].
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{future::Future, time::Duration};

use libp2p::{
    PeerId,
    futures::{AsyncReadExt as _, AsyncWriteExt as _, StreamExt as _},
    swarm::SwarmEvent,
};
use pigeon_crypto::clock::Clock as _;
use pigeon_net::notify::{NotifyEvent, NotifyStream, OpenFailure};
use pigeon_node::node::BehaviourEvent;
use pigeon_proto::{
    challenge::{CHALLENGE_NONCE_BYTES, ChallengeNonce},
    mailbox_v1::{
        Request, Response,
        notify::{ClientExchange, NodeFrame, NotifyKind, SubscribeStatus},
    },
};

use super::{
    TestClient, WAIT,
    intro_node::{IntroNode, ServedIntro},
    mailbox_owner::{Owner, register_request},
    records::{Account, Device},
};

/// What one wait for a byte of the node ended with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// A byte arrived.
    Byte(u8),
    /// The node ended its half or reset the stream.
    End,
    /// Nothing arrived within the wait.
    Nothing,
}

impl TestClient {
    /// Runs `work` while this client's swarm is polled, and returns its result.
    pub async fn drive<T>(&mut self, work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        loop {
            tokio::select! {
                output = &mut work => return output,
                _ = self.swarm.select_next_some() => {}
            }
        }
    }

    /// Whether the connection to `node` is still open, after the swarm had its
    /// say for `settle`.
    pub async fn stays_connected(&mut self, node: PeerId, settle: Duration) -> bool {
        self.drive(tokio::time::sleep(settle)).await;
        self.swarm.is_connected(&node)
    }

    /// Opens a stream of `kind` on the connection to `node`.
    pub async fn open_notify(
        &mut self,
        node: PeerId,
        kind: NotifyKind,
    ) -> Result<NotifyStream, OpenFailure> {
        let connection = *self
            .connections
            .get(&node)
            .expect("the client is not connected to this node");
        self.swarm
            .behaviour_mut()
            .notify
            .open_stream(node, connection, kind);
        tokio::time::timeout(WAIT, async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(BehaviourEvent::Notify(NotifyEvent::Opened(stream))) => {
                        return Ok(stream);
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Notify(NotifyEvent::OpenFailed {
                        failure,
                        ..
                    })) => return Err(failure),
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out opening a notify stream")
    }

    /// Opens a stream, reads its nonce and writes the subscribe bytes that
    /// `subscribe` makes of the node peer id and the nonce.
    pub async fn subscribe(
        &mut self,
        node: PeerId,
        kind: NotifyKind,
        subscribe: impl FnOnce(&PeerId, &ChallengeNonce) -> Vec<u8>,
    ) -> Subscription {
        let mut subscription = self.open_unsubscribed(node, kind).await;
        let nonce = subscription.nonce(self).await;
        let node = self.authenticated_peer(node);
        let bytes = subscribe(&node, &nonce);
        subscription.send(self, &bytes).await;
        subscription
    }

    /// Opens a stream and reads its nonce; the subscribe is for the caller to
    /// write, in parts or late.
    pub async fn open_unsubscribed(&mut self, node: PeerId, kind: NotifyKind) -> Subscription {
        let stream = self.open_notify(node, kind).await.unwrap();
        Subscription {
            stream,
            exchange: ClientExchange::new(),
        }
    }
}

/// One notify stream as the client sees it.
pub struct Subscription {
    stream: NotifyStream,
    exchange: ClientExchange,
}

impl Subscription {
    /// The nonce the node wrote first.
    pub async fn nonce(&mut self, client: &mut TestClient) -> ChallengeNonce {
        let mut bytes = [0; CHALLENGE_NONCE_BYTES];
        let stream = self.stream.stream_mut();
        client
            .drive(async { tokio::time::timeout(WAIT, stream.read_exact(&mut bytes)).await })
            .await
            .expect("timed out reading the nonce")
            .expect("the node wrote no nonce");
        ChallengeNonce::new(bytes)
    }

    /// Writes `bytes` and flushes them. `false` when the write failed because
    /// the stream is gone.
    pub async fn send(&mut self, client: &mut TestClient, bytes: &[u8]) -> bool {
        let stream = self.stream.stream_mut();
        client
            .drive(async {
                stream.write_all(bytes).await?;
                stream.flush().await
            })
            .await
            .is_ok()
    }

    /// The next byte of the node, within `within`.
    pub async fn read(&mut self, client: &mut TestClient, within: Duration) -> Read {
        let stream = self.stream.stream_mut();
        client
            .drive(async {
                let mut byte = [0; 1];
                match tokio::time::timeout(within, stream.read(&mut byte)).await {
                    Err(_) => Read::Nothing,
                    Ok(Ok(1)) => Read::Byte(byte[0]),
                    Ok(Ok(_) | Err(_)) => Read::End,
                }
            })
            .await
    }

    /// The status byte, as the protocol reads it. `None` when the stream ended
    /// or sent no byte within `WAIT`, or the byte is no status.
    pub async fn status(&mut self, client: &mut TestClient) -> Option<SubscribeStatus> {
        match self.read(client, WAIT).await {
            Read::Byte(byte) => self.exchange.read_status(byte).ok(),
            Read::End | Read::Nothing => None,
        }
    }

    /// The next frame of the node within `within`: `Ok(Some)` for a frame,
    /// `Ok(None)` when nothing came, `Err(())` when the stream ended.
    pub async fn frame(
        &mut self,
        client: &mut TestClient,
        within: Duration,
    ) -> Result<Option<NodeFrame>, ()> {
        match self.read(client, within).await {
            Read::Byte(byte) => self.exchange.read_frame(byte).map(Some).map_err(|_| ()),
            Read::Nothing => Ok(None),
            Read::End => Err(()),
        }
    }

    /// Answers the frame read last with its one byte.
    pub async fn answer(&mut self, client: &mut TestClient) -> bool {
        let byte = self.exchange.write_alive().expect("no frame to answer");
        self.send(client, &[byte]).await
    }

    /// Whether the node ended the stream within `within` (a byte it still sends
    /// is read and ignored).
    pub async fn ended_within(&mut self, client: &mut TestClient, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.read(client, left).await {
                Read::End => return true,
                Read::Nothing => return false,
                Read::Byte(_) => {}
            }
        }
    }
}

/// Flags of a node that admits mailboxes, as the notify tests need them.
const MAILBOX_FLAGS: [&str; 4] = ["--mailbox-admission", "open", "--max-mailboxes", "8"];

/// A node wired by the production function that serves both notify protocols,
/// with `extra` flags after the ones that admit mailboxes and identities.
pub async fn serve_notify(extra: &[&str]) -> ServedIntro {
    let mut flags = MAILBOX_FLAGS.to_vec();
    flags.extend_from_slice(extra);
    IntroNode::new(&flags).serve().await
}

/// A client connected to `served`, with the peer id of the node.
pub async fn connected(served: &ServedIntro) -> (TestClient, PeerId) {
    let mut client = TestClient::new();
    let node = client.connect(&served.addr).await;
    (client, node)
}

/// Registers a new mailbox over `client` and returns its owner.
pub async fn registered(client: &mut TestClient, node: PeerId) -> Owner {
    let owner = Owner::new();
    assert_eq!(
        client
            .request_v1(node, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    owner
}

/// The mailbox stream of `owner` over `client`, with its subscribe written.
pub async fn mailbox_stream(client: &mut TestClient, node: PeerId, owner: &Owner) -> Subscription {
    client
        .subscribe(node, NotifyKind::Mailbox, |peer, nonce| {
            owner.notify_subscribe(peer, nonce)
        })
        .await
}

/// The mailbox stream of `owner`, which the node accepted and whose status the
/// client answered (the status counts as the first frame, ADR 0036 rule 4).
pub async fn accepted_mailbox_stream(
    client: &mut TestClient,
    node: PeerId,
    owner: &Owner,
) -> Subscription {
    let mut stream = mailbox_stream(client, node, owner).await;
    assert_eq!(stream.status(client).await, Some(SubscribeStatus::Accepted));
    assert!(stream.answer(client).await);
    stream
}

/// The intro stream of device `device_id` of `account`, signed by `device`,
/// with its subscribe written.
pub async fn intro_stream(
    client: &mut TestClient,
    node: PeerId,
    account: &Account,
    device: &Device,
    device_id: u8,
) -> Subscription {
    client
        .subscribe(node, NotifyKind::Intro, |peer, nonce| {
            account.intro_notify_subscribe(device, device_id, peer, nonce)
        })
        .await
}

/// The node's time in milliseconds, for a write proof.
pub fn now_ms(served: &ServedIntro) -> u64 {
    u64::try_from(
        served
            .node
            .clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A blob that no other blob of the test equals: `n` in every byte.
pub fn blob(n: u8) -> Vec<u8> {
    vec![n; 64]
}

/// The `Put` request of `blob` into the mailbox of `owner`.
pub fn put_request_of(served: &ServedIntro, owner: &Owner, blob: &[u8]) -> Request {
    Request::Put(owner.put(blob, now_ms(served)))
}

/// Writes `blob` into the mailbox of `owner` over `writer`.
pub async fn put(
    served: &ServedIntro,
    writer: &mut TestClient,
    node: PeerId,
    owner: &Owner,
    blob: &[u8],
) {
    assert_eq!(
        writer
            .request_v1(node, put_request_of(served, owner, blob))
            .await
            .unwrap(),
        Response::Put
    );
}
