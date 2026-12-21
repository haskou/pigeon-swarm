// SPDX-License-Identifier: AGPL-3.0-only
//! A peer that a node dials and that answers the proof exchange as a script
//! says: the node under test is the dialer, so this is the one that can answer
//! with nothing, with a short or a wrong proof, or open a client stream of its
//! own on the connection the node opened. The peer speaks multistream-select
//! by hand over Noise and `yamux` on TCP.

use std::{future::poll_fn, io, pin::Pin, task::Poll, time::Duration};

use libp2p::{
    Multiaddr, Transport as _,
    core::{
        muxing::{StreamMuxerBox, StreamMuxerExt as _, SubstreamBox},
        transport::{ListenerId, TransportEvent},
        upgrade::Version,
    },
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
    identity::Keypair,
    noise, tcp, yamux,
};
use tokio::sync::watch;

use super::{WAIT, proof_peer::PROOF_PROTOCOL, raw_streams::line};

const MAILBOX: &str = "/pigeon/mailbox/1";
/// The longest multistream-select line the peer reads: the names it is sent
/// are short, so a longer line is a stream that is not one.
const MAX_LINE: usize = 64;
/// The most bytes of a request the peer keeps.
const MAX_REQUEST: usize = 64;

/// What the peer does when the node opens the proof stream towards it.
#[derive(Debug, Clone)]
pub enum ScriptedAnswer {
    /// Agrees on the protocol, reads the request and ends its stream with no
    /// byte.
    Nothing,
    /// Agrees on the protocol, reads the request, writes these bytes and ends
    /// its stream.
    Bytes(Vec<u8>),
    /// Never answers the node's stream; opens a mailbox stream towards the node
    /// instead.
    OpenMailboxInstead,
}

/// A listening peer with a script.
pub struct ScriptedPeer {
    address: Multiaddr,
    request: watch::Receiver<Option<Vec<u8>>>,
    closed: watch::Receiver<bool>,
    refused: watch::Receiver<bool>,
}

impl ScriptedPeer {
    /// Listens on loopback TCP with `key` and runs `answer` on the first
    /// connection.
    pub async fn listen(key: &Keypair, answer: ScriptedAnswer) -> Self {
        let mut transport = tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(Version::V1Lazy)
            .authenticate(noise::Config::new(key).unwrap())
            .multiplex(yamux::Config::default())
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed();
        transport
            .listen_on(ListenerId::next(), "/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let (request_sender, request) = watch::channel(None);
        let (closed_sender, closed) = watch::channel(false);
        let (refused_sender, refused) = watch::channel(false);
        let (address_sender, address) = tokio::sync::oneshot::channel();
        let local = key.public().to_peer_id();
        tokio::spawn(async move {
            let mut address_sender = Some(address_sender);
            let muxer = loop {
                let event = poll_fn(|cx| Pin::new(&mut transport).poll(cx)).await;
                match event {
                    TransportEvent::NewAddress { listen_addr, .. } => {
                        if let Some(sender) = address_sender.take() {
                            let _ = sender.send(listen_addr.with_p2p(local).unwrap());
                        }
                    }
                    TransportEvent::Incoming { upgrade, .. } => {
                        if let Ok((_peer, muxer)) = upgrade.await {
                            break muxer;
                        }
                    }
                    _ => {}
                }
            };
            drive(muxer, answer, request_sender, refused_sender).await;
            let _ = closed_sender.send(true);
        });
        let address = tokio::time::timeout(WAIT, address)
            .await
            .expect("the peer did not start listening")
            .unwrap();
        Self {
            address,
            request,
            closed,
            refused,
        }
    }

    /// The address a node is told to dial, with the peer id of the key.
    pub fn dial_address(&self) -> &Multiaddr {
        &self.address
    }

    /// What the node sent on its first stream after the protocol agreement,
    /// waiting at most `within` for it. Empty when nothing arrived.
    pub async fn first_request(&self, within: Duration) -> Vec<u8> {
        let mut request = self.request.clone();
        match tokio::time::timeout(within, request.wait_for(Option::is_some)).await {
            Ok(Ok(bytes)) => bytes.clone().unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// Whether the connection is closed, waiting at most `within` for it.
    pub async fn closed_within(&self, within: Duration) -> bool {
        let mut closed = self.closed.clone();
        tokio::time::timeout(within, closed.wait_for(|closed| *closed))
            .await
            .is_ok()
    }

    /// Whether the node refused the mailbox stream that
    /// [`ScriptedAnswer::OpenMailboxInstead`] opened, waiting at most `within`.
    pub async fn mailbox_stream_refused(&self, within: Duration) -> bool {
        let mut refused = self.refused.clone();
        tokio::time::timeout(within, refused.wait_for(|refused| *refused))
            .await
            .is_ok()
    }
}

/// Runs the connection: serves the inbound streams per `answer` and, for
/// [`ScriptedAnswer::OpenMailboxInstead`], opens the mailbox stream once.
async fn drive(
    mut muxer: StreamMuxerBox,
    answer: ScriptedAnswer,
    request: watch::Sender<Option<Vec<u8>>>,
    refused: watch::Sender<bool>,
) {
    let mut open_mailbox = matches!(answer, ScriptedAnswer::OpenMailboxInstead);
    let mut request = Some(request);
    let mut refused = Some(refused);
    poll_fn(|cx| {
        loop {
            let mut progressed = false;
            if open_mailbox && let Poll::Ready(Ok(stream)) = muxer.poll_outbound_unpin(cx) {
                open_mailbox = false;
                progressed = true;
                if let Some(sender) = refused.take() {
                    tokio::spawn(async move {
                        let outcome = propose_mailbox(stream).await;
                        let _ = sender.send(outcome.unwrap_or(false));
                    });
                }
            }
            match muxer.poll_inbound_unpin(cx) {
                Poll::Ready(Ok(stream)) => {
                    progressed = true;
                    let answer = answer.clone();
                    let sender = request.take();
                    tokio::spawn(async move {
                        let _ = serve(stream, &answer, sender).await;
                    });
                }
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
            match muxer.poll_unpin(cx) {
                Poll::Ready(Ok(_)) => progressed = true,
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await;
}

/// One line of multistream-select as the listener reads it.
async fn read_line(stream: &mut SubstreamBox) -> io::Result<Vec<u8>> {
    let mut length = [0_u8; 1];
    stream.read_exact(&mut length).await?;
    let length = usize::from(length[0]);
    if length == 0 || length > MAX_LINE {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut text = vec![0_u8; length];
    stream.read_exact(&mut text).await?;
    Ok(text)
}

/// The listener side of the proof stream: agrees on the proof protocol, reads
/// the request to its end, records it and answers as `answer` says.
async fn serve(
    mut stream: SubstreamBox,
    answer: &ScriptedAnswer,
    request: Option<watch::Sender<Option<Vec<u8>>>>,
) -> io::Result<()> {
    if matches!(answer, ScriptedAnswer::OpenMailboxInstead) {
        return std::future::pending().await;
    }
    if read_line(&mut stream).await? != line("/multistream/1.0.0")[1..] {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    stream.write_all(&line("/multistream/1.0.0")).await?;
    let proposed = read_line(&mut stream).await?;
    if proposed != line(PROOF_PROTOCOL)[1..] {
        stream.write_all(b"\x03na\n").await?;
        return std::future::pending().await;
    }
    stream.write_all(&line(PROOF_PROTOCOL)).await?;
    stream.flush().await?;
    let mut bytes = Vec::new();
    (&mut stream)
        .take(MAX_REQUEST as u64)
        .read_to_end(&mut bytes)
        .await?;
    if let Some(sender) = request {
        let _ = sender.send(Some(bytes));
    }
    if let ScriptedAnswer::Bytes(reply) = answer {
        stream.write_all(reply).await?;
    }
    stream.close().await
}

/// Proposes the mailbox protocol on a stream towards the node and reports
/// whether the node refused it (`na`).
async fn propose_mailbox(mut stream: SubstreamBox) -> io::Result<bool> {
    let mut sent = line("/multistream/1.0.0");
    sent.extend(line(MAILBOX));
    stream.write_all(&sent).await?;
    stream.flush().await?;
    let header = line("/multistream/1.0.0");
    let mut said = vec![0_u8; header.len()];
    stream.read_exact(&mut said).await?;
    let mut next = [0_u8; 4];
    stream.read_exact(&mut next).await?;
    Ok(said == header && next == *b"\x03na\n")
}
