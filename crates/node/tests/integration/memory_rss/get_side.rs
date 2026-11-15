// SPDX-License-Identifier: AGPL-3.0-only
//! The `Get` side of the memory bound (ADR 0021 section 2.14): signed `Get`
//! streams whose answers are never read, held to the response reserve.

use super::{STREAMS_PER_CONNECTION, peak_resident_bytes};
use crate::common::{
    NodeProcess, TestClient, WAIT,
    mailbox_owner::{Owner, register_request},
    peer_of, unix_ms,
};

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use libp2p::{
    StreamProtocol, SwarmBuilder,
    futures::{
        AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _,
        future::join_all,
    },
    noise,
    request_response::{self, Message, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use pigeon_net::mailbox_v1::protocol;
use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::mailbox_v1::{
    ChallengeRequest, Request, Response,
    limits::{MAX_BLOB_BYTES, MAX_GET_RESPONSE_BLOB_BYTES, MAX_RESPONSE_BYTES},
};

/// Clients that hold `Get` answers on one address, each on a connection of its
/// own with `STREAMS_PER_CONNECTION` streams.
const HOLDERS: usize = 7;
/// `--mailbox-response-budget-mib` of the `Get` test: the share of one source
/// prefix is an eighth of it, 128 MiB, which holds 127 largest answers; the
/// holders reserve `HOLDERS x STREAMS_PER_CONNECTION` = 112 of them.
const GET_TEST_RESPONSE_BUDGET_MIB: &str = "1024";
/// The most the growth of the peak may be per reserved byte, as a fraction: 3/2.
/// An answer is held once, as its encoded bytes, which are the reserve; the rest
/// is the allocator and the transient copy of an encode in progress. A factor of
/// 2 or more would mean the answer is held twice, so the limit sits strictly
/// between 1 and 2. The figure is printed, and the ADR records it.
const MOST_GROWTH_NUMERATOR: usize = 3;
const MOST_GROWTH_DENOMINATOR: usize = 2;

/// A client codec that sends raw encoded requests and, once `holding` is set,
/// never reads the answer to the ones it sends after: the stream stays open
/// and the node's write of the answer stalls on the transport window of the
/// stream. Before that it reads the whole (small) answer, so a challenge can be
/// asked and read by the identity that then sends the `Get` it signs.
#[derive(Debug, Clone)]
struct HoldCodec {
    holding: Arc<AtomicBool>,
}

impl request_response::Codec for HoldCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        // Never called: this client only writes requests.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        if self.holding.load(Ordering::Acquire) {
            return std::future::pending().await;
        }
        let mut answer = Vec::new();
        io.take(1024).read_to_end(&mut answer).await?;
        Ok(answer)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&request).await
    }

    fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        _: Vec<u8>,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncWrite + Unpin + Send,
    {
        // Never called: this client only writes requests.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }
}

/// One holder: after `delay` it connects to `node`, asks `STREAMS_PER_CONNECTION`
/// challenges for the mailbox of `owner`, reads their nonces, then sends a
/// signed `Get` for each and never reads the answers. Runs until it is dropped.
/// The delay keeps the holders apart, so the 32 read slots of the node are never
/// taken by one burst of everybody's `Get`.
async fn get_holder(node: libp2p::Multiaddr, owner: &Owner, delay: Duration) -> io::Result<()> {
    tokio::time::sleep(delay).await;
    let holding = Arc::new(AtomicBool::new(false));
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(io::Error::other)?
        .with_behaviour(|_| {
            request_response::Behaviour::with_codec(
                HoldCodec {
                    holding: Arc::clone(&holding),
                },
                [(protocol(), ProtocolSupport::Outbound)],
                request_response::Config::default()
                    .with_max_concurrent_streams(99)
                    .with_request_timeout(Duration::from_secs(300)),
            )
        })
        .map_err(io::Error::other)?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(300)))
        .build();
    let peer = peer_of(&node);
    swarm.dial(node).map_err(io::Error::other)?;
    loop {
        if let SwarmEvent::ConnectionEstablished { peer_id, .. } = swarm.select_next_some().await
            && peer_id == peer
        {
            break;
        }
    }
    let challenge = Request::Challenge(ChallengeRequest::MailboxRead(owner.id()))
        .encode()
        .map_err(io::Error::other)?;
    for _ in 0..STREAMS_PER_CONNECTION {
        swarm.behaviour_mut().send_request(&peer, challenge.clone());
    }
    let mut nonces = Vec::new();
    while nonces.len() < STREAMS_PER_CONNECTION {
        if let SwarmEvent::Behaviour(request_response::Event::Message {
            message: Message::Response { response, .. },
            ..
        }) = swarm.select_next_some().await
            && let Ok(Response::Challenge { nonce }) = Response::decode(&response)
        {
            nonces.push(nonce);
        }
    }
    holding.store(true, Ordering::Release);
    for nonce in nonces {
        let get = owner.get(&peer, nonce).encode().map_err(io::Error::other)?;
        swarm.behaviour_mut().send_request(&peer, get);
    }
    // Keep driving the swarm: the streams only write while it is polled.
    loop {
        swarm.select_next_some().await;
    }
}

#[ignore = "opens 8 connections and holds 112 answers of 1 MiB; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_per_reserved_answer_byte_with_stalled_readers() {
    let dir = private_tempdir().unwrap();
    let node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--allow-new-mailboxes",
            "--max-mailboxes",
            "4",
            "--mailbox-response-budget-mib",
            GET_TEST_RESPONSE_BUDGET_MIB,
            // A holder sends 16 challenges and then 16 `Get`s on one connection:
            // 32 requests, over the default burst of 20 at 10 a second.
            "--request-burst",
            "32",
        ],
    );
    let address = node.listen_addr("/tcp/");

    // A mailbox that holds 1 MiB of blobs, so a `Get` answers with the largest
    // answer: four blobs of the largest size, each different.
    let owner = Owner::new();
    let mut setup = TestClient::new();
    let peer = setup.connect(&address).await;
    assert_eq!(
        setup
            .request_v1(peer, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    for fill in 1..=u8::try_from(MAX_GET_RESPONSE_BLOB_BYTES / MAX_BLOB_BYTES).unwrap() {
        let put = owner.put(&vec![fill; MAX_BLOB_BYTES], unix_ms());
        assert_eq!(
            setup.request_v1(peer, Request::Put(put)).await.unwrap(),
            Response::Put,
            "the mailbox must hold 1 MiB of blobs for the answers to be the largest"
        );
    }
    let before = peak_resident_bytes(node.pid());

    let reserved = HOLDERS * STREAMS_PER_CONNECTION * MAX_RESPONSE_BYTES;
    let holders = join_all((0..HOLDERS).map(|index| {
        get_holder(
            address.clone(),
            &owner,
            Duration::from_secs(2 * u64::try_from(index).unwrap()),
        )
    }));
    let measure = async {
        // The last holder starts after 2 x (HOLDERS - 1) s; let its streams open
        // and the node build and encode every answer.
        tokio::time::sleep(Duration::from_secs(2 * u64::try_from(HOLDERS).unwrap()) + WAIT / 2)
            .await;
        peak_resident_bytes(node.pid())
    };
    let peak = tokio::select! {
        results = holders => panic!("a holder ended before the measurement: {results:?}"),
        peak = measure => peak,
    };

    let growth = peak.saturating_sub(before);
    println!(
        "VmHWM of the node: before {before} B, after {peak} B; growth {} MiB for {} MiB of response reserve \
         ({} answers of {MAX_RESPONSE_BYTES} B), {} % of the reserve",
        growth >> 20,
        reserved >> 20,
        HOLDERS * STREAMS_PER_CONNECTION,
        growth * 100 / reserved,
    );
    assert!(
        growth >= reserved / 2,
        "the node grew {growth} B for {reserved} B of response reserve: the stalled Gets did not hold their answers"
    );
    assert!(
        growth * MOST_GROWTH_DENOMINATOR < reserved * MOST_GROWTH_NUMERATOR,
        "the node grew {growth} B for {reserved} B of response reserve: not under {MOST_GROWTH_NUMERATOR}/{MOST_GROWTH_DENOMINATOR} x"
    );
}
