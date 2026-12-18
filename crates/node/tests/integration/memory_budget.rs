// SPDX-License-Identifier: AGPL-3.0-only
//! The byte budgets of `/pigeon/mailbox/1` behind a real in-process node over libp2p (ADR 0021
//! section 2.14): a request that does not fit a budget is answered `INTERNAL` (the SDK returns
//! it to its caller as a transport error and does not send the request again on its own), is
//! refused before its body is read, stores nothing, and gives its place back as soon as the
//! budget is whole. The rules are unit tests (`pigeon_net::mailbox_v1::budget_tests`,
//! `node::mailbox_jobs::tests::budget_tests`); here they meet the network.
//!
//! Streams that hold a budget are streams that never end: the client of `common::stall` writes
//! one byte every 100 ms, so the node has read the first byte, which names the cap of a `Put`,
//! and holds the reserve of the whole request for as long as the stream stays open.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    sync::{Arc, Mutex, PoisonError, mpsc},
    time::{Duration, Instant},
};

use common::{
    TestClient, WAIT,
    mailbox_owner::{Owner, register_request},
    peer_of,
    served::{OPEN, Served, serve_v1, serve_v1_as, serve_v1_reading_through},
    stall::StallCodec,
};
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    noise,
    request_response::{self, OutboundFailure, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use pigeon_crypto::clock::Clock as _;
use pigeon_net::mailbox_v1::protocol;
use pigeon_node::{
    mailbox_v1::replay::MemoryConfirmState,
    store::{MailboxStore, ProvenBlob, PutOutcome, StoreError},
};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{ErrorCode, Request, Response, limits::MAX_BLOB_BYTES},
};
use tokio::sync::{mpsc as async_mpsc, oneshot};

/// The most a test lets a client wait for the answer of a refusal. The node
/// answers a refused request at once; the request timeout is 30 s, and a refusal
/// that took more than this would be one that waited for it.
const REFUSAL_WITHIN: Duration = Duration::from_secs(10);

fn internal() -> Response {
    Response::Error(ErrorCode::Internal)
}

/// A store that holds a `get` until the test lets it go, and says when one is
/// held: a `Get` stopped in the middle of its job, with its answer reserved.
struct GatedStore {
    inner: Arc<dyn MailboxStore>,
    entered: async_mpsc::UnboundedSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl MailboxStore for GatedStore {
    fn put(
        &self,
        mailbox_id: &MailboxId,
        write: &ProvenBlob<'_>,
    ) -> Result<PutOutcome, StoreError> {
        self.inner.put(mailbox_id, write)
    }

    fn get(
        &self,
        mailbox_id: &MailboxId,
        max_blobs: usize,
        max_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let _ = self.entered.send(());
        // Held on the blocking pool until the test sends, or drops the sender.
        let _ = self
            .release
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv();
        self.inner.get(mailbox_id, max_blobs, max_bytes)
    }

    fn blob_count(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
        self.inner.blob_count(mailbox_id)
    }

    fn check_writable(&self) -> Result<(), StoreError> {
        self.inner.check_writable()
    }
}

/// A client whose streams never end, all on one connection to `node`: each is
/// a `/pigeon/mailbox/1` request that the node has read one byte of. Dropping it
/// closes the connection.
struct Holder {
    _stop: oneshot::Sender<()>,
}

/// Opens `streams` stalled requests on `/pigeon/mailbox/1` of `node` and keeps
/// them open until the returned [`Holder`] is dropped. The node reads the first
/// byte of each, which names the cap of a `Put`, and reserves that cap for it as
/// long as the stream stays open, or refuses the stream when the budget has no
/// room (a refused stream is not told: the client is still writing its request).
async fn hold_streams(node: &Multiaddr, streams: usize) -> Holder {
    let mut client: Swarm<request_response::Behaviour<StallCodec>> =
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
                    [(protocol(), ProtocolSupport::Outbound)],
                    request_response::Config::default()
                        .with_max_concurrent_streams(99)
                        .with_request_timeout(Duration::from_secs(300)),
                )
            })
            .unwrap()
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(120)))
            .build();
    let peer = peer_of(node);
    client.dial(node.clone()).unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } =
                client.select_next_some().await
                && peer_id == peer
            {
                return;
            }
        }
    })
    .await
    .expect("timed out connecting");
    for _ in 0..streams {
        client.behaviour_mut().send_request(&peer, ());
    }
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::pin!(stopped);
        loop {
            tokio::select! {
                _ = &mut stopped => return,
                _ = client.select_next_some() => {}
            }
        }
    });
    Holder { _stop: stop }
}

/// The node's time in milliseconds.
fn now_ms(node: &Served) -> u64 {
    u64::try_from(
        node.clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A `Put` of `blob` for `owner`, signed with the node's time.
fn put_of(owner: &Owner, node: &Served, blob: &[u8]) -> Request {
    Request::Put(owner.put(blob, now_ms(node)))
}

/// Fills the read budget with stalled streams and waits until the node refuses a
/// full-size `Put` of `client` with `INTERNAL`, which proves the budget is full.
/// Returns the holders, which keep it full until they are dropped.
///
/// The budget holds three full-size reserves. A probe is a `Put` itself and
/// takes a reserve for as long as the node works it, so a probe that lands
/// between the reads of two stalled streams makes the node refuse one of them,
/// and a refused stream is gone: when the probe ends the budget has room again
/// and every later probe is let in (answered `DENIED`, the mailbox is not
/// registered). The wait therefore never relies on the first streams alone: a
/// probe that is not refused means the budget is not full, and one more stalled
/// stream is opened (it takes the room, or is refused because the room is the
/// probe's, and the next one does). Each probe is a `Put` for a mailbox nobody
/// registered, so a probe that is let in stores nothing. Paced below the request
/// rate of a connection, so no probe is dropped for its rate.
async fn fill_budget(client: &mut TestClient, node: &Served, peer: PeerId) -> Vec<Holder> {
    // Four streams, one more than the budget holds: whatever order the node
    // reads their first bytes in, three reserve a full-size `Put` each and the
    // fourth is refused, so the budget is full once the node has read them all.
    // The reserve is the cap of the kind, which the first byte names, so these
    // stalled requests fill the budget as full `Put`s would.
    let mut holders = vec![hold_streams(&node.addr, 4).await];
    let unregistered = Owner::new();
    let started = Instant::now();
    loop {
        // Let the node read the streams that were just opened before probing.
        tokio::time::sleep(Duration::from_millis(200)).await;
        match client
            .request_v1(peer, put_of(&unregistered, node, b"a probe"))
            .await
        {
            Ok(answer) if answer == internal() => return holders,
            Ok(_) => holders.push(hold_streams(&node.addr, 1).await),
            Err(OutboundFailure::Timeout) => {}
            Err(other) => panic!("unexpected failure of a probe: {other:?}"),
        }
        assert!(
            started.elapsed() < WAIT && holders.len() <= MOST_HOLDERS,
            "the node never filled its read budget"
        );
    }
}

/// The most connections `fill_budget` opens: the first and one more for each
/// stream a probe can have taken the room of (at most two are needed).
const MOST_HOLDERS: usize = 8;

/// What the read budget of `--mailbox-read-budget-mib 1` does to a `Put` of
/// `blob_len` bytes from `client` while three streams hold it: the outcome at
/// the client and how long it took. Three full-size reserves (3 x 262 312 bytes)
/// fit 1 MiB and a fourth does not. The budget is given back afterwards: the
/// client then writes `owner` an honest `Put`, which is stored.
async fn put_over_budget(
    client: &mut TestClient,
    node: &Served,
    peer: PeerId,
    owner: &Owner,
    blob_len: usize,
) -> (Result<Response, OutboundFailure>, Duration) {
    let holders = fill_budget(client, node, peer).await;
    // A `Put` for a mailbox nobody registered: if the budget let it in it would
    // be refused for the mailbox and store nothing.
    let unregistered = Owner::new();
    let asked = Instant::now();
    let outcome = client
        .request_v1(peer, put_of(&unregistered, node, &vec![0x5A; blob_len]))
        .await;
    let took = asked.elapsed();
    // The request that was refused stored nothing, whoever sent it.
    assert_eq!(node.store.blob_count(&owner.id()).unwrap(), 0);
    // The refused client can write again once the streams are gone: the budget
    // is whole when the node has seen the connection close.
    drop(holders);
    let retry = put_of(owner, node, b"a blob that fits");
    let started = Instant::now();
    loop {
        match client
            .request_v1(peer, common::mailbox_owner::copy_request(&retry))
            .await
        {
            Ok(Response::Put) => break,
            Ok(other) if other == internal() => {}
            Err(OutboundFailure::Timeout) => {}
            other => panic!("unexpected answer to the retry: {other:?}"),
        }
        assert!(started.elapsed() < WAIT, "the budget did not come back");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    (outcome, took)
}

async fn registered_owner(client: &mut TestClient, peer: PeerId) -> Owner {
    let owner = Owner::new();
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    owner
}

/// A `Put` whose blob fits the 256 KiB window a stream has before the node
/// reads from it (yamux, 262 144 bytes), so the client has written all of it
/// when the answer comes.
const BLOB_WITHIN_THE_STREAM_WINDOW: usize = 128 * 1024;

#[tokio::test(flavor = "multi_thread")]
async fn an_over_budget_put_is_answered_internal_before_the_request_timeout() {
    let node = serve_v1(&[OPEN, &["--mailbox-read-budget-mib", "1"]].concat()).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_owner(&mut client, peer).await;
    let (outcome, took) = put_over_budget(
        &mut client,
        &node,
        peer,
        &owner,
        BLOB_WITHIN_THE_STREAM_WINDOW,
    )
    .await;
    assert_eq!(outcome.unwrap(), internal());
    assert!(took < REFUSAL_WITHIN, "the refusal took {took:?}");
    // Exactly one blob, the retry: the refused `Put` stored nothing.
    assert_eq!(node.store.blob_count(&owner.id()).unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_size_put_over_the_budget_is_never_stored_and_ends_at_the_clients_timeout() {
    // The node refuses after the first byte and reads no more, so a stream that
    // is dropped with its request unread gives the client no more credit than
    // the 256 KiB window: a request of 262 312 bytes (the cap of a `Put` with a
    // 256 KiB blob) is stuck 168 bytes short of its end, and the client learns
    // of the refusal when its own request timeout ends the request (ADR 0021
    // section 2.14). Nothing is held on the node meanwhile. A client timeout of
    // 5 s keeps the test short.
    let node = serve_v1(&[OPEN, &["--mailbox-read-budget-mib", "1"]].concat()).await;
    let mut client = TestClient::with_request_timeout(Duration::from_secs(5));
    let peer = client.connect(&node.addr).await;
    let owner = registered_owner(&mut client, peer).await;
    let (outcome, took) = put_over_budget(&mut client, &node, peer, &owner, MAX_BLOB_BYTES).await;
    assert!(
        matches!(outcome, Err(OutboundFailure::Timeout)),
        "{outcome:?}"
    );
    assert!(took >= Duration::from_secs(5), "{took:?}");
    assert_eq!(node.store.blob_count(&owner.id()).unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_peer_gets_no_budget_exemption() {
    // A `--peer` is exempt from the request rate, not from the budget (spec 4.5):
    // a listed peer sends the same `Put` and gets the same answer.
    let keypair = crate::common::test_node_keypair();
    let listed = PeerId::from(keypair.public());
    let peer_flag = format!("/ip4/127.0.0.1/tcp/1/p2p/{listed}");
    let (node, _events) = serve_v1_as(
        &[
            OPEN,
            &[
                "--mailbox-read-budget-mib",
                "1",
                "--peer",
                &peer_flag,
                "--redial-secs",
                "3600",
            ],
        ]
        .concat(),
        Arc::new(MemoryConfirmState::new()),
        &crate::common::test_node_keypair(),
    )
    .await;
    let mut friend = TestClient::with_keypair(&keypair);
    let peer = friend.connect(&node.addr).await;
    let owner = registered_owner(&mut friend, peer).await;
    let (outcome, took) = put_over_budget(
        &mut friend,
        &node,
        peer,
        &owner,
        BLOB_WITHIN_THE_STREAM_WINDOW,
    )
    .await;
    assert_eq!(outcome.unwrap(), internal());
    assert!(took < REFUSAL_WITHIN, "the refusal took {took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_over_budget_get_is_answered_internal_on_a_real_swarm() {
    // 2 MiB of answers hold one largest answer, and the one `Get` that is held
    // in the middle of its job takes it. The second `Get` is refused `INTERNAL`
    // without running; when the first is let go, the same `Get` is served.
    let (entered, mut entered_rx) = async_mpsc::unbounded_channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let gate = move |inner: Arc<dyn MailboxStore>| -> Arc<dyn MailboxStore> {
        Arc::new(GatedStore {
            inner,
            entered,
            release: Mutex::new(release_rx),
        })
    };
    let (node, _events) = serve_v1_reading_through(
        &[OPEN, &["--mailbox-response-budget-mib", "2"]].concat(),
        Arc::new(MemoryConfirmState::new()),
        &crate::common::test_node_keypair(),
        gate,
    )
    .await;
    let blob = [7_u8; 10];
    let mut first = TestClient::new();
    let to_first = first.connect(&node.addr).await;
    let owner = registered_owner(&mut first, to_first).await;
    owner.seed(node.store.as_ref(), &blob);
    let mut second = TestClient::new();
    let to_second = second.connect(&node.addr).await;

    // Both nonces first: the challenges are small answers and the budget is
    // not full yet.
    let nonce_first = first.challenge_v1(to_first, owner.id()).await;
    let nonce_second = second.challenge_v1(to_second, owner.id()).await;
    let get_first = owner.get(&first.authenticated_peer(to_first), nonce_first);
    let get_second = owner.get(&second.authenticated_peer(to_second), nonce_second);

    let (first_answer, second_answer) =
        tokio::join!(first.request_v1(to_first, get_first), async {
            // The first `Get` is in the middle of its job: its answer is reserved.
            tokio::time::timeout(WAIT, entered_rx.recv())
                .await
                .expect("the first Get never reached the store")
                .unwrap();
            let refused = second
                .request_v1(to_second, common::mailbox_owner::copy_request(&get_second))
                .await
                .unwrap();
            release_tx.send(()).unwrap();
            refused
        });
    assert_eq!(second_answer, internal());
    assert_eq!(
        first_answer.unwrap(),
        Response::Get {
            blobs: vec![blob.to_vec()]
        }
    );

    // The budget is whole: the same client, with a nonce of its own, is served
    // (the gate is open for good now, its sender is dropped when the node is).
    drop(release_tx);
    let nonce = second.challenge_v1(to_second, owner.id()).await;
    let again = owner.get(&second.authenticated_peer(to_second), nonce);
    assert_eq!(
        second.request_v1(to_second, again).await.unwrap(),
        Response::Get {
            blobs: vec![blob.to_vec()]
        }
    );
}
