// SPDX-License-Identifier: AGPL-3.0-only
//! What a stranger sees beside the full write load of a private network: how often its
//! refusal is late there and in a network that the node does not serve. And what anybody
//! sees: how long a `Put` in the public network takes.

use std::{
    hash::{BuildHasher as _, Hasher as _, RandomState},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use libp2p::PeerId;
use pigeon_proto::mailbox_v1::{ChallengeRequest, Get, Request, Response, notify::NotifyKind};
use tokio::{sync::Semaphore, task::JoinSet};

use super::{
    super::support::{ABSENT, NOW_MS, ONE, admitted_register, client_in},
    load::{Turns, machine_load, measured_node},
};
use crate::common::{
    TestClient, WAIT,
    intro_node::ServedIntro,
    mailbox_owner::{Owner, copy_request, fresh_write_key, register_request},
    notify_client::{Read, blob},
};

/// How often each request goes to each of the two networks.
const PAIRS: usize = 400;
/// The write jobs of a node, less two for the requests that are measured.
const WRITERS: usize = 30;
/// The confirms hold at most half of the write jobs: two of them stay free too.
const CONFIRMS: usize = 14;
/// An answer that took as long on the side of the client is late.
const LATE: Duration = Duration::from_millis(75);
/// The blobs of the measurement in the public network.
const PUBLIC_PUTS: usize = 400;

/// The requests that a mailbox key holds.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Register,
    Challenge,
    Get,
    Put,
    Confirm,
    Notify,
}

const KINDS: [Kind; 6] = [
    Kind::Register,
    Kind::Challenge,
    Kind::Get,
    Kind::Put,
    Kind::Confirm,
    Kind::Notify,
];

/// A stranger in one network, who knows the id of a mailbox of [`ONE`] and none of its
/// keys. Its notify streams have a connection of their own.
struct Stranger {
    requests: TestClient,
    streams: TestClient,
    node: PeerId,
}

impl Stranger {
    async fn in_network(served: &ServedIntro, network: &str) -> Self {
        let (requests, node) = client_in(served, network).await;
        let (streams, _) = client_in(served, network).await;
        Self {
            requests,
            streams,
            node,
        }
    }

    /// The time from a request of `kind` about `mailbox` to its answer.
    async fn ask(&mut self, kind: Kind, mailbox: &Owner) -> Duration {
        let me = Owner::new();
        let request = match kind {
            Kind::Notify => return self.subscribe(&me).await,
            Kind::Register => register_request(&me.record(1)),
            Kind::Challenge => Request::Challenge(ChallengeRequest::MailboxRead(mailbox.id())),
            Kind::Get => {
                let nonce = self.requests.challenge_v1(self.node, mailbox.id()).await;
                Request::Get(Get {
                    mailbox_id: mailbox.id(),
                    auth_proof: me.read_proof(&self.node, &nonce),
                    challenge_nonce: nonce,
                })
            }
            Kind::Put => Request::Put(mailbox.put_signed_by(&fresh_write_key(), &blob(1), NOW_MS)),
            Kind::Confirm => {
                let mut confirm = me.confirm(NOW_MS, &[&blob(1)]);
                confirm.mailbox_id = mailbox.id();
                Request::ConfirmMailbox(confirm)
            }
        };
        let (took, answer) = timed(&mut self.requests, self.node, request).await;
        let refused = matches!(answer, Response::Error(_));
        assert_eq!(refused, !matches!(kind, Kind::Challenge), "{answer:?}");
        took
    }

    async fn subscribe(&mut self, me: &Owner) -> Duration {
        let client = &mut self.streams;
        let mut stream = client
            .open_unsubscribed(self.node, NotifyKind::Mailbox)
            .await;
        let nonce = stream.nonce(client).await;
        let subscribe = me.notify_subscribe(&self.node, &nonce);
        let start = Instant::now();
        assert!(stream.send(client, &subscribe).await);
        assert!(matches!(stream.read(client, WAIT).await, Read::Byte(_)));
        start.elapsed()
    }
}

/// The answer to `request` and how long it took. A request that found every job slot
/// taken gets no answer and is sent again.
async fn timed(client: &mut TestClient, node: PeerId, request: Request) -> (Duration, Response) {
    loop {
        let again = copy_request(&request);
        let start = Instant::now();
        if let Ok(answer) = client.request_v1(node, again).await {
            return (start.elapsed(), answer);
        }
    }
}

/// The late refusals of one kind.
#[derive(Default)]
struct Late {
    only_in_one: usize,
    only_in_absent: usize,
    in_both: usize,
}

impl Late {
    fn add(&mut self, one: Duration, absent: Duration) {
        match (one >= LATE, absent >= LATE) {
            (true, true) => self.in_both += 1,
            (true, false) => self.only_in_one += 1,
            (false, true) => self.only_in_absent += 1,
            (false, false) => {}
        }
    }

    /// Whether the served network is not late more often than chance gives: three
    /// standard deviations of the pairs that differ, and three more.
    fn tells_nothing(&self) -> bool {
        // a <= b + 3 sqrt(a + b) + 3, without the root.
        let over = self.only_in_one.saturating_sub(self.only_in_absent + 3);
        over * over <= 9 * (self.only_in_one + self.only_in_absent)
    }
}

/// Prints how long [`PUBLIC_PUTS`] blobs took on their way into a public mailbox.
async fn public_puts(served: &ServedIntro, when: &str) {
    let (mut client, node) = client_in(served, "public").await;
    let owner = Owner::new();
    let register = register_request(&owner.record(1));
    let (_, answer) = timed(&mut client, node, register).await;
    assert_eq!(answer, Response::Register);
    let mut took = Vec::new();
    for n in 0..PUBLIC_PUTS {
        let mut message = blob(9);
        message[..8].copy_from_slice(&n.to_be_bytes());
        let put = Request::Put(owner.put(&message, NOW_MS));
        let (time, answer) = timed(&mut client, node, put).await;
        assert_eq!(answer, Response::Put);
        took.push(time);
    }
    took.sort_unstable();
    println!(
        "a Put in the public network, {when}: half under {:?}, 99 of 100 under {:?}; load {}",
        took[PUBLIC_PUTS / 2],
        took[PUBLIC_PUTS * 99 / 100],
        machine_load(),
    );
}

/// What the writers sent and what the node stored or deleted for them.
#[derive(Default)]
struct Written {
    sent: AtomicUsize,
    done: AtomicUsize,
}

/// One member of [`ONE`] that writes and confirms without a pause, until it is dropped.
async fn write(
    (mut client, node): (TestClient, PeerId),
    member: Owner,
    confirms: Arc<Semaphore>,
    written: Arc<Written>,
) {
    let mut turns = Turns::of(&member);
    loop {
        let [put, confirm] = turns.next_requests();
        for request in [put, confirm] {
            let _free = match &request {
                Request::ConfirmMailbox(_) => Some(confirms.acquire().await.unwrap()),
                _ => None,
            };
            let answer = client.request_v1(node, request).await;
            written.sent.fetch_add(1, Ordering::Relaxed);
            if matches!(answer, Ok(Response::Put | Response::ConfirmMailbox)) {
                written.done.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// The served network is late no more often than one that is not there.
#[ignore = "a measurement; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_late_refusal_beside_full_write_load_does_not_tell_the_served_network() {
    let served = measured_node(WRITERS + 1).serve().await;
    let mailbox = Owner::new();
    let mut writers = Vec::new();
    for owner in std::iter::repeat_with(Owner::new).take(WRITERS) {
        let (mut client, node) = client_in(&served, ONE).await;
        let register = admitted_register(&served.node, ONE, &owner);
        let answer = client.request_v1(node, register).await.unwrap();
        assert_eq!(answer, Response::Register);
        writers.push(((client, node), owner));
    }
    let (mut client, node) = client_in(&served, ONE).await;
    let register = admitted_register(&served.node, ONE, &mailbox);
    let answer = client.request_v1(node, register).await.unwrap();
    assert_eq!(answer, Response::Register);
    drop(client);
    public_puts(&served, "idle").await;

    let (written, confirms) = (Arc::<Written>::default(), Semaphore::new(CONFIRMS));
    let confirms = Arc::new(confirms);
    let mut load = JoinSet::new();
    for (line, member) in writers {
        load.spawn(write(
            line,
            member,
            Arc::clone(&confirms),
            Arc::clone(&written),
        ));
    }
    public_puts(&served, "under load").await;
    let draw = RandomState::new();
    let mut told = Vec::new();
    for kind in KINDS {
        // New for each kind: the node closes a connection that is idle for a minute.
        let mut one = Stranger::in_network(&served, ONE).await;
        let mut absent = Stranger::in_network(&served, ABSENT).await;
        let mut late = Late::default();
        for pair in 0..PAIRS {
            let mut coin = draw.build_hasher();
            coin.write_usize(pair);
            let (in_one, in_absent) = if coin.finish().is_multiple_of(2) {
                let first = one.ask(kind, &mailbox).await;
                (first, absent.ask(kind, &mailbox).await)
            } else {
                let first = absent.ask(kind, &mailbox).await;
                (one.ask(kind, &mailbox).await, first)
            };
            late.add(in_one, in_absent);
        }
        println!(
            "{kind:?}: {PAIRS} pairs, late only in the served network {}, only in the absent one \
             {}, in both {}; load {}",
            late.only_in_one,
            late.only_in_absent,
            late.in_both,
            machine_load(),
        );
        if !late.tells_nothing() {
            told.push(kind);
        }
    }
    assert!(load.try_join_next().is_none(), "a writer ended");
    load.abort_all();
    let [sent, done] = [&written.sent, &written.done].map(|count| count.load(Ordering::Relaxed));
    println!("the writers sent {sent} requests, {done} of them were served");
    assert!(done * 10 >= sent * 9, "the load was refused");
    assert!(told.is_empty(), "{told:?} tell the served network");
}
