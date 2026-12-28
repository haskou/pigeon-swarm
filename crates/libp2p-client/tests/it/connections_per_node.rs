// SPDX-License-Identifier: AGPL-3.0-only
//! The connections one device holds to one node (ADR 0021 section 2.13.1), against the real
//! `pigeon-node` binary: three while its inbox is open, at most two more for the command that runs,
//! one more for a re-check of the own list beside it, and two at rest. Each connection serves one
//! purpose, so a node cannot tell from a connection that a `Put`, a search and the own account
//! belong together.
//!
//! The exact numbers count the connection objects the program holds, through the fault wrapper at
//! the ports. Sockets overlap for some milliseconds when one connection ends and the next begins,
//! so they are counted only where the test waits for a number and sees that it stays.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test: a failure stops it, and the setting for tests does not reach its helpers"
)]

use std::{future::Future, time::Duration};

use pigeon_core::handle_publication::PublicationState;
use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::RecordKind;
use pigeon_sdk::{
    ContactCard, ContactProfileFetch, InboxOutcome, NetworkNodes, ProfileEdit, RecheckSettings,
    error::TransportError,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL},
};

use crate::relay::Relay;
use crate::support::{
    self,
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    networks::network,
    node_process::NodeProcess,
    type_node,
    username::{Account, Person, WAIT, entry_of, publish, roles_of, search_ids},
};

/// The username of the profile under test, and the one of the contact it looks up.
const NAME: &str = "alice";
const CONTACT_NAME: &str = "bobby";

/// The connections of an open inbox while no command runs.
const INBOX: usize = 3;

const FETCH_LIST: Op = Op::FetchRecord(RecordKind::DeviceList);
const FETCH_DOC: Op = Op::FetchRecord(RecordKind::IdentityDoc);

/// How often a test looks at a number it waits for.
const LOOK_EVERY: Duration = Duration::from_millis(50);

/// What one call of the profile did with its connections to the node.
struct Row {
    call: &'static str,
    /// The most connections held at one time during the call, the ones of the inbox included.
    most: usize,
    /// The same for connections to the own mailbox.
    most_own: usize,
    /// The connections held after the call.
    after: usize,
    /// What each connection that the call opened carried, in the order of the dials.
    carried: Vec<Vec<Op>>,
    /// What the connections of the inbox carried during the call.
    on_inbox: Vec<Op>,
}

/// The connections of one profile to the node at `address`, call by call.
struct Counter {
    plan: FaultPlan,
    address: String,
    rows: Vec<Row>,
}

impl Counter {
    /// Runs `call` and keeps what it did. `call` starts inside, so nothing of it is before the
    /// mark.
    async fn during<T, F>(&mut self, name: &'static str, call: impl FnOnce() -> F) -> T
    where
        F: Future<Output = T>,
    {
        let (mark, logged) = (self.plan.mark(), self.plan.log().len());
        let inbox = self.plan.held(&self.address);
        let answer = call().await;
        let calls = self.plan.log().split_off(logged);
        let carried_by = |number: usize| {
            let carried = calls.iter().filter(|one| one.connection == Some(number));
            carried.map(|one| one.op.unwrap()).collect::<Vec<_>>()
        };
        let own = Some(Connection::Own);
        self.rows.push(Row {
            call: name,
            most: self.plan.most_held(mark, &self.address, None),
            most_own: self.plan.most_held(mark, &self.address, own),
            after: self.plan.held(&self.address).len(),
            carried: self
                .plan
                .opened_since(mark)
                .iter()
                .map(|one| carried_by(one.number))
                .collect(),
            on_inbox: inbox
                .iter()
                .flat_map(|one| carried_by(one.number))
                .collect(),
        });
        answer
    }

    fn row(&self, call: &str) -> &Row {
        let mut rows = self.rows.iter();
        rows.find(|row| row.call == call).expect("a row of the run")
    }
}

/// The next outcome of the inbox of `person`.
async fn next_outcome(person: &Person) -> InboxOutcome {
    let read = person
        .handle
        .receive(person.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL);
    read.await.unwrap()
}

/// The next thing `person` reads is a message request of `from`.
async fn assert_requested(person: &Person, from: &Person) {
    let asked = next_outcome(person).await;
    assert!(matches!(asked, InboxOutcome::MessageRequest { account } if account == from.id));
}

/// `person` accepts the request of `from`; whether its reply, with the grant, reached every device.
async fn accept(person: &Person, from: &Person) -> bool {
    let accepted = person
        .handle
        .accept(person.receiver, &from.card, &network());
    let reply = accepted.await.unwrap().into_reply().unwrap();
    reply.taken_for_every_device()
}

/// The profile under test and two contacts, each with an open inbox at one real node.
struct Scene {
    _node: NodeProcess,
    address: String,
    /// The profile whose connections the counter sees; the two others dial with connectors of
    /// their own.
    alice: Person,
    bob: Person,
    carol: Person,
    counter: Counter,
}

impl Scene {
    async fn start() -> Self {
        let (node, address) = NodeProcess::busy_identities_and_mailboxes();
        let bob = Person::start(&address).await;
        let carol = Person::start(&address).await;
        let account = Account::published_at(&address).await;
        let plan = FaultPlan::default();
        let connector = Faulty::new(support::connector(), plan.clone());
        let handle = account.spawn_handle_over(connector).await;
        Self {
            alice: Person::over(account, handle, &address).await,
            bob,
            carol,
            counter: Counter {
                plan,
                address: address.clone(),
                rows: Vec::new(),
            },
            _node: node,
            address,
        }
    }

    async fn usernames(&mut self) {
        let (alice, bob, address) = (&self.alice, &self.bob, self.address.as_str());
        let counter = &mut self.counter;
        publish(bob, address, CONTACT_NAME, PublicationState::FindableByName)
            .await
            .unwrap();

        let state = PublicationState::FullHandleOnly;
        counter
            .during("username published", || {
                publish(alice, address, NAME, state)
            })
            .await
            .unwrap();
        let found = counter
            .during("search", || search_ids(alice, address, CONTACT_NAME))
            .await;
        let entry = counter
            .during("lookup", || entry_of(alice, address, CONTACT_NAME, bob))
            .await;

        assert_eq!(found, [*bob.id.as_bytes()]);
        assert_eq!(entry.account_id, *bob.id.as_bytes());
    }

    async fn contact_and_profiles(&mut self) {
        let (alice, bob, roles) = (&self.alice, &self.bob, roles_of(&self.address));
        let counter = &mut self.counter;
        let edit = ProfileEdit::new("Bob", "");
        let published = bob
            .handle
            .publish_own_profile(&pigeon_sdk::NetworkId::public(), &roles, edit)
            .await;
        published.unwrap();

        let added = counter
            .during("contact added", || {
                alice
                    .handle
                    .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
            })
            .await;
        let edit = ProfileEdit::new("Alice", "");
        let published = counter
            .during("own profile published", || {
                alice
                    .handle
                    .publish_own_profile(&pigeon_sdk::NetworkId::public(), &roles, edit)
            })
            .await;
        let fetched = counter
            .during("contact profile fetched", || {
                alice
                    .handle
                    .fetch_contact_profile(&pigeon_sdk::NetworkId::public(), &bob.card)
            })
            .await;

        assert_eq!(added.unwrap().account_id(), bob.id);
        published.unwrap();
        assert!(matches!(fetched, Ok(ContactProfileFetch::Updated(_))));
    }

    async fn messages(&mut self) {
        let (alice, bob, carol) = (&self.alice, &self.bob, &self.carol);
        let counter = &mut self.counter;

        let first = counter
            .during("first message", || alice.send(&bob.card, b"first"))
            .await;
        carol.send(&alice.card, b"a request").await;
        assert_requested(alice, carol).await;
        let accepted = counter
            .during("accepted request", || accept(alice, carol))
            .await;
        assert_requested(bob, alice).await;
        accept(bob, alice).await;
        let granted = next_outcome(alice).await;
        let second = counter
            .during("message by Put", || alice.send(&bob.card, b"second"))
            .await;

        assert!(matches!(first.devices(), [(_, Delivery::Intro)]));
        assert!(accepted, "the reply reached every device");
        assert!(matches!(granted, InboxOutcome::Control));
        assert!(matches!(second.devices(), [(_, Delivery::Put)]));
        assert_eq!(bob.next_message().await, b"second");
    }

    /// The first try reaches no node, and the next one sends the text.
    async fn resend(&mut self) {
        let (alice, bob) = (&self.alice, &self.bob);
        let plan = self.counter.plan.clone();
        let dial = Rule::on(Op::Connect(Connection::Directory));
        plan.set_rules([dial.fails(TransportError::TimedOut)]);
        let kept = alice.send(&bob.card, b"third").await;
        plan.set_rules([]);

        let resent = self
            .counter
            .during("resend", || {
                let (to, card) = (&bob.id, &bob.card);
                alice
                    .handle
                    .resend_queued(alice.receiver, to, card, &network())
            })
            .await
            .unwrap();

        assert!(
            matches!(kept.devices(), [(_, Delivery::Queued)]),
            "{kept:?}"
        );
        assert_eq!((resent.sent(), resent.still_queued()), (1, 0), "{resent:?}");
        assert_eq!(bob.next_message().await, b"third");
    }

    /// The node never answers the one fetch of the re-check, so the search runs beside it.
    async fn search_beside_a_recheck(&mut self) {
        let (alice, address) = (&self.alice, self.address.as_str());
        let plan = self.counter.plan.clone();
        let own_list = Rule::on(FETCH_LIST).of(*alice.id.as_bytes());
        plan.set_rules([own_list.delays()]);
        let nodes = NetworkNodes::new(network(), vec![address.to_owned()]);

        let (found, waiting) = self
            .counter
            .during("search beside a re-check", || async {
                let settings = RecheckSettings::default();
                let started = alice.handle.start_own_list_recheck(vec![nodes], settings);
                started.await.unwrap();
                holds(&plan, address, INBOX + 1).await;
                let found = search_ids(alice, address, CONTACT_NAME).await;
                let waiting = plan.held(address).len();
                alice.handle.stop_own_list_recheck().await.unwrap();
                (found, waiting)
            })
            .await;

        assert_eq!(found, [*self.bob.id.as_bytes()]);
        assert_eq!(waiting, INBOX + 1, "the re-check waited to the end");
    }
}

/// Waits until the profile of `plan` holds `count` connections to the node at `address`.
async fn holds(plan: &FaultPlan, address: &str, count: usize) {
    timeout(&TokioTimer, WAIT, async {
        while plan.held(address).len() != count {
            TokioTimer.sleep(LOOK_EVERY).await;
        }
    })
    .await
    .expect("the profile holds the connections in time");
}

/// One profile does everything the numbers of section 2.13.1 name.
async fn run() -> Counter {
    let mut scene = Box::pin(Scene::start()).await;
    let inbox = scene.counter.plan.held(&scene.address);
    let kinds: Vec<_> = inbox.iter().map(|one| one.kind).collect();
    assert_eq!(
        kinds,
        [Connection::Own, Connection::Outbound, Connection::Directory],
        "the inbox is open and no command runs"
    );
    scene.usernames().await;
    scene.contact_and_profiles().await;
    scene.messages().await;
    scene.resend().await;
    scene.search_beside_a_recheck().await;
    scene.counter
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_holds_three_connections_to_a_node_and_a_command_at_most_two_more() {
    let counter = run().await;

    let rows: Vec<_> = counter
        .rows
        .iter()
        .map(|row| (row.call, row.most, row.after))
        .collect();

    assert_eq!(
        rows,
        [
            ("username published", 4, INBOX),
            ("search", 4, INBOX),
            ("lookup", 4, INBOX),
            ("contact added", 4, INBOX),
            ("own profile published", 4, INBOX),
            ("contact profile fetched", 4, INBOX),
            ("first message", 5, INBOX),
            ("accepted request", 5, INBOX),
            ("message by Put", 5, INBOX),
            ("resend", 5, INBOX),
            ("search beside a re-check", 5, INBOX),
        ],
        "the most connections held during each call, and the ones held after it"
    );
    for row in &counter.rows {
        assert_eq!(row.most_own, 1, "{}: one for the own mailbox", row.call);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_a_search_and_a_recheck_each_have_a_connection_of_their_own() {
    let counter = run().await;

    for row in &counter.rows {
        assert_eq!(row.on_inbox, [], "{}: none is of the inbox", row.call);
        assert_ne!(row.carried, [[]; 0], "{}: it has its own", row.call);
        for carried in row.carried.iter().filter(|ops| ops.contains(&Op::Put)) {
            assert_eq!(*carried, [Op::Put], "{}", row.call);
        }
    }
    for with_put in ["message by Put", "resend"] {
        let carried = &counter.row(with_put).carried;
        assert!(carried.contains(&vec![Op::Put]), "{with_put}: {carried:?}");
    }
    assert_eq!(counter.row("search").carried, [[Op::SearchHandles]]);
    assert_eq!(counter.row("lookup").carried, [[Op::LookupHandle]]);
    assert_eq!(
        counter.row("search beside a re-check").carried,
        [vec![FETCH_DOC, FETCH_LIST], vec![Op::SearchHandles]],
        "a check of the public network reads the own document first"
    );
}

/// Waits until `count` connections through `relay` are open.
async fn has_open(relay: &Relay, count: usize) {
    let reached = timeout(&TokioTimer, Duration::from_secs(15), async {
        while relay.open_connections() != count {
            TokioTimer.sleep(LOOK_EVERY).await;
        }
    });
    let open = reached.await.map_err(|_| relay.open_connections());
    assert_eq!(open, Ok(()), "{count} connections are open in time");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_at_rest_keeps_two_connections_to_its_node() {
    let (_node, direct) =
        NodeProcess::busy_identities_and_mailboxes_with(&["--idle-timeout-secs", "3"]);
    let relay = Relay::in_front_of(&direct);
    type_node(relay.address());
    let alice = Person::start(relay.address()).await;
    // The contact dials the relay only for the text after the rest, with the grant that names it:
    // until then the relay counts the profile alone.
    let bob = Person::start(&direct).await;
    let alice_direct = ContactCard::new(&alice.id, &[direct]).unwrap();
    bob.send(&alice_direct, b"a request").await;
    // Read with `poll`, which opens no notify stream: nothing keeps a connection open before the
    // rest.
    let asked = alice.handle.poll(alice.receiver).await.unwrap();
    assert!(matches!(asked, Some(InboxOutcome::MessageRequest { account }) if account == bob.id));
    assert!(accept(&alice, &bob).await, "bob got a grant");
    alice.send(&bob.card, b"an answer").await;
    assert_eq!(bob.next_message().await, b"an answer");

    // The first round that hands out nothing does the prekey step of the day, which dials the
    // directory connection again when the node closed it. So that round comes before the rest. The
    // rest begins with no connection open: the count goes up to two, and no late dial follows.
    while let Some(outcome) = alice.handle.poll(alice.receiver).await.unwrap() {
        assert!(matches!(outcome, InboxOutcome::Control));
    }
    has_open(&relay, 0).await;

    let read = alice.next_message();
    let rest = async {
        has_open(&relay, 2).await;
        let taken = relay.taken_connections();
        for _ in 0..100 {
            let now = (relay.open_connections(), relay.taken_connections());
            assert_eq!(now, (2, taken), "it stays two, and no other one is opened");
            TokioTimer.sleep(LOOK_EVERY).await;
        }
        bob.send(&alice_direct, b"after the rest").await;
    };
    let (text, ()) = tokio::join!(read, rest);

    assert_eq!(text, b"after the rest", "the two that stay still read");
}
