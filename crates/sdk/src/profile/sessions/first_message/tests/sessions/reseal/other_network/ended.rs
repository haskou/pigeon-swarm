// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the use of one network under a messenger that works in two (ADR 0021 section 2.6.2,
//! "The end of the use of a network"): every message of that network ends in a state that says what
//! this device knows of it, no row of the other network changes, and work that began before writes
//! nothing and asks no node, also when the network is used again meanwhile.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use pigeon_core::outbox::MessageId as TextId;
use pigeon_platform::clock::SystemClock;
use pigeon_store::seen_messages::Seen;

use super::super::super::{
    history::set_before_answer,
    outbox_paths::{plant_mailbox_copy, set_before_directory, set_before_outbound},
    outbox_resend::texts_of,
    refused_ticket::card_of_two_intro_nodes,
    seen_messages::{entry, send_id_at},
    send_conflict::OtherHandle,
};
use super::*;
use crate::{NetworkUse, linking::InboxOutcome};

/// Stores `text` for Bob as an unsent text of `network`.
fn store_unsent(run: &Scene<'_>, network: &SdkNetworkId, text: &[u8]) -> crate::HistoryRowId {
    let account = run.account.as_crypto();
    let stored = run.alice.profile.store_unsent(account, network, text, None);
    crate::HistoryRowId::from_core(stored.unwrap())
}

/// Keeps `text` for Bob in `network` with no receiver, and returns the id of its one copy.
fn keep(run: &Scene<'_>, network: &SdkNetworkId, text: &[u8]) -> CoreMessageId {
    let before = pending_ids(run.alice);
    let row = store_unsent(run, network, text);
    let unsent = run
        .messenger
        .read_unsent(run.account.as_bytes(), row)
        .unwrap();
    let account = run.account.as_crypto();
    let _ = run.messenger.keep_text(account, &unsent).unwrap();
    let mut new = pending_ids(run.alice);
    new.retain(|id| !before.contains(id));
    let [id] = new.as_slice() else {
        panic!("one kept copy: {new:?}");
    };
    *id
}

/// The message ids of the kept texts of `owner`, from the names of their rows.
fn pending_ids(owner: &Party) -> Vec<CoreMessageId> {
    let names = owner.profile.database.names_with_prefix("outbox.p.v1.");
    let id_of = |name: &String| {
        let hex = name.rsplit('.').next().unwrap();
        let digits = u128::from_str_radix(hex, 16).unwrap();
        CoreMessageId::from_bytes(digits.to_be_bytes())
    };
    names.unwrap().iter().map(id_of).collect()
}

/// The rows of `owner` that name the network `name`: in their value, or as hexadecimal in their
/// name.
fn rows_naming(owner: &Party, name: &[u8]) -> Vec<(String, Vec<u8>)> {
    let hex = pigeon_crypto::hex::encode(name);
    let mut rows = owner.profile.rows_for_a_test();
    rows.retain(|(row, value)| {
        row.contains(&hex) || value.windows(name.len()).any(|part| part == name)
    });
    rows
}

#[tokio::test]
async fn every_message_of_the_ended_network_ends_in_its_own_state_and_no_other_network_changes() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let shown = TextId::from_bytes([5; 16]);
    let sent_ms = alice.profile.clock_millis().unwrap();
    let text = send_id_at(&bob, &mut alice, b"to alice", shown, sent_ms).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let mut second = run.second().await;
    run.post.hold(vec![text]);
    assert!(run.inbox.poll().await.unwrap().is_some());
    run.post.hold(Vec::new());
    assert!(matches!(entry(&alice, &bob, &shown), Some(Seen::Owed(_))));
    // In the second network: a copy that a node took and one that none took.
    let mut in_second = Vec::new();
    for answer in [Ok(()), refusal()] {
        run.mesh.answer_intros([answer]);
        let sent = run
            .messenger
            .send(&mut second.inbox, &run.card, &second.network, b"in second")
            .await;
        in_second.push(sent.unwrap().copies()[0].id);
    }
    // In the first: the copy of the scene, sealed again, one that a node took, one that none took,
    // a queued message with no text, a kept text and an unsent one.
    let an_hour = Duration::from_hours(1);
    run.pass(WAIT.checked_sub(an_hour).unwrap());
    let taken = run
        .messenger
        .send(&mut run.inbox, &run.card, &run.network, b"taken");
    let taken = taken.await.unwrap().copies()[0].id;
    run.pass(an_hour);
    run.mesh.answer_intros([refusal(), refusal()]);
    assert_eq!(counts(&run.resend().await), (0, 1, 0, 0));
    let resealed = Some(CoreState::Queued(CopyKind::Message(Round::Reseal)));
    assert_eq!(run.core(), resealed);
    let queued = run.queue(b"queued", false).await;
    let control = plant_mailbox_copy(&alice, &bob).id;
    let kept = keep(&run, &run.network, b"kept");
    store_unsent(&run, &run.network, b"unsent");
    let kept_in_second = keep(&run, &second.network, b"kept in second");
    store_unsent(&run, &second.network, b"unsent in second");
    let state = |id: &CoreMessageId| alice.profile.copy_state(id).unwrap().unwrap();
    assert_eq!(
        state(&taken.to_core()),
        CoreState::AwaitingAck(Round::First)
    );
    let (before, of_second) = (
        alice.profile.rows_for_a_test(),
        rows_naming(&alice, b"second"),
    );
    assert!(of_second.len() >= 6, "{}", of_second.len());
    let (requests, reads) = (run.requests(), run.reads());

    let ended = run.messenger.end_network(&run.network, false).unwrap();

    assert_eq!((ended.unsent_texts, ended.copies), (1, 5));
    assert_eq!((ended.networks_left, ended.revocation_waits), (1, false));
    assert_eq!((run.requests(), run.reads()), (requests, reads));
    assert_eq!(
        run.core(),
        Some(CoreState::Sent),
        "a node took the first copy"
    );
    assert_eq!(state(&taken.to_core()), CoreState::Sent);
    let not_known = dropped(DropReason::NetworkEndedQueued);
    assert_eq!(state(&queued.to_core()), not_known);
    assert_eq!(state(&control), not_known);
    assert_eq!(state(&kept), dropped(DropReason::NetworkEndedUnsent));
    assert_eq!(
        run.state_of(&queued),
        Some(DeliveryState::Dropped(DroppedReason::NetworkEndedQueued))
    );
    let shown_now = entry(&alice, &bob, &shown);
    assert!(
        matches!(shown_now, Some(Seen::Shown { .. })),
        "nothing owed"
    );
    assert!(
        rows_naming(&alice, b"second") == of_second,
        "no row of the second network changed"
    );
    let after = alice.profile.rows_for_a_test();
    for family in ["history.", "session.", "contact", "correspondent", "grant."] {
        let of = |rows: &[(String, Vec<u8>)]| {
            let mut rows = rows.to_vec();
            rows.retain(|(name, _)| name.starts_with(family));
            rows
        };
        assert!(of(&before) == of(&after), "{family}");
    }

    // The second network goes on: what waits there is sent.
    run.pass(PAST_THE_WAIT);
    assert_eq!(run.resend_in(&mut second).await.sent(), 2);
    assert_eq!(state(&kept_in_second), CoreState::AwaitingAck(Round::First));
    for id in in_second {
        assert_eq!(run.state_of(&id), Some(DeliveryState::Sent));
    }
}

/// The error of a call that must have failed.
#[track_caller]
fn refused<T>(answer: Result<T, SdkError>) -> SdkError {
    answer.err().expect("the call is refused")
}

/// Every call of `run` in its first network with the receiver it holds is refused, asks no node and
/// changes no row.
async fn assert_every_call_is_refused(run: &mut Scene<'_>, unsent: Option<crate::HistoryRowId>) {
    let (rows, asked) = (
        run.alice.profile.rows_for_a_test(),
        (run.requests(), run.reads()),
    );
    let (messenger, inbox) = (&run.messenger, &mut run.inbox);

    let resent = messenger.resend_queued(inbox, &run.account, &run.card, &run.network);
    let mut refusals = vec![refused(resent.await)];
    refusals.push(refused(inbox.poll().await));
    let sent = messenger.send(inbox, &run.card, &run.network, b"x");
    refusals.push(refused(sent.await));
    if let Some(unsent) = unsent {
        let sent = messenger.send_unsent(inbox, &run.card, unsent);
        refusals.push(refused(sent.await));
    }

    for (index, refusal) in refusals.into_iter().enumerate() {
        assert_eq!(refusal, SdkError::NetworkNotInUse, "call {index}");
    }
    assert_eq!((run.requests(), run.reads()), asked, "no node is asked");
    assert!(
        run.alice.profile.rows_for_a_test() == rows,
        "no row changed"
    );
}

#[tokio::test]
async fn a_receiver_that_was_open_is_refused_after_the_end_and_after_a_new_use() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.messenger.end_network(&run.network, false).unwrap();

    assert_every_call_is_refused(&mut run, None).await;
    let (rows, asked) = (alice.profile.rows_for_a_test(), run.requests());
    let connections = run.mesh.connections();
    let opened = run.messenger.publish_inbox(&run.network, &roles()).await;
    assert_eq!(refused(opened), SdkError::NetworkNotInUse);
    let account = run.account.as_crypto();
    let stored = alice
        .profile
        .store_unsent(account, &run.network, b"x", None);
    assert_eq!(refused(stored), SdkError::NetworkNotInUse);
    let rotated = run
        .messenger
        .run_due_rotations(&run.network, &roles())
        .await;
    rotated.expect("there is nothing to rotate");
    assert_eq!(
        (run.requests(), run.mesh.connections()),
        (asked, connections)
    );
    assert!(
        alice.profile.rows_for_a_test() == rows,
        "an open undoes no end"
    );

    let again = run.messenger.use_network_again(&run.network).unwrap();
    assert_eq!(again, NetworkUse::Again);
    let unsent = store_unsent(&run, &run.network, b"unsent");
    assert_every_call_is_refused(&mut run, Some(unsent)).await;
    // The control: a receiver of the new use works.
    let opened = run.messenger.publish_inbox(&run.network, &roles()).await;
    run.inbox = opened.unwrap();
    assert!(run.inbox.poll().await.unwrap().is_none());
    let intros = run.intros();
    let sent = run
        .messenger
        .send(&mut run.inbox, &run.card, &run.network, b"after")
        .await
        .unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(run.intros(), intros + 1);
}

/// A card would lead others to a mailbox that nobody reads, and a kept text would have no inbox to
/// go out with. The error names the end, not an inbox that was never opened.
#[tokio::test]
async fn an_ended_network_gives_no_card_and_keeps_no_text_that_was_read_before_the_end() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let roles = roles();
    let card = || run.messenger.contact_card(&run.network, &roles);
    card().await.expect("a network in use has a card");
    let row = store_unsent(&run, &run.network, b"unsent");
    let account = &run.account;
    let unsent = run.messenger.read_unsent(account.as_bytes(), row).unwrap();
    run.messenger.end_network(&run.network, false).unwrap();
    let asked = || (run.requests(), run.mesh.connections());
    let (rows, before) = (alice.profile.rows_for_a_test(), asked());

    let made = card().await;
    let kept = run.messenger.keep_text(account.as_crypto(), &unsent);

    assert_eq!(made.err(), Some(SdkError::NetworkNotInUse));
    assert_eq!(kept.err(), Some(SdkError::NetworkNotInUse));
    assert_eq!(asked(), before, "no node is asked");
    assert!(alice.profile.rows_for_a_test() == rows, "no row changed");
}

#[tokio::test]
async fn a_text_that_was_shown_before_the_end_is_not_shown_again_after_a_new_use() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let id = TextId::from_bytes([5; 16]);
    let sent_ms = alice.profile.clock_millis().unwrap();
    let first = send_id_at(&bob, &mut alice, b"to alice", id, sent_ms).await;
    let again = send_id_at(&bob, &mut alice, b"to alice", id, sent_ms).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.post.hold(vec![first]);
    assert!(run.inbox.poll().await.unwrap().is_some());
    let of_bob = |run: &Scene<'_>| {
        let mut texts = texts_of(run.alice, &bob);
        texts.retain(|(_, direction)| *direction == Direction::Received);
        texts.len()
    };
    assert_eq!(of_bob(&run), 1);

    run.messenger.end_network(&run.network, false).unwrap();
    run.messenger.use_network_again(&run.network).unwrap();
    run.post.hold(vec![again]);
    let opened = run.messenger.publish_inbox(&run.network, &roles()).await;
    run.inbox = opened.unwrap();
    let shown = run.inbox.poll().await.unwrap();

    assert!(!matches!(shown, Some(InboxOutcome::Message(..))));
    assert_eq!(of_bob(&run), 1, "the text is there once");
}

/// Where a call waits, or is between two steps, while the use of its network ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum During {
    /// This connection to a directory opens, counted from 1.
    Connect(usize),
    /// This directory request is out, counted from 1.
    Request(usize),
    /// Between the seal and the transaction that stores it.
    Commit,
}

impl During {
    /// Each step of a call that opens and makes as many as `asked` says.
    fn each_step((connections, requests): (usize, usize)) -> impl Iterator<Item = Self> {
        let connections = (1..=connections).map(Self::Connect);
        let requests = (1..=requests).map(Self::Request);
        connections.chain(requests).chain([Self::Commit])
    }
}

/// The profile of Alice, held by a hook of the test as well as by a messenger, so the use of its
/// network can end in the middle of a call, as another command of the program ends it.
struct Shared {
    profile: Rc<crate::Profile>,
    mesh: Mesh,
    directory: Arc<std::sync::Mutex<MemoryDirectory>>,
    directory_up: Arc<AtomicBool>,
    card: ContactCard,
    network: SdkNetworkId,
}

impl Shared {
    fn of(alice: &Party, bob: &Party, node: OneNode) -> Self {
        Self {
            profile: Rc::new(OtherHandle::of(alice, bob).profile),
            mesh: node.mesh,
            directory: node.directory,
            directory_up: Arc::new(AtomicBool::new(true)),
            card: card_at(bob, 1),
            network: SdkNetworkId::from_proto(public()),
        }
    }

    /// A messenger on `profile` that waits for nothing yet, and its inbox in the network.
    async fn opened<'a>(&self, profile: &'a crate::Profile) -> (Messenger<'a, Watched>, Inbox<'a>) {
        let watched = Watched {
            node: OneNode {
                directory: Arc::clone(&self.directory),
                mesh: self.mesh.clone(),
            },
            reads: Arc::new(AtomicUsize::new(0)),
            directory_up: Arc::clone(&self.directory_up),
            directory_budget: Arc::new(AtomicUsize::new(usize::MAX)),
            post: OwnPost::default(),
        };
        let messenger = Messenger::new(watched, profile, Arc::new(SystemClock)).unwrap();
        let inbox = messenger.publish_inbox(&self.network, &roles()).await;
        (messenger, inbox.unwrap())
    }

    /// What ends the use of the network once, and with `again` begins a new one at once.
    fn ending(&self, again: bool) -> impl FnMut() + use<> {
        let network = self.network.clone();
        let mut profile = Some(Rc::clone(&self.profile));
        move || {
            if let Some(profile) = profile.take() {
                profile.end_network(&network, false).unwrap();
                if again {
                    let used = profile.use_network_again(&network, &SystemClock);
                    assert_eq!(used, Ok(NetworkUse::Again));
                }
            }
        }
    }
}

/// What the nodes were asked during a call in which the use of the network ended.
#[derive(Default)]
struct Asked {
    /// The connections to a directory that opened, and the directory requests.
    connections: Cell<usize>,
    requests: Cell<usize>,
    /// The same numbers at the end of the use; `None` while it lasts.
    at_the_end: Cell<Option<(usize, usize)>>,
}

impl Asked {
    fn end(&self, ends: &RefCell<impl FnMut()>) {
        if self.at_the_end.get().is_none() {
            ends.borrow_mut()();
            self.at_the_end.set(Some(self.so_far()));
        }
    }

    fn so_far(&self) -> (usize, usize) {
        (self.connections.get(), self.requests.get())
    }

    /// Asserts that the use ended, and that after it no connection was opened and no node was asked.
    /// The commit comes after every connection and request of a call, whose numbers are `in_all`.
    #[track_caller]
    fn assert_nothing_after_the_end(&self, during: During, in_all: (usize, usize)) {
        let asked = self.so_far();
        let at_the_end = self.at_the_end.get();
        assert_eq!(at_the_end, Some(asked), "{during:?}: at the end");
        if during == During::Commit {
            assert_eq!(asked, in_all, "every step is tried");
        }
    }
}

/// Runs `call` while the use of the network ends `during` it.
async fn with_the_end<T>(
    during: During,
    ends: impl FnMut() + 'static,
    call: impl Future<Output = T>,
) -> (T, Rc<Asked>) {
    let (asked, ends) = (Rc::new(Asked::default()), Rc::new(RefCell::new(ends)));
    let _commit = test_hook::set({
        let (asked, ends) = (Rc::clone(&asked), Rc::clone(&ends));
        move || {
            if during == During::Commit {
                asked.end(&ends);
            }
        }
    });
    let _connect = set_before_directory({
        let (asked, ends) = (Rc::clone(&asked), Rc::clone(&ends));
        move || {
            asked.connections.update(|count| count + 1);
            if during == During::Connect(asked.connections.get()) {
                asked.end(&ends);
            }
        }
    });
    let _request = set_before_answer({
        let asked = Rc::clone(&asked);
        move |_| {
            asked.requests.update(|count| count + 1);
            if during == During::Request(asked.requests.get()) {
                asked.end(&ends);
            }
        }
    });
    (call.await, asked)
}

#[tokio::test]
async fn a_send_under_way_when_the_use_ends_stores_nothing_and_asks_no_node() {
    let in_all = (2, 5);
    for during in During::each_step(in_all) {
        for again in [false, true] {
            let clock = start();
            let (alice, bob, node) = parties(&clock).await;
            let shared = Shared::of(&alice, &bob, node);
            let network = shared.network.clone();
            let (messenger, mut inbox) = shared.opened(&shared.profile).await;
            let ends = shared.ending(again);

            let send = messenger.send(&mut inbox, &shared.card, &network, b"to bob");
            let (answer, asked) = Box::pin(with_the_end(during, ends, send)).await;

            let context = format!("{during:?}, used again: {again}");
            asked.assert_nothing_after_the_end(during, in_all);
            assert_eq!(refused(answer), SdkError::NetworkNotInUse, "{context}");
            assert_eq!(shared.mesh.intro_attempts(), 0, "{context}");
            assert_eq!(shared.mesh.all_put_attempts(), 0, "{context}");
            assert_eq!(texts_of(&alice, &bob), [], "{context}");
            let left: Vec<String> = alice
                .profile
                .rows_for_a_test()
                .into_iter()
                .map(|(name, _)| name)
                .filter(|name| name.starts_with("outbox.") || name.starts_with("session."))
                .collect();
            assert_eq!(left, [""; 0], "{context}");
        }
    }
}

#[tokio::test]
async fn a_kept_text_under_way_when_the_use_ends_keeps_the_state_of_the_end() {
    let in_all = (2, 5);
    for during in During::each_step(in_all) {
        for again in [false, true] {
            let clock = start();
            let (alice, bob, node) = parties(&clock).await;
            let shared = Shared::of(&alice, &bob, node);
            let network = shared.network.clone();
            let (messenger, mut inbox) = shared.opened(&shared.profile).await;
            messenger
                .confirm_senders(&network, &shared.card)
                .await
                .unwrap();
            shared.profile.accept_request_for_a_test(&bob.account_id());
            shared.directory_up.store(false, Ordering::SeqCst);
            let sent = messenger
                .send(&mut inbox, &shared.card, &network, b"kept")
                .await;
            let id = sent.unwrap().copies()[0].id;
            assert_eq!(
                messenger.outbox_state(&id).unwrap(),
                Some(DeliveryState::Pending)
            );
            shared.directory_up.store(true, Ordering::SeqCst);
            drop((messenger, inbox));
            let (messenger, mut inbox) = shared.opened(&shared.profile).await;
            let (ends, account) = (
                shared.ending(again),
                SdkAccountId::from_crypto(bob.account_id()),
            );

            let resend = messenger.resend_queued(&mut inbox, &account, &shared.card, &network);
            let (answer, asked) = Box::pin(with_the_end(during, ends, resend)).await;

            let context = format!("{during:?}, used again: {again}");
            asked.assert_nothing_after_the_end(during, in_all);
            assert_eq!(answer.err(), Some(SdkError::NetworkNotInUse), "{context}");
            assert_eq!(shared.mesh.intro_attempts(), 0, "{context}");
            assert_eq!(
                messenger.outbox_state(&id).unwrap(),
                Some(DeliveryState::Dropped(DroppedReason::NetworkEndedUnsent)),
                "{context}"
            );
            assert_eq!(alice.session_row_count(), 0, "{context}");
        }
    }
}

#[tokio::test]
async fn the_next_node_of_a_card_is_not_dialled_after_the_end() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let shared = Shared::of(&alice, &bob, node);
    let network = shared.network.clone();
    let (messenger, mut inbox) = shared.opened(&shared.profile).await;
    let card = card_of_two_intro_nodes(&bob);
    shared.directory_up.store(false, Ordering::SeqCst);
    let ends = shared.ending(false);

    let send = messenger.send(&mut inbox, &card, &network, b"to bob");
    let (answer, asked) = Box::pin(with_the_end(During::Connect(1), ends, send)).await;

    assert_eq!(asked.so_far(), (1, 0), "the connections and the requests");
    assert_eq!(refused(answer), SdkError::NetworkNotInUse);
}

#[tokio::test]
async fn the_next_node_of_a_queued_copy_is_not_dialled_after_the_end() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let shared = Shared::of(&alice, &bob, node);
    let network = shared.network.clone();
    let card = card_of_two_intro_nodes(&bob);
    let (messenger, mut inbox) = shared.opened(&shared.profile).await;
    shared.mesh.answer_intros([refusal(), refusal()]);
    let sent = messenger.send(&mut inbox, &card, &network, b"to bob").await;
    let id = sent.unwrap().copies()[0].id;
    assert_eq!(
        messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Queued)
    );
    drop((messenger, inbox));
    let (messenger, mut inbox) = shared.opened(&shared.profile).await;
    let dials = Rc::new(Cell::new(0));
    let _dial = set_before_outbound({
        let (dials, mesh) = (Rc::clone(&dials), shared.mesh.clone());
        let mut ends = shared.ending(false);
        move || {
            dials.update(|count| count + 1);
            // No node answers the dial, so the copy would go on to the next one.
            for index in [2, 3] {
                mesh.silence(&node_address(index));
            }
            ends();
        }
    });

    let account = SdkAccountId::from_crypto(bob.account_id());
    let answer = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await;

    assert_eq!(dials.get(), 1);
    assert_eq!(answer.err(), Some(SdkError::NetworkNotInUse));
    assert_eq!(
        messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Dropped(DroppedReason::NetworkEndedQueued))
    );
}

#[tokio::test]
async fn a_copy_whose_connection_opens_while_the_use_ends_is_not_sent() {
    for by_put in [false, true] {
        for again in [false, true] {
            let clock = start();
            let (alice, bob, node) = parties(&clock).await;
            let shared = Shared::of(&alice, &bob, node);
            let network = shared.network.clone();
            let (messenger, mut inbox) = shared.opened(&shared.profile).await;
            if by_put {
                keep_grant_of(&alice, &bob);
            }
            let hook = set_before_outbound(shared.ending(again));

            let sent = messenger.send(&mut inbox, &shared.card, &network, b"to bob");
            let sent = sent.await.unwrap();
            drop(hook);

            let context = format!("by put: {by_put}, used again: {again}");
            let not_sent = matches!(
                sent.devices(),
                [(_, Delivery::Failed(SdkError::NetworkNotInUse))]
            );
            assert!(not_sent, "{context}: {sent:?}");
            assert_eq!(shared.mesh.intro_attempts(), 0, "{context}");
            assert_eq!(shared.mesh.all_put_attempts(), 0, "{context}");
            // The seal was stored before the end, which ended its copy.
            assert_eq!(
                messenger.outbox_state(&sent.copies()[0].id).unwrap(),
                Some(DeliveryState::Dropped(DroppedReason::NetworkEndedQueued)),
                "{context}"
            );
            assert_eq!(texts_of(&alice, &bob).len(), 1, "{context}");
        }
    }
}
