// SPDX-License-Identifier: AGPL-3.0-only
//! The life of the chat runtime on a recording double of the account: the
//! open, the tries of an open whose node is away (`reopen`), the receive loop
//! and what a command of the person does to it (`person`), a node that hands over
//! only a part of the messages (`partly`), the rotation tick, the daily renewal of the own
//! username (`renewal`), a message that was not sent (`unsent`) and the quit, each as the calls
//! the account sees. The library cannot run these without a node; the same
//! run on a real node is in `tests/chat_backend.rs`.
//!
//! The tests run on a paused clock: time moves only when every task waits, so
//! each instant is exact and no load of the host changes a result.

mod account_at;
mod held;
mod own_node;
mod partly;
mod person;
mod renewal;
mod reopen;
mod silent;
mod unsent;

use std::future::Future;
use std::time::Duration;

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, InboxOutcome, NetworkId, NodeRoles, RecheckSettings};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::task::LocalSet;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::recording::{Call, INBOX, Recording};
use crate::backend::chat::calls::roles_of;
use crate::backend::chat::open::{begin, spawn_once};
use crate::backend::chat::reopen::Place;
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of};
use crate::backend::chat::thread::shut_down;
use crate::backend::chat::timing::{BACKOFF_START, FALLBACK_POLL_INTERVAL, RECEIVE_WINDOW};
use crate::backend::connector::public_network;
use crate::backend::settings::{LibrarySettings, parse};
use crate::port::chat::{ChatEvent, LinkState, MessageText};
use crate::port::devices::RemovalWait;

/// The node of the double: the library reads it as a name only.
const NODE: &str = "/ip4/127.0.0.1/tcp/4003";

/// The period of the rotation tick in the tests.
const PERIOD: Duration = Duration::from_millis(100);

/// The period of a tick that never comes within a test: the tests of the loop
/// look at the reads alone.
const NO_TICK: Duration = Duration::from_secs(3600);

/// The longest a test waits for a call that must come.
const PATIENCE: Duration = Duration::from_secs(10);

/// Runs `test` on a runtime of its own with a local set, as the chat runtime
/// thread does.
fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, test);
}

/// A runtime that holds the account `double`, handed over and not started.
struct Rig {
    double: Recording,
    shared: SharedState<Recording>,
    events: UnboundedReceiver<ChatEvent>,
    network: NetworkId,
    roles: NodeRoles,
}

impl Rig {
    fn new(double: Recording) -> Self {
        Self::with_library(
            double,
            LibrarySettings::defaults().expect("the defaults are taken"),
        )
    }

    /// As [`Self::new`], with the values `library`.
    fn with_library(double: Recording, library: LibrarySettings) -> Self {
        let (events_out, events) = mpsc::unbounded_channel();
        let shared = Shared::<Recording>::new(events_out, library);
        shared.borrow_mut().session = Some(ChatSession::new(
            double.clone(),
            NODE.to_owned(),
            super::recording::own(9),
        ));
        Self {
            double,
            shared,
            events,
            network: public_network().expect("the public network id is valid"),
            roles: roles_of(NODE).expect("one node gives roles"),
        }
    }

    /// Where the account opens.
    fn place(&self) -> Place {
        Place {
            network: self.network.clone(),
            roles: self.roles.clone(),
            node: NODE.to_owned(),
        }
    }

    /// The open as `start` makes it, up to the inbox.
    async fn begin(&self) -> u8 {
        begin(&self.shared, &self.double, &self.place())
            .await
            .expect("the open works")
    }

    /// Starts the loop and the rotation tick; `false` when they run already.
    fn spawn(&self, period: Duration) -> bool {
        spawn_once(
            &self.shared,
            &self.double,
            &self.network,
            &self.roles,
            INBOX,
            period,
        )
    }

    /// How many calls of the kind `kind` the double saw.
    fn count(&self, kind: &Call) -> usize {
        self.double.count(kind)
    }
}

/// Waits until `done` holds, polling; fails after [`PATIENCE`].
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let waited = tokio::time::timeout(PATIENCE, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "waited for {what} in vain");
}

/// The kind of a rotation call, for counting.
fn rotation() -> Call {
    Call::Rotations
}

/// The kind of a read of the inbox of the double, for counting.
fn read() -> Call {
    Call::Receive {
        inbox: INBOX,
        window: RECEIVE_WINDOW,
        interval: FALLBACK_POLL_INTERVAL,
    }
}

#[test]
fn the_open_starts_the_recheck_runs_the_rotations_then_opens_the_inbox() {
    run(async {
        let rig = Rig::new(Recording::default());
        assert_eq!(rig.begin().await, INBOX);
        assert_eq!(
            rig.double.calls(),
            [
                Call::StartRecheck(RecheckSettings::default()),
                Call::Rotations,
                Call::PublishInbox,
            ]
        );
    });
}

#[test]
fn the_recheck_minutes_of_the_settings_file_reach_the_library() {
    run(async {
        let settings = parse(b"recheck_min_minutes = 10\nrecheck_max_minutes = 30\n")
            .expect("the minutes are in range");
        let library = LibrarySettings::of(&settings).expect("the library takes it");
        let rig = Rig::with_library(Recording::default(), library);
        rig.begin().await;
        let wanted =
            RecheckSettings::new(Duration::from_mins(10), Duration::from_mins(30)).expect("valid");
        assert_ne!(wanted, RecheckSettings::default());
        assert_eq!(rig.double.calls()[0], Call::StartRecheck(wanted));
    });
}

#[test]
fn an_open_tried_again_keeps_its_recheck_and_inbox_and_runs_the_rotations_again() {
    run(async {
        let rig = Rig::new(Recording::default());
        rig.begin().await;
        assert_eq!(rig.begin().await, INBOX);
        assert_eq!(
            rig.double.calls(),
            [
                Call::StartRecheck(RecheckSettings::default()),
                Call::Rotations,
                Call::PublishInbox,
                Call::Rotations,
            ]
        );
    });
}

#[test]
fn the_loop_reads_the_inbox_in_windows_and_confirms_what_it_took() {
    run(async {
        let message = InboxOutcome::UnconfirmedMessage(Zeroizing::new(b"hi".to_vec()));
        let mut rig = Rig::new(Recording::answering(vec![Ok(message)]));
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.count(&read()) == 2).await;
        assert_eq!(
            rig.double.calls(),
            [read(), Call::ConfirmDelivered(INBOX), read()]
        );
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::Unnamed {
                text: MessageText::new("hi".to_owned())
            })
        );
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn a_message_of_a_request_is_taken_from_the_node_and_tells_only_that_the_list_changed() {
    run(async {
        let kept = InboxOutcome::MessageRequest {
            account: super::recording::account(7),
        };
        let mut rig = Rig::new(Recording::answering(vec![Ok(kept)]));
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.count(&read()) == 2).await;
        assert_eq!(
            rig.double.calls(),
            [read(), Call::ConfirmDelivered(INBOX), read()]
        );
        // The event names who wrote: only the texts of that request are read again.
        let from = Some(key_of(&super::recording::account(7)));
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::RequestsChanged { from })
        );
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn a_message_with_no_text_tells_the_ui_only_that_the_requests_may_have_changed() {
    run(async {
        let mut rig = Rig::new(Recording::answering(vec![Ok(InboxOutcome::Control)]));
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.count(&read()) == 2).await;
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::RequestsChanged { from: None })
        );
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn a_read_that_gave_a_message_is_followed_by_the_next_read_at_the_same_instant() {
    run(async {
        let message = InboxOutcome::UnconfirmedMessage(Zeroizing::new(b"hi".to_vec()));
        let rig = Rig::new(Recording::answering(vec![Ok(message)]));
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.count(&read()) == 2).await;
        let reads = rig.double.times_of(&read());
        assert_eq!(reads[1], reads[0]);
    });
}

#[test]
fn a_read_whose_window_ended_with_no_message_is_followed_by_the_next_read_at_once() {
    run(async {
        let idle = || Err(HandleError::Sdk(SdkError::NothingReceived));
        let rig = Rig::new(Recording::answering(vec![idle(), idle()]));
        assert!(rig.spawn(NO_TICK));
        until("the third read", || rig.count(&read()) == 3).await;
        let reads = rig.double.times_of(&read());
        assert_eq!(reads[1], reads[0]);
        assert_eq!(reads[2], reads[1]);
    });
}

#[test]
fn every_read_asks_with_the_fallback_interval_and_the_window() {
    run(async {
        let message = InboxOutcome::UnconfirmedMessage(Zeroizing::new(b"hi".to_vec()));
        let idle = Err(HandleError::Sdk(SdkError::NothingReceived));
        let rig = Rig::new(Recording::answering(vec![Ok(message), idle]));
        assert!(rig.spawn(NO_TICK));
        until("the third read", || rig.count(&read()) == 3).await;
        let asked: Vec<(Duration, Duration)> = rig
            .double
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                Call::Receive {
                    window, interval, ..
                } => Some((window, interval)),
                _ => None,
            })
            .collect();
        assert_eq!(asked, [(RECEIVE_WINDOW, FALLBACK_POLL_INTERVAL); 3]);
    });
}

#[test]
fn a_node_that_gives_no_answer_is_asked_again_only_after_the_pause() {
    run(async {
        let silent = || Err(HandleError::ReceiveWaitTooLong);
        let rig = Rig::new(Recording::answering(vec![silent(), silent()]));
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.count(&read()) == 2).await;
        let reads = rig.double.times_of(&read());
        assert_eq!(reads[1] - reads[0], BACKOFF_START);
    });
}

#[test]
fn a_removed_device_ends_the_loop_and_tells_the_ui() {
    run(async {
        let removed = Err(HandleError::Sdk(SdkError::OwnDeviceRemoved));
        let mut rig = Rig::new(Recording::answering(vec![removed]));
        assert!(rig.spawn(NO_TICK));
        until("the first read", || rig.count(&read()) == 1).await;
        tokio::time::sleep(PERIOD * 2).await;
        assert_eq!(rig.count(&read()), 1);
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::Link(LinkState::DeviceRemoved))
        );
    });
}

#[test]
fn the_rotations_stop_when_the_loop_ended_because_the_account_cannot_be_read() {
    run(async {
        let removed = Err(HandleError::Sdk(SdkError::OwnDeviceRemoved));
        let rig = Rig::new(Recording::answering(vec![removed]));
        assert!(rig.spawn(PERIOD));
        tokio::time::sleep(PERIOD * 5).await;
        assert_eq!(rig.count(&read()), 1);
        assert_eq!(rig.count(&rotation()), 0);
    });
}

#[test]
fn a_read_of_an_inbox_the_library_does_not_know_is_tried_again_and_closes_nothing() {
    run(async {
        let unknown = || Err(HandleError::UnknownReceiver);
        let double = Recording::answering(vec![unknown(), unknown()]);
        let mut rig = Rig::new(double);
        assert!(rig.spawn(PERIOD));
        until("the third read", || rig.count(&read()) == 3).await;
        // It pauses as after any other error, and opens no other inbox.
        let reads = rig.double.times_of(&read());
        assert_eq!(reads[1] - reads[0], BACKOFF_START);
        assert_eq!(reads[2] - reads[1], BACKOFF_START * 2);
        assert_eq!(rig.count(&Call::PublishInbox), 0);
        // The account is not shown as closed, and its ticks run on.
        assert_eq!(rig.events.try_recv().ok(), None);
        let rounds = rig.count(&rotation());
        tokio::time::sleep(PERIOD * 2).await;
        assert!(rig.count(&rotation()) > rounds);
    });
}

#[test]
fn the_loop_starts_once() {
    run(async {
        let rig = Rig::new(Recording::default());
        assert!(rig.spawn(NO_TICK));
        assert!(!rig.spawn(NO_TICK));
        until("the first read", || rig.count(&read()) == 1).await;
        tokio::time::sleep(PERIOD * 2).await;
        assert_eq!(rig.count(&read()), 1);
    });
}

#[test]
fn the_first_rotation_of_the_tick_comes_a_period_after_the_start() {
    run(async {
        let rig = Rig::new(Recording::default());
        let started = Instant::now();
        rig.spawn(PERIOD);
        tokio::time::sleep(PERIOD / 2).await;
        assert_eq!(rig.count(&rotation()), 0);
        until("the first rotation", || rig.count(&rotation()) == 1).await;
        assert_eq!(rig.double.times_of(&rotation())[0] - started, PERIOD);
    });
}

#[test]
fn the_period_of_the_rotations_does_not_grow_by_the_work_of_a_round() {
    run(async {
        let double = Recording::default();
        // A sleep after each round would put the fifth at 100 + 4 * 180 ms.
        double.rotations_take(PERIOD * 4 / 5);
        let rig = Rig::new(double);
        let started = Instant::now();
        rig.spawn(PERIOD);
        until("the fifth rotation", || rig.count(&rotation()) == 5).await;
        assert_eq!(rig.double.times_of(&rotation())[4] - started, PERIOD * 5);
    });
}

#[test]
fn a_lock_or_a_quit_stops_the_loop_and_the_tick_and_calls_nothing_before_the_close() {
    run(async {
        let rig = Rig::new(Recording::default());
        rig.begin().await;
        rig.spawn(PERIOD);
        until("two ticks", || rig.count(&rotation()) == 3).await;
        let before = rig.double.calls().len();
        shut_down(&rig.shared).await;
        let calls = rig.double.calls();
        // A call before the close would wait behind the command that runs.
        assert_eq!(calls[before..], [Call::Close, Call::Closed]);
        assert!(rig.shared.borrow().session.is_none());
        // Nothing runs after the quit: no tick, no read.
        tokio::time::sleep(PERIOD * 3).await;
        assert_eq!(rig.double.calls(), calls);
    });
}

#[test]
fn an_account_that_was_never_started_is_closed_at_the_quit() {
    run(async {
        let rig = Rig::new(Recording::default());
        shut_down(&rig.shared).await;
        assert_eq!(rig.double.calls(), [Call::Close, Call::Closed]);
    });
}

#[test]
fn each_round_tells_why_a_removal_waits_and_once_more_when_nothing_waits() {
    run(async {
        let double = Recording::default();
        let mut rig = Rig::new(double.clone());
        rig.spawn(PERIOD);
        let mut told = async |rounds: u32| {
            tokio::time::sleep(PERIOD * rounds).await;
            std::iter::from_fn(|| rig.events.try_recv().ok()).collect::<Vec<_>>()
        };
        // Between two ticks from here on.
        tokio::time::sleep(PERIOD / 2).await;
        assert_eq!(told(3).await, []);
        let both = vec![RemovalWait::ContactsNotTold, RemovalWait::NoAnswer];
        double.removal_waits_for(both.clone());
        let event = ChatEvent::RemovalWaits(both);
        assert_eq!(told(2).await, [event.clone(), event.clone()]);
        // A read that fails says nothing, and is no end of the wait.
        double.removal_cannot_be_read_once();
        assert_eq!(told(1).await, []);
        assert_eq!(told(1).await, [event]);
        double.removal_waits_for(Vec::new());
        assert_eq!(told(3).await, [ChatEvent::RemovalWaits(Vec::new())]);
    });
}

#[test]
fn a_wait_the_page_was_told_of_is_ended_by_the_next_round_that_finds_none() {
    run(async {
        let mut rig = Rig::new(Recording::default());
        if let Some(session) = rig.shared.borrow_mut().session.as_mut() {
            // As the read of the devices leaves it when a removal waits.
            session.removal_told = vec![RemovalWait::NoAnswer];
        }
        rig.spawn(PERIOD);
        tokio::time::sleep(PERIOD * 2 + PERIOD / 2).await;
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::RemovalWaits(Vec::new()))
        );
        assert_eq!(rig.events.try_recv().ok(), None);
    });
}
