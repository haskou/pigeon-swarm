// SPDX-License-Identifier: AGPL-3.0-only
//! An account whose node is away at the start: it is opened again by itself,
//! slowly, and by the person at once.

use std::cell::Cell;
use std::rc::Rc;

use super::own_node::rig_on_stored;
use super::*;
use crate::backend::chat::mapping::no_inbox_fault;
use crate::backend::chat::own_node::NotItself;
use crate::backend::chat::reopen::press;
use crate::backend::chat::timing::BACKOFF_MAX;
use crate::port::chat::{NodeAnswer, SendFault, StartFault};

/// The node does not answer.
const AWAY: Option<NotItself> = Some(NotItself::Fault(StartFault::Unreachable));

/// How often the tries opened the account.
type Opened = Rc<Cell<usize>>;

impl Rig {
    /// A start of the person. The loop and the tick start once the inbox is
    /// open; `opened` counts the times that the tries opened it.
    async fn press(&self, opened: &Opened) -> Result<u8, StartFault> {
        let (shared, double, place) = (
            Rc::clone(&self.shared),
            self.double.clone(),
            self.place.clone(),
        );
        let count = Rc::clone(opened);
        let go_on = move |rid| {
            count.set(count.get() + 1);
            assert!(spawn_once(
                &shared,
                &double,
                &place.network,
                &place.roles,
                rid,
                NO_TICK
            ));
        };
        let start = begin(&self.shared, &self.double, &self.place);
        press(&self.shared, &self.double, self.place.clone(), go_on, start).await
    }

    /// The node is away, and a start of the person found that out.
    async fn away(&self) -> Opened {
        let opened = Opened::default();
        self.double.node_is_away(AWAY);
        assert_eq!(self.press(&opened).await, Err(StartFault::Unreachable));
        opened
    }

    /// Why a send has no inbox to go out of; none when it has one.
    fn no_inbox(&self) -> Option<SendFault> {
        let state = self.shared.borrow();
        state.session.as_ref().expect("a session").inbox().err()
    }

    /// Every event so far.
    fn events_so_far(&mut self) -> Vec<ChatEvent> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }
}

/// The seconds from `started` to each of `times`.
fn seconds(started: Instant, times: &[Instant]) -> Vec<u64> {
    times.iter().map(|at| (*at - started).as_secs()).collect()
}

#[test]
fn a_node_that_is_away_is_asked_after_growing_pauses_that_have_an_upper_bound() {
    run(async {
        let mut rig = Rig::new(Recording::default());
        let started = Instant::now();
        let opened = rig.away().await;
        tokio::time::sleep(Duration::from_secs(125)).await;
        let asked = rig.double.asked_node();
        assert_eq!(seconds(started, &asked), [0, 1, 3, 7, 15, 31, 61, 91, 121]);
        assert_eq!(BACKOFF_MAX, Duration::from_secs(30));
        // The library is asked for nothing that needs the node.
        assert_eq!(rig.count(&Call::PublishInbox), 0);
        assert_eq!(rig.count(&rotation()), 0);
        assert_eq!(rig.events_so_far(), []);

        // The node is back: the next try opens, once, and says so.
        rig.double.node_is_away(None);
        tokio::time::sleep(BACKOFF_MAX * 4).await;
        assert_eq!(rig.double.asked_node().len(), asked.len() + 1);
        assert_eq!(opened.get(), 1);
        assert_eq!(rig.count(&Call::PublishInbox), 1);
        assert_eq!(rig.count(&read()), 1);
        assert_eq!(rig.events_so_far().last(), Some(&ChatEvent::Opened(Ok(()))));
    });
}

#[test]
fn a_press_opens_at_once_and_ends_the_tries() {
    run(async {
        let mut rig = Rig::new(Recording::default());
        let started = Instant::now();
        let opened = rig.away().await;
        tokio::time::sleep(Duration::from_secs(16)).await;
        rig.double.node_is_away(None);
        // The next try by itself comes 15 s later; the press does not wait.
        assert_eq!(rig.begin().await, INBOX);
        assert_eq!(
            seconds(started, &rig.double.asked_node()),
            [0, 1, 3, 7, 15, 16]
        );
        assert!(rig.spawn(NO_TICK));
        rig.events_so_far();
        tokio::time::sleep(BACKOFF_MAX * 4).await;
        assert_eq!(rig.double.asked_node().len(), 6);
        assert_eq!(opened.get(), 0);
        assert_eq!(rig.count(&Call::PublishInbox), 1);
        assert_eq!(rig.events_so_far(), []);
    });
}

#[test]
fn a_second_start_that_fails_starts_no_second_clock() {
    run(async {
        let rig = Rig::new(Recording::default());
        let started = Instant::now();
        let opened = rig.away().await;
        assert_eq!(rig.press(&opened).await, Err(StartFault::Unreachable));
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert_eq!(seconds(started, &rig.double.asked_node()), [0, 0, 1, 3, 7]);
    });
}

#[test]
fn a_node_that_is_back_and_refuses_is_told_and_not_asked_again_until_a_press() {
    run(async {
        let mut rig = Rig::new(Recording::default());
        let opened = rig.away().await;
        rig.double
            .node_is_away(Some(NotItself::Fault(StartFault::Refused)));
        tokio::time::sleep(BACKOFF_MAX * 4).await;
        assert_eq!(rig.double.asked_node().len(), 2);
        assert_eq!(opened.get(), 0);
        assert_eq!(
            rig.events_so_far(),
            [ChatEvent::Opened(Err(StartFault::Refused))]
        );
        // A send says what the page says.
        assert_eq!(rig.no_inbox(), Some(SendFault::Refused));
        // A press that finds no node starts the tries again.
        rig.away().await;
        until("the next try", || rig.double.asked_node().len() == 4).await;
    });
}

#[test]
fn a_press_that_ends_in_any_other_fault_ends_the_tries_until_a_press_finds_no_node() {
    run(async {
        for fault in [
            StartFault::Refused,
            StartFault::DeviceRemoved,
            StartFault::Unclassified,
        ] {
            let mut rig = Rig::new(Recording::default());
            let started = Instant::now();
            let opened = rig.away().await;
            tokio::time::sleep(Duration::from_secs(4)).await;
            rig.double.node_is_away(Some(NotItself::Fault(fault)));
            assert_eq!(rig.press(&opened).await, Err(fault));
            // The node goes away again: the page says that only a press asks.
            rig.double.node_is_away(AWAY);
            tokio::time::sleep(Duration::from_secs(96)).await;
            let asked = seconds(started, &rig.double.asked_node());
            assert_eq!(asked, [0, 1, 3, 4], "{fault:?}");
            // What the press came to, not the tries before or after it.
            let said = rig.no_inbox();
            assert_eq!(said, Some(no_inbox_fault(Some(fault))), "{fault:?}");
            assert_ne!(said, Some(SendFault::Unreachable), "{fault:?}");
            assert_eq!(rig.events_so_far(), [], "{fault:?}");

            assert_eq!(rig.press(&opened).await, Err(StartFault::Unreachable));
            tokio::time::sleep(Duration::from_secs(4)).await;
            let asked = seconds(started, &rig.double.asked_node());
            assert_eq!(asked, [0, 1, 3, 4, 100, 101, 103], "{fault:?}");
        }
    });
}

#[test]
fn a_press_that_finds_no_node_before_the_ended_tries_wake_goes_on_with_one_clock() {
    run(async {
        let rig = Rig::new(Recording::default());
        let started = Instant::now();
        let opened = rig.away().await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        rig.double
            .node_is_away(Some(NotItself::Fault(StartFault::Refused)));
        assert_eq!(rig.press(&opened).await, Err(StartFault::Refused));
        rig.double.node_is_away(AWAY);
        assert_eq!(rig.press(&opened).await, Err(StartFault::Unreachable));
        tokio::time::sleep(Duration::from_secs(12)).await;
        let asked = seconds(started, &rig.double.asked_node());
        assert_eq!(asked, [0, 1, 3, 4, 4, 7, 15]);
    });
}

#[test]
fn two_opens_at_once_open_one_inbox() {
    run(async {
        let rig = Rig::new(Recording::default());
        rig.double.opening_takes(Duration::from_secs(5));
        let (one, other) = tokio::join!(rig.begin(), rig.begin());
        assert_eq!((one, other), (INBOX, INBOX));
        assert_eq!(rig.count(&Call::PublishInbox), 1);
    });
}

#[test]
fn another_node_at_the_address_is_told_and_never_opened_on() {
    run(async {
        let mut rig = rig_on_stored(Recording::default());
        rig.double.node_is_away(Some(NotItself::Another));
        let answer = rig.press(&Opened::default()).await;
        assert_eq!(answer, Err(StartFault::Unreachable));
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(rig.double.asked_node().len(), 3);
        assert_eq!(rig.count(&Call::PublishInbox), 0);
        let told = rig.events_so_far();
        assert_eq!(told.len(), 3);
        assert!(told.iter().all(|event| matches!(
            event,
            ChatEvent::OwnNode {
                answer: NodeAnswer::Another,
                ..
            }
        )));
    });
}

#[test]
fn the_tries_end_with_the_account() {
    run(async {
        let rig = Rig::new(Recording::default());
        rig.away().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        shut_down(&rig.shared).await;
        tokio::time::sleep(BACKOFF_MAX * 4).await;
        assert_eq!(rig.double.asked_node().len(), 2);
    });
}
