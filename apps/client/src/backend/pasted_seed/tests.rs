// SPDX-License-Identifier: AGPL-3.0-only
//! One pasted seed at a time over a call the test holds. The text is planted,
//! never a seed, and no test reads or clears a real pasteboard.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pigeon_platform::pasted_secret::PastedClear;
use zeroize::Zeroizing;

use super::{PastedSeedClear, Running, Shared, THREAD_NAME, Turn, Work, for_this_system};
use crate::backend::own_thread::{no_thread, own_thread};
use crate::port::doubles::pasteboard::PastedSeedDouble;
use crate::port::pasted_seed::PastedSeed;
use crate::secret::SecretText;

/// The planted text, and two others.
const PLANTED: &str = "PLANTEDX7Q";
const SECOND: &str = "PLANTEDX8Q";
const THIRD: &str = "PLANTEDX9Q";

/// How long a test waits for a thread before it fails.
const PATIENCE: Duration = Duration::from_secs(20);

/// How a held call ends.
enum End {
    Returns,
    Panic,
}

/// The test side of a held call.
struct Hand {
    started: Receiver<String>,
    end: Sender<End>,
}

impl Hand {
    /// The text of the next call that starts.
    #[track_caller]
    fn next(&self) -> String {
        self.started
            .recv_timeout(PATIENCE)
            .expect("a call that starts")
    }

    /// Ends the call that runs, and waits until another seed can be taken.
    #[track_caller]
    fn end(&self, shared: &Shared, end: End) {
        self.end.send(end).expect("a call that runs");
        let start = Instant::now();
        while *shared.turn() == Turn::Running {
            assert!(start.elapsed() < PATIENCE, "the call never ended");
            std::thread::yield_now();
        }
    }
}

/// A pasteboard whose every clear hangs until the test ends it.
fn held() -> (PastedSeedClear, Hand) {
    let (starts, started) = channel();
    let (end, ends) = channel();
    let ends = Mutex::new(ends);
    let clear = move |text: &Zeroizing<String>| {
        assert_eq!(std::thread::current().name(), Some(THREAD_NAME));
        starts.send(text.to_string()).expect("the test listens");
        let end = ends.lock().expect("one call at a time").recv();
        match end.expect("the test ends the call") {
            End::Returns => {}
            End::Panic => panic!("the call of the test panics"),
        }
    };
    let pasteboard = PastedSeedClear::over(clear, own_thread);
    (pasteboard, Hand { started, end })
}

fn planted(text: &str) -> SecretText {
    SecretText::from_field(text.to_owned())
}

#[test]
fn the_call_returns_while_the_clipboard_hangs() {
    let (pasteboard, hand) = held();
    pasteboard.clear_if_still_held(planted(PLANTED));
    // The caller is back, and the platform got the whole text and hangs.
    assert_eq!(hand.next(), PLANTED);
    assert!(*pasteboard.shared.turn() == Turn::Running);
    hand.end(&pasteboard.shared, End::Returns);
}

#[test]
fn a_second_call_is_dropped_while_one_runs() {
    let (pasteboard, hand) = held();
    pasteboard.clear_if_still_held(planted(PLANTED));
    assert_eq!(hand.next(), PLANTED);
    pasteboard.clear_if_still_held(planted(SECOND));
    hand.end(&pasteboard.shared, End::Returns);
    // The second never reaches the platform; the one after it does.
    pasteboard.clear_if_still_held(planted(THIRD));
    assert_eq!(hand.next(), THIRD);
    hand.end(&pasteboard.shared, End::Returns);
    assert!(hand.started.try_recv().is_err());
}

#[test]
fn the_port_double_gets_the_planted_text_once() {
    let double = PastedSeedDouble::default();
    let port: Box<dyn PastedSeed> = Box::new(double.clone());
    port.clear_if_still_held(planted(PLANTED));
    assert_eq!(double.seen(), [PLANTED]);
}

#[test]
fn after_a_panic_the_next_seed_is_taken() {
    let (pasteboard, hand) = held();
    pasteboard.clear_if_still_held(planted(PLANTED));
    assert_eq!(hand.next(), PLANTED);
    hand.end(&pasteboard.shared, End::Panic);
    pasteboard.clear_if_still_held(planted(SECOND));
    assert_eq!(hand.next(), SECOND);
    hand.end(&pasteboard.shared, End::Returns);
}

#[test]
fn dropping_the_adapter_returns_while_a_call_hangs() {
    let (pasteboard, hand) = held();
    pasteboard.clear_if_still_held(planted(PLANTED));
    assert_eq!(hand.next(), PLANTED);
    let shared = Arc::clone(&pasteboard.shared);
    drop(pasteboard);
    assert!(*shared.turn() == Turn::Running);
    hand.end(&shared, End::Returns);
}

#[test]
fn a_thread_that_does_not_start_leaves_the_next_seed_free() {
    let pasteboard = PastedSeedClear::over(|_| panic!("no thread runs"), no_thread);
    for text in [PLANTED, SECOND] {
        pasteboard.clear_if_still_held(planted(text));
        assert!(*pasteboard.shared.turn() == Turn::Idle);
        // The work is gone, and the seed in it.
        assert_eq!(Arc::strong_count(&pasteboard.shared), 1);
    }
}

/// Stands in the place of the seed and tells the state it was dropped in.
struct Probe {
    shared: Arc<Shared>,
    dropped_in: Sender<Turn>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        let turn = *self.shared.turn();
        self.dropped_in.send(turn).expect("the test listens");
    }
}

/// One way a work can end.
type Way = fn(Work<Probe>);

#[test]
fn the_seed_is_wiped_before_another_can_be_taken() {
    let ways: [(&str, Way); 3] = [
        ("the call returns", |work| work.run(|_, _| {})),
        ("the call panics", |work| {
            let ended = catch_unwind(AssertUnwindSafe(|| {
                work.run(|_, _| panic!("the call of the test panics"));
            }));
            assert!(ended.is_err());
        }),
        ("the work never runs", drop),
    ];
    for (way, end) in ways {
        let (pasteboard, _hand) = held();
        let shared = &pasteboard.shared;
        *shared.turn() = Turn::Running;
        let (dropped_in, states) = channel();
        end(Work {
            seed: Probe {
                shared: Arc::clone(shared),
                dropped_in,
            },
            running: Running(Arc::clone(shared)),
        });
        assert!(states.try_recv() == Ok(Turn::Running), "{way}");
        assert!(*shared.turn() == Turn::Idle, "{way}");
    }
}

#[test]
fn the_app_has_a_pasteboard_exactly_where_the_platform_tries_the_clear() {
    // Made and dropped: no text goes in, so the real pasteboard is not read.
    assert_eq!(
        for_this_system().is_some(),
        PastedClear::CURRENT == PastedClear::Tried
    );
}
