// SPDX-License-Identifier: AGPL-3.0-only
//! What the loop makes of a window that ends in the error of a contact: a
//! message waits for the device list of its sender, and no node of the sender
//! gives it. The own node answered.

use pigeon_sdk::error::TransportError;
use pigeon_sdk::node_address::ConnectFailure;

use super::own_node::rig_on_stored;
use super::person::reading_since;
use super::silent::{INTO, MOMENT, times_of_reads};
use super::*;
use crate::backend::chat::timing::{BUSY_PAUSE, SILENT_AFTER};

/// How long each test looks at the reads.
const WATCHED: Duration = Duration::from_secs(120);

/// Why the list cannot be fetched: the nodes of the contact are silent, and
/// another node answers at the address of one.
fn reasons() -> [TransportError; 2] {
    [
        TransportError::TimedOut,
        TransportError::connect(ConnectFailure::NodeIdChanged),
    ]
}

/// A rig that holds a message because of `reason`, [`INTO`] its first read.
async fn holding(reason: TransportError) -> Rig {
    let double = Recording::default();
    double.stay_quiet();
    double.hold_a_message(reason);
    let rig = rig_on_stored(double);
    assert!(rig.spawn(NO_TICK));
    tokio::time::sleep(INTO).await;
    rig
}

/// The times of the reads of an inbox with no message and a node that answers.
async fn usual_times() -> Vec<Duration> {
    let rig = reading_since(INTO).await;
    tokio::time::sleep(WATCHED).await;
    times_of_reads(&rig)
}

#[test]
fn a_message_held_for_a_contact_tells_nothing_of_the_own_node_and_moves_no_read() {
    run(async {
        let wanted = usual_times().await;
        assert!(wanted.len() > 50, "{wanted:?}");
        for reason in reasons() {
            let mut rig = holding(reason.clone()).await;
            tokio::time::sleep(WATCHED).await;
            let told = rig.events.try_recv();
            assert!(told.is_err(), "{reason:?}: {told:?}");
            assert_eq!(times_of_reads(&rig), wanted, "{reason:?}");
        }
    });
}

#[test]
fn a_held_message_hides_no_silence_of_the_own_mailbox() {
    run(async {
        let wanted = usual_times().await;
        for reason in reasons() {
            let mut rig = holding(reason.clone()).await;
            let end = Instant::now() + WATCHED;
            rig.double.silence_the_mailbox();
            tokio::time::sleep(SILENT_AFTER).await;
            assert_eq!(rig.link_told(), None, "{reason:?}");
            tokio::time::sleep(RECEIVE_WINDOW).await;
            assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
            tokio::time::sleep_until(end).await;
            assert!(rig.events.try_recv().is_err(), "{reason:?}");
            assert_eq!(times_of_reads(&rig), wanted, "{reason:?}");
        }
    });
}

#[test]
fn a_held_message_hides_no_failure_of_the_own_mailbox() {
    run(async {
        for reason in reasons() {
            let mut rig = holding(reason).await;
            rig.double.fail_the_mailbox(true);
            tokio::time::sleep(RECEIVE_WINDOW).await;
            assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
            until("the second read", || rig.count(&read()) == 2).await;
            assert_eq!(times_of_reads(&rig)[1], RECEIVE_WINDOW + BACKOFF_START);
        }
    });
}

#[test]
fn an_error_that_a_busy_library_does_not_explain_tells_nothing() {
    run(async {
        for reason in reasons() {
            let mut rig = holding(reason.clone()).await;
            rig.double.answer_no_question();
            until("the third read", || rig.count(&read()) == 3).await;
            tokio::time::sleep(MOMENT).await;
            assert!(rig.events.try_recv().is_err(), "{reason:?}");
            let pause = RECEIVE_WINDOW + BUSY_PAUSE;
            assert_eq!(times_of_reads(&rig), [Duration::ZERO, pause, pause * 2]);
        }
    });
}
