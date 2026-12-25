// SPDX-License-Identifier: AGPL-3.0-only
//! A node that is asked for the own account: before it becomes the entry node,
//! and the node of the session after an open. Which nodes are asked, when, and
//! what is told, on a paused clock.

use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::error::TransportError;

use super::own_node::rig_on_stored;
use super::*;
use crate::backend::account_at::{ANSWER_LIMIT, NodeSays};
use crate::backend::chat::account_at::{account_at, watch};
use crate::backend::chat::timing::{ACCOUNT_ASK_AGAIN, SILENT_AFTER};
use crate::port::account_at::{AccountAt, Elsewhere, OwnNodeSays};
use crate::port::chat::StartFault;
use crate::port::doubles::{PLANTED_NODE_ID, node_address};
use crate::port::first_run::{IdOrigin, NodeId, ReachedNode, SavedNode};

/// The address of the node of the session.
const OWN: &str =
    "/dns/mynode.example.org/tcp/2049/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
/// The address of the node the person wants to use.
const NEW: &str = "/dns/newnode.example.org/tcp/2049/p2p/new";
/// The address of another node that the account keeps.
const KEPT: &str = "/dns/other.example.org/tcp/2049/p2p/other";

/// No wait.
const NOW: Duration = Duration::ZERO;

/// The node at `address` with the id `id`, as a check of it answered.
fn reached(address: &str, id: &str) -> ReachedNode {
    ReachedNode::new(
        node_address(address),
        "node.example.org:2049".to_owned(),
        NodeId::new(id.to_owned()),
        IdOrigin::Learned,
        true,
    )
}

/// The node at `address` with the id `id`, as the account keeps it.
fn saved(address: &str, id: &str) -> SavedNode {
    SavedNode::new(
        node_address(address),
        "node.example.org:2049".to_owned(),
        NodeId::new(id.to_owned()),
    )
}

/// What a node of a test counts on: the link or the fault of the session.
#[derive(Debug, Clone, Copy)]
enum At {
    /// The loop told this link last.
    Link(LinkState),
    /// The last open came to this fault and no inbox was read.
    Fault(StartFault),
    /// The open runs.
    Opening,
}

impl Rig {
    /// The session stands at `at`.
    fn stands(self, at: At) -> Self {
        {
            let mut state = self.shared.borrow_mut();
            let session = state.session.as_mut().expect("a session");
            match at {
                At::Link(link) => session.link_is(link),
                At::Fault(fault) => session.open_fault = Some(fault),
                At::Opening => {}
            }
        }
        self
    }

    /// Whether the node at [`NEW`] may be used, by `account_at`.
    async fn may_use_the_new_one(&self) -> AccountAt {
        account_at(&self.shared, &reached(NEW, "new")).await
    }

    /// Which nodes were asked, in order.
    fn asked(&self) -> Vec<String> {
        let asked = self.double.asked_account();
        asked.into_iter().map(|(address, _)| address).collect()
    }

    /// Every word of the own node that was told, and nothing else was.
    fn words(&mut self) -> Vec<OwnNodeSays> {
        std::iter::from_fn(|| self.events.try_recv().ok())
            .filter_map(|event| match event {
                ChatEvent::AccountAtOwnNode { node, says } => {
                    assert_eq!(node, node_address(OWN));
                    Some(says)
                }
                _ => None,
            })
            .collect()
    }
}

/// A rig on [`OWN`] that keeps the same node; the node at [`NEW`] says that it
/// does not have the account.
fn rig(at: At) -> Rig {
    let rig = rig_on_stored(Recording::default()).stands(at);
    rig.double.keeps(saved(OWN, PLANTED_NODE_ID));
    rig.double.node_says(NEW, NodeSays::NotHeld, NOW);
    rig
}

/// The session reads its inbox.
const READS: At = At::Link(LinkState::Connected);

#[test]
fn a_node_that_has_the_account_is_the_only_one_asked() {
    run(async {
        let rig = rig(READS);
        rig.double.node_says(NEW, NodeSays::Held, NOW);
        assert_eq!(rig.may_use_the_new_one().await, AccountAt::Held);
        assert_eq!(rig.asked(), [NEW]);
    });
}

#[test]
fn a_silent_node_is_not_checked_and_no_other_node_is_asked() {
    run(async {
        let rig = rig(READS);
        rig.double.node_says(NEW, NodeSays::NoAnswer, NOW);
        assert_eq!(rig.may_use_the_new_one().await, AccountAt::NotChecked);
        assert_eq!(rig.asked(), [NEW]);
    });
}

#[test]
fn the_kept_node_at_a_new_address_is_not_asked() {
    run(async {
        let rig = rig(READS);
        let moved = reached("/dns/moved.example.org/tcp/2049/p2p/own", PLANTED_NODE_ID);
        assert_eq!(account_at(&rig.shared, &moved).await, AccountAt::Held);
        assert_eq!(rig.asked(), [] as [&str; 0]);
    });
}

#[test]
fn the_read_of_the_kept_node_and_the_ask_have_one_limit() {
    run(async {
        let half = ANSWER_LIMIT / 2;
        for (read, says, answer, asked, after) in [
            // The library is busy for longer than the limit: nothing is known,
            // so nothing is asked and no reason to refuse is made up.
            (
                ANSWER_LIMIT * 2,
                NOW,
                AccountAt::NotChecked,
                0,
                ANSWER_LIMIT,
            ),
            // What the read took is gone for the node.
            (half, ANSWER_LIMIT, AccountAt::NotChecked, 1, ANSWER_LIMIT),
            (half, half / 2, AccountAt::Held, 1, half + half / 2),
        ] {
            let rig = rig(READS);
            rig.double.kept_node_after(read);
            rig.double.node_says(NEW, NodeSays::Held, says);
            let started = Instant::now();
            assert_eq!(rig.may_use_the_new_one().await, answer, "{read:?} {says:?}");
            assert_eq!(started.elapsed(), after, "{read:?} {says:?}");
            assert_eq!(rig.asked().len(), asked, "{read:?} {says:?}");
        }
    });
}

#[test]
fn an_unreadable_record_of_the_kept_node_names_no_node_and_the_session_still_counts() {
    run(async {
        for (at, elsewhere) in [
            (READS, Elsewhere::Serves),
            (At::Fault(StartFault::Unreachable), Elsewhere::NotServing),
        ] {
            let rig = rig(at);
            rig.double.keeps_an_unreadable_node();
            let answer = rig.may_use_the_new_one().await;
            assert_eq!(answer, AccountAt::NotHeld(elsewhere), "{at:?}");
            assert_eq!(rig.asked(), [NEW, OWN]);
        }
    });
}

#[test]
fn a_slow_answer_of_a_node_whose_inbox_is_read_refuses() {
    run(async {
        for link in [LinkState::Connected, LinkState::Partly] {
            // The double is silent for the longest wait.
            let rig = rig(At::Link(link));
            let started = Instant::now();
            let answer = rig.may_use_the_new_one().await;
            assert_eq!(answer, AccountAt::NotHeld(Elsewhere::Serves), "{link:?}");
            assert_eq!(rig.asked(), [NEW, OWN]);
            assert_eq!(started.elapsed(), ANSWER_LIMIT);
        }
    });
}

#[test]
fn a_session_that_is_still_opening_is_not_asked_and_nothing_is_decided() {
    run(async {
        let rig = rig(At::Opening);
        rig.double.node_says(OWN, NodeSays::Held, NOW);
        assert_eq!(rig.may_use_the_new_one().await, AccountAt::NotChecked);
        assert_eq!(rig.asked(), [NEW]);
    });
}

#[test]
fn a_session_that_serves_refuses_also_when_another_kept_node_does_not_have_the_account() {
    run(async {
        let rig = rig(READS);
        rig.double.keeps(saved(KEPT, "other"));
        rig.double.node_says(OWN, NodeSays::Held, NOW);
        rig.double.node_says(KEPT, NodeSays::NotHeld, NOW);
        let answer = rig.may_use_the_new_one().await;
        assert_eq!(answer, AccountAt::NotHeld(Elsewhere::Serves));
        let mut asked = rig.asked();
        asked.sort();
        assert_eq!(asked, [OWN, NEW, KEPT].map(str::to_owned));
    });
}

#[test]
fn another_kept_node_that_has_the_account_refuses_while_the_session_does_not_work() {
    run(async {
        let rig = rig(At::Fault(StartFault::Unreachable));
        rig.double.keeps(saved(KEPT, "other"));
        rig.double.node_says(KEPT, NodeSays::Held, NOW);
        let answer = rig.may_use_the_new_one().await;
        assert_eq!(answer, AccountAt::NotHeld(Elsewhere::Serves));
    });
}

#[test]
fn the_current_node_set_up_again_with_the_same_id_is_no_reason_to_refuse() {
    run(async {
        let rig = rig(READS);
        rig.double.node_says(OWN, NodeSays::NotHeld, NOW);
        let answer = rig.may_use_the_new_one().await;
        assert_eq!(answer, AccountAt::NotHeld(Elsewhere::NeitherHas));
    });
}

#[test]
fn a_current_node_that_does_not_work_is_no_reason_to_refuse() {
    run(async {
        for at in [
            At::Link(LinkState::Unreachable),
            At::Fault(StartFault::Unreachable),
            At::Fault(StartFault::RegistrationClosed),
        ] {
            let answer = rig(at).may_use_the_new_one().await;
            assert_eq!(answer, AccountAt::NotHeld(Elsewhere::NotServing), "{at:?}");
        }
    });
}

#[test]
fn an_address_without_an_id_names_no_known_node() {
    run(async {
        // The rig of the other tests is on an address with no id.
        let rig = Rig::new(Recording::default()).stands(READS);
        rig.double.node_says(NEW, NodeSays::NotHeld, NOW);
        let answer = rig.may_use_the_new_one().await;
        assert_eq!(answer, AccountAt::NotHeld(Elsewhere::NoneKnown));
        assert_eq!(rig.asked(), [NEW]);
    });
}

#[test]
fn the_two_other_nodes_are_asked_at_the_same_time() {
    run(async {
        let rig = rig(READS);
        rig.double.keeps(saved(KEPT, "other"));
        let started = Instant::now();
        rig.may_use_the_new_one().await;
        assert_eq!(rig.asked().len(), 3);
        assert_eq!(started.elapsed(), ANSWER_LIMIT);
    });
}

#[test]
fn an_open_that_works_asks_its_node_once_and_tells_what_it_said() {
    run(async {
        for (node, told) in [
            (NodeSays::Held, OwnNodeSays::Held),
            (NodeSays::NotHeld, OwnNodeSays::NotHeld),
        ] {
            let mut rig = rig(READS);
            rig.double.node_says(OWN, node, NOW);
            watch(&rig.shared, &rig.double, None);
            // A second open of the same account asks nothing more.
            watch(&rig.shared, &rig.double, None);
            tokio::time::sleep(ACCOUNT_ASK_AGAIN * 3).await;
            assert_eq!(rig.asked(), [OWN]);
            assert_eq!(rig.words(), [told]);
        }
    });
}

#[test]
fn a_node_that_gave_no_usable_answer_is_asked_again_once_an_hour() {
    run(async {
        let mut rig = rig(READS);
        rig.double.node_says(OWN, NodeSays::NoAnswer, NOW);
        let started = Instant::now();
        watch(&rig.shared, &rig.double, None);
        tokio::time::sleep(ACCOUNT_ASK_AGAIN * 2 + Duration::from_secs(1)).await;
        let times: Vec<Duration> = rig
            .double
            .asked_account()
            .iter()
            .map(|(_, at)| *at - started)
            .collect();
        assert_eq!(times, [NOW, ACCOUNT_ASK_AGAIN, ACCOUNT_ASK_AGAIN * 2]);
        // No answer is never told as a word of the node.
        assert_eq!(rig.words(), []);
        assert_eq!(ACCOUNT_ASK_AGAIN, Duration::from_secs(3600));
    });
}

#[test]
fn an_open_that_failed_asks_too_and_the_open_after_it_asks_again() {
    run(async {
        let mut rig = rig(At::Fault(StartFault::Refused));
        rig.double.node_says(OWN, NodeSays::NotHeld, NOW);
        watch(&rig.shared, &rig.double, Some(StartFault::Refused));
        watch(
            &rig.shared,
            &rig.double,
            Some(StartFault::RegistrationClosed),
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.words(), [OwnNodeSays::NotHeld]);
        rig.double.node_says(OWN, NodeSays::Held, NOW);
        watch(&rig.shared, &rig.double, None);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.words(), [OwnNodeSays::Held]);
        assert_eq!(rig.asked(), [OWN, OWN]);
    });
}

#[test]
fn a_node_that_is_away_a_removed_device_and_a_closed_account_ask_nothing() {
    run(async {
        for fault in [
            StartFault::Unreachable,
            StartFault::DeviceRemoved,
            StartFault::Closed,
            StartFault::NotOpen,
        ] {
            let rig = rig(At::Fault(fault));
            watch(&rig.shared, &rig.double, Some(fault));
            tokio::time::sleep(ACCOUNT_ASK_AGAIN * 2).await;
            assert_eq!(rig.asked(), [] as [&str; 0], "{fault:?}");
        }
    });
}

#[test]
fn a_node_that_begins_to_refuse_the_first_messages_is_asked_and_the_refusal_says_nothing() {
    run(async {
        let refused = || {
            let error = TransportError::Rejected(ErrorCode::Denied);
            Err(HandleError::Sdk(SdkError::Transport(error)))
        };
        // The read after them never ends, so the link stays as it is.
        let mut rig = rig_on_stored(Recording::answering(vec![refused(), refused()]));
        rig.double.node_says(OWN, NodeSays::Held, NOW);
        rig.double.fail_the_first_messages(true);
        assert!(rig.spawn(NO_TICK));
        watch(&rig.shared, &rig.double, None);
        tokio::time::sleep(Duration::from_secs(5)).await;
        // The node has the account: the refusal alone never says that it has not.
        assert_eq!(rig.words(), [OwnNodeSays::Held]);
        // The hour is not over, so the change to a part of the messages waits.
        rig.double.node_says(OWN, NodeSays::NotHeld, NOW);
        tokio::time::sleep(ACCOUNT_ASK_AGAIN / 2).await;
        assert_eq!(rig.asked(), [OWN]);
        tokio::time::sleep(ACCOUNT_ASK_AGAIN / 2).await;
        assert_eq!(rig.asked(), [OWN, OWN]);
        assert_eq!(rig.words(), [OwnNodeSays::NotHeld]);
    });
}

#[test]
fn a_queue_that_goes_silent_again_and_again_has_the_own_node_asked_once_an_hour_at_most() {
    run(async {
        let double = Recording::default();
        double.stay_quiet();
        let mut rig = rig_on_stored(double);
        rig.double.node_says(OWN, NodeSays::Held, NOW);
        assert!(rig.spawn(NO_TICK));
        watch(&rig.shared, &rig.double, None);
        let began = Instant::now();
        let mut partly = 0;
        while began.elapsed() < ACCOUNT_ASK_AGAIN * 3 {
            rig.double.silence_the_first_messages();
            tokio::time::sleep(SILENT_AFTER + RECEIVE_WINDOW * 2).await;
            rig.double.fail_the_first_messages(false);
            tokio::time::sleep(RECEIVE_WINDOW * 2).await;
            while let Ok(event) = rig.events.try_recv() {
                partly += usize::from(event == ChatEvent::Link(LinkState::Partly));
            }
        }
        assert!(partly > 200, "{partly}");
        let asked = rig.double.asked_account();
        assert!(asked.len() > 2, "{asked:?}");
        for pair in asked.windows(2) {
            assert!(pair[1].1 - pair[0].1 >= ACCOUNT_ASK_AGAIN, "{asked:?}");
        }
    });
}

#[test]
fn the_word_of_the_session_counts_when_its_node_is_silent_later() {
    run(async {
        let rig = rig(READS);
        rig.double.node_says(OWN, NodeSays::NotHeld, NOW);
        watch(&rig.shared, &rig.double, None);
        tokio::time::sleep(Duration::from_secs(1)).await;
        rig.double.node_says(OWN, NodeSays::NoAnswer, NOW);
        let answer = rig.may_use_the_new_one().await;
        assert_eq!(answer, AccountAt::NotHeld(Elsewhere::NeitherHas));
    });
}

#[test]
fn the_question_holds_no_turn_of_the_library() {
    run(async {
        let rig = rig(READS);
        let started = Instant::now();
        tokio::join!(rig.may_use_the_new_one(), async {
            rig.double.ask().await;
            assert_eq!(started.elapsed(), NOW);
        });
        assert_eq!(started.elapsed(), ANSWER_LIMIT);
    });
}
