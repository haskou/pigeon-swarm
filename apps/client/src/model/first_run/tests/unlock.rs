// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock gate: one test per state and per rule of the attempt.

use super::routing::{unlock_events, unlock_states};
use super::{NODE, NUMBER, flow, flow_with, moved, refused};
use crate::model::first_run::{
    Effect, Event, FirstRun, NodeEvent, NodeFor, NodeStep, Problem, Refusal, Session, Stage,
    Unlock, UnlockEvent, UnlockState, Welcome, strings,
};
use crate::port::doubles::{account_number, node_address};
use crate::port::first_run::{
    MemorySize, NodeEntry, OpenAppFault, Tier, UnlockFault, UnlockPolicy, Unlocked,
};

/// The gate in `state`, for a key file that names no level.
fn gate(state: UnlockState) -> Stage {
    Stage::Unlock(Unlock {
        tier: None,
        state,
        revealed: false,
    })
}

/// The state of the gate of `flow`.
fn state_of(flow: &FirstRun) -> UnlockState {
    let Stage::Unlock(unlock) = flow.stage() else {
        panic!("not on the unlock gate: {:?}", flow.stage())
    };
    unlock.state
}

/// The amounts of memory of a test.
const NEEDED: MemorySize = MemorySize::bytes(1_000_000_000);
const AVAILABLE: MemorySize = MemorySize::bytes(300_000_000);

/// The answer of a good unlock.
fn unlocked(tier: Tier) -> Unlocked {
    Unlocked {
        account_number: account_number(NUMBER),
        tier,
    }
}

/// The states that show the password form.
fn with_a_form() -> Vec<UnlockState> {
    vec![
        UnlockState::Form { problem: None },
        UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
        UnlockState::OpenElsewhere,
        UnlockState::Unclassified,
    ]
}

#[test]
fn a_submit_of_the_form_starts_one_attempt_under_the_checked_policy() {
    for state in with_a_form() {
        let mut flow = flow(gate(state));
        let effect = moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        assert_eq!(effect, Effect::Unlock(UnlockPolicy::Checked), "{state:?}");
        assert_eq!(state_of(&flow), UnlockState::Unlocking);
    }
}

#[test]
fn two_submits_make_one_attempt() {
    let mut flow = flow(gate(UnlockState::Form { problem: None }));
    let first = moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
    assert_eq!(first, Effect::Unlock(UnlockPolicy::Checked));
    assert_eq!(
        refused(&mut flow, Event::Unlock(UnlockEvent::Submitted)),
        Refusal::Busy
    );
}

#[test]
fn a_submit_outside_the_form_is_refused() {
    for state in unlock_states() {
        if with_a_form().contains(&state) {
            continue;
        }
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(UnlockEvent::Submitted)),
            Refusal::Busy,
            "{state:?}"
        );
    }
}

#[test]
fn a_submit_replaces_the_form_whatever_comes_of_it() {
    for state in unlock_states() {
        let mut flow = flow(gate(state));
        let before = flow.forms();
        let _ = flow.apply(Event::Unlock(UnlockEvent::Submitted));
        assert_ne!(flow.forms(), before, "{state:?}");
    }
}

/// The node step for the account the unlock opened, as it first shows.
fn node_step_of_the_opened_account() -> Stage {
    Stage::Node(NodeStep {
        entry: NodeEntry::typed(String::new()),
        problem: None,
        purpose: NodeFor::OpenedAccount,
    })
}

#[test]
fn a_good_password_opens_the_account_and_asks_for_its_node() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin] {
        let mut flow = flow(gate(UnlockState::Unlocking));
        let effect = moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Ok(unlocked(tier)))),
        );
        // No hand-over yet: the library keeps no node.
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &node_step_of_the_opened_account());
        assert_eq!(flow.session().tier(), Some(tier));
        assert_eq!(
            flow.session().account_number(),
            Some(&account_number(NUMBER))
        );
        assert_eq!(flow.session().node(), None);
        assert!(!flow.is_finished());
    }
}

#[test]
fn the_node_of_the_opened_account_leads_to_the_hand_over_and_then_to_the_app() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin] {
        let mut flow = flow(gate(UnlockState::Unlocking));
        moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Ok(unlocked(tier)))),
        );
        let effect = moved(
            &mut flow,
            Event::Node(NodeEvent::Checked(Ok(node_address(NODE)))),
        );
        assert_eq!(effect, Effect::OpenUnlocked(node_address(NODE)));
        assert_eq!(state_of(&flow), UnlockState::Opening);
        assert_eq!(flow.session().node(), Some(&node_address(NODE)));
        assert!(!flow.is_finished());
        let effect = moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(Ok(()))));
        assert_eq!(effect, Effect::None);
        assert_eq!(state_of(&flow), UnlockState::Opened);
        assert!(flow.is_finished());
    }
}

#[test]
fn the_flow_takes_the_level_the_opened_account_names_and_keeps_it() {
    let outcomes = [
        (Ok(()), UnlockState::Opened),
        (Err(OpenAppFault::NotOpen), UnlockState::HandOverFailed),
        (Err(OpenAppFault::Unclassified), UnlockState::HandOverFailed),
    ];
    for tier in [Tier::SystemLogin, Tier::PasswordOnly, Tier::Unrecognised] {
        for (answer, state) in outcomes {
            let mut flow = flow(gate(UnlockState::Unlocking));
            moved(
                &mut flow,
                Event::Unlock(UnlockEvent::Answered(Ok(unlocked(tier)))),
            );
            assert_eq!(flow.session().tier(), Some(tier), "{tier:?} node step");
            moved(
                &mut flow,
                Event::Node(NodeEvent::Checked(Ok(node_address(NODE)))),
            );
            let Stage::Unlock(opening) = flow.stage() else {
                panic!("not back on the gate")
            };
            assert_eq!(opening.tier, Some(tier), "{tier:?} opening");
            moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(answer)));
            let Stage::Unlock(after) = flow.stage() else {
                panic!("left the gate")
            };
            assert_eq!(after.state, state);
            assert_eq!(after.tier, Some(tier), "{tier:?} {state:?}");
        }
    }
}

#[test]
fn a_refused_attempt_names_no_level() {
    for fault in [
        UnlockFault::WrongPasswordOrFactor,
        UnlockFault::Unclassified,
        UnlockFault::OpenElsewhere,
    ] {
        let mut flow = flow(gate(UnlockState::Unlocking));
        moved(&mut flow, Event::Unlock(UnlockEvent::Answered(Err(fault))));
        let Stage::Unlock(after) = flow.stage() else {
            panic!("left the gate")
        };
        assert_eq!(after.tier, None, "{fault:?}");
    }
}

#[test]
fn an_account_the_app_cannot_take_is_a_dead_end_that_says_so() {
    let cases = [
        (OpenAppFault::NotOpen, UnlockState::HandOverFailed),
        (OpenAppFault::Unclassified, UnlockState::HandOverFailed),
    ];
    for (fault, state) in cases {
        let mut flow = flow(gate(UnlockState::Opening));
        moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(Err(fault))));
        assert_eq!(state_of(&flow), state);
        assert!(!flow.is_finished());
        assert_eq!(
            refused(&mut flow, Event::Unlock(UnlockEvent::Submitted)),
            Refusal::Busy
        );
    }
}

#[test]
fn the_leftover_of_an_unfinished_setup_sends_the_person_back_to_the_welcome() {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let effect = moved(
        &mut flow,
        Event::Unlock(UnlockEvent::Answered(Err(UnlockFault::IncompleteCreation))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Interrupted));
    assert_eq!(flow.session(), &Session::new());
}

#[test]
fn each_fault_leads_to_its_own_state() {
    let cases = [
        (
            UnlockFault::WrongPasswordOrFactor,
            UnlockState::Form {
                problem: Some(Problem::WrongPassword),
            },
        ),
        (
            UnlockFault::MemoryShort {
                needed: NEEDED,
                available: AVAILABLE,
            },
            UnlockState::MemoryShort {
                needed: NEEDED,
                available: AVAILABLE,
            },
        ),
        (UnlockFault::AllocFailed, UnlockState::AllocFailed),
        (
            UnlockFault::KeyStoreTemporary,
            UnlockState::KeyStoreTemporary,
        ),
        (
            UnlockFault::KeyStoreAdapterFault,
            UnlockState::KeyStoreAdapterFault,
        ),
        (UnlockFault::KeyLost, UnlockState::KeyLost),
        (UnlockFault::OpenElsewhere, UnlockState::OpenElsewhere),
        (UnlockFault::TargetRefused, UnlockState::TargetRefused),
        (UnlockFault::Busy, UnlockState::Unclassified),
        (UnlockFault::NotBuilt, UnlockState::Unclassified),
        (UnlockFault::Unclassified, UnlockState::Unclassified),
    ];
    for (fault, state) in cases {
        let mut flow = flow(gate(UnlockState::Unlocking));
        let effect = moved(&mut flow, Event::Unlock(UnlockEvent::Answered(Err(fault))));
        assert_eq!(effect, Effect::None, "{fault:?}");
        assert_eq!(state_of(&flow), state, "{fault:?}");
        assert_eq!(flow.session(), &Session::new(), "{fault:?}");
    }
}

#[test]
fn an_answer_nobody_waits_for_is_refused() {
    for state in unlock_states() {
        for event in unlock_events() {
            let answer = matches!(event, Event::Unlock(UnlockEvent::Answered(_)));
            let opened = matches!(event, Event::Unlock(UnlockEvent::AppOpened(_)));
            if !(answer || opened) {
                continue;
            }
            let waits = (answer && state == UnlockState::Unlocking)
                || (opened && state == UnlockState::Opening);
            if !waits {
                let mut flow = flow(gate(state));
                assert_eq!(
                    refused(&mut flow, event.clone()),
                    Refusal::Unexpected,
                    "{state:?} {event:?}"
                );
            }
        }
    }
}

#[test]
fn retry_and_try_again_lead_back_to_an_empty_form_and_send_nothing() {
    let retrying = [
        UnlockState::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockState::AllocFailed,
        UnlockState::KeyStoreTemporary,
    ];
    for state in retrying {
        let mut flow = flow(gate(state));
        let before = flow.forms();
        let effect = moved(&mut flow, Event::Unlock(UnlockEvent::RetryPressed));
        assert_eq!(effect, Effect::None, "{state:?}");
        assert_eq!(state_of(&flow), UnlockState::Form { problem: None });
        // Same stage: the form is the one of the last submit, which left an
        // empty field.
        assert_eq!(flow.forms(), before);
    }
    for state in unlock_states() {
        if retrying.contains(&state) {
            continue;
        }
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(UnlockEvent::RetryPressed)),
            Refusal::Unexpected,
            "{state:?}"
        );
    }
}

#[test]
fn until_the_key_store_classes_are_told_apart_a_temporary_store_is_never_its_own_state() {
    // The backend maps the class "temporary" to `Unclassified` until the
    // library keeps an adapter fault apart from it; the model draws
    // `KeyStoreTemporary` only for that one variant of the port.
    let mut flow = flow(gate(UnlockState::Unlocking));
    moved(
        &mut flow,
        Event::Unlock(UnlockEvent::Answered(Err(UnlockFault::Unclassified))),
    );
    assert_ne!(state_of(&flow), UnlockState::KeyStoreTemporary);
}

#[test]
fn the_ways_that_are_not_built_name_their_cards() {
    let cases = [
        (
            UnlockState::Form { problem: None },
            UnlockEvent::RestorePressed,
            strings::RESTORE_FROM_SEED.card,
        ),
        (
            UnlockState::KeyLost,
            UnlockEvent::RestorePressed,
            strings::RESTORE_FROM_SEED.card,
        ),
        (
            UnlockState::KeyLost,
            UnlockEvent::LinkPressed,
            strings::LINK_DEVICE.card,
        ),
        (
            UnlockState::MemoryShort {
                needed: NEEDED,
                available: AVAILABLE,
            },
            UnlockEvent::TryAnywayPressed,
            strings::unlock::TRY_ANYWAY.card,
        ),
        (
            UnlockState::KeyStoreAdapterFault,
            UnlockEvent::ClosePressed,
            strings::unlock::CLOSE_APP.card,
        ),
    ];
    for (state, event, card) in cases {
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(event)),
            Refusal::NotBuilt(card)
        );
    }
    assert_eq!(strings::unlock::TRY_ANYWAY.card.id(), "PS-1837");
    assert_eq!(strings::unlock::CLOSE_APP.card.id(), "PS-1837");
}

#[test]
fn restore_is_offered_on_every_state_but_the_ones_that_wait_or_are_past_the_open() {
    use crate::model::first_run::unlock::offers_restore;
    for state in unlock_states() {
        let expected = !matches!(
            state,
            UnlockState::Unlocking
                | UnlockState::Opening
                | UnlockState::HandOverFailed
                | UnlockState::Opened
        );
        assert_eq!(offers_restore(state), expected, "{state:?}");
    }
}

#[test]
fn show_and_hide_flip_the_field_only_where_there_is_one() {
    for state in with_a_form() {
        let mut flow = flow(gate(state));
        moved(&mut flow, Event::Unlock(UnlockEvent::RevealToggled));
        let Stage::Unlock(unlock) = flow.stage() else {
            panic!("left the gate")
        };
        assert!(unlock.revealed);
        assert_eq!(unlock.state, state);
    }
    let mut flow = flow(gate(UnlockState::Unlocking));
    assert_eq!(
        refused(&mut flow, Event::Unlock(UnlockEvent::RevealToggled)),
        Refusal::Unexpected
    );
}

#[test]
fn an_attempt_masks_the_field_again() {
    let mut flow = flow(Stage::Unlock(Unlock {
        tier: None,
        state: UnlockState::Form { problem: None },
        revealed: true,
    }));
    moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
    let Stage::Unlock(unlock) = flow.stage() else {
        panic!("left the gate")
    };
    assert!(!unlock.revealed);
}

#[test]
fn the_gate_keeps_the_level_its_key_file_named_through_every_state() {
    for tier in [None, Some(Tier::SystemLogin)] {
        let mut flow = flow(Stage::Unlock(Unlock::fresh(tier)));
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Err(UnlockFault::KeyLost))),
        );
        let Stage::Unlock(unlock) = flow.stage() else {
            panic!("left the gate")
        };
        assert_eq!(unlock.tier, tier);
    }
}

#[test]
fn no_unlock_state_counts_attempts() {
    // A refused password, then another, leaves the same state: nothing
    // counts, locks out or waits.
    let mut flow = flow_with(gate(UnlockState::Form { problem: None }), Session::new());
    let mut seen = Vec::new();
    for _ in 0..3 {
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Err(
                UnlockFault::WrongPasswordOrFactor,
            ))),
        );
        seen.push(flow.stage().clone());
    }
    assert!(seen.windows(2).all(|pair| pair[0] == pair[1]));
}
