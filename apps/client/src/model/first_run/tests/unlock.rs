// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock gate: one test per state and per rule of the attempt.

use super::routing::{unlock_events, unlock_states};
use super::{NODE, NUMBER, flow, flow_with, moved, refused};
use crate::model::first_run::{
    Effect, Event, FirstRun, LockNote, NodeEvent, NodeFor, NodeStep, Problem, Refusal, Session,
    Stage, Unlock, UnlockEvent, UnlockState, Welcome, WelcomeEvent, strings,
};
use crate::port::doubles::{account_number, node_address};
use crate::port::first_run::{
    MemorySize, NodeEntry, OpenAppFault, ProfileStart, Tier, UnlockFault, UnlockPolicy, Unlocked,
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
        UnlockState::Form {
            problem: Some(Problem::WrongPasswordAfterOneAttempt),
        },
        UnlockState::OpenElsewhere,
        UnlockState::Unclassified,
    ]
}

/// The form after "Try anyway", for the amounts of the tests.
const FORM_TRY_ANYWAY: UnlockState = UnlockState::FormTryAnyway {
    needed: NEEDED,
    available: AVAILABLE,
};

/// The refusal for memory that leads to [`FORM_TRY_ANYWAY`].
const MEMORY_SHORT: UnlockState = UnlockState::MemoryShort {
    needed: NEEDED,
    available: AVAILABLE,
};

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
        if with_a_form().contains(&state) || state == FORM_TRY_ANYWAY {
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

/// The flow after a lock, at the unlock gate the launch check leads to.
fn after_a_lock(draft_dropped: bool) -> FirstRun {
    let mut flow = FirstRun::after_lock(Some(node_address(NODE)), LockNote { draft_dropped });
    assert_eq!(
        moved(&mut flow, Event::Welcome(WelcomeEvent::Launched)),
        Effect::CheckStart
    );
    let start = ProfileStart::ProfileExists { tier: None };
    moved(&mut flow, Event::Welcome(WelcomeEvent::StartChecked(start)));
    flow
}

#[test]
fn the_gate_after_a_lock_keeps_the_note_until_the_account_opens() {
    for draft_dropped in [false, true] {
        let mut flow = after_a_lock(draft_dropped);
        assert_eq!(state_of(&flow), UnlockState::Form { problem: None });
        let note = Some(LockNote { draft_dropped });
        assert_eq!(flow.session().lock_note(), note);
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Err(
                UnlockFault::WrongPasswordOrFactor,
            ))),
        );
        assert_eq!(flow.session().lock_note(), note);
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Ok(unlocked(Tier::SystemLogin)))),
        );
        assert_eq!(flow.session().lock_note(), None);
    }
}

#[test]
fn a_gate_that_no_lock_led_to_has_no_note() {
    assert_eq!(
        flow(gate(UnlockState::Form { problem: None }))
            .session()
            .lock_note(),
        None
    );
}

#[test]
fn a_good_password_after_a_lock_goes_straight_to_the_app_on_the_node_of_the_locked_window() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin] {
        let mut flow = after_a_lock(false);
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        let effect = moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Ok(unlocked(tier)))),
        );
        // No node step: the hand-over starts on the node the window had.
        assert_eq!(effect, Effect::OpenUnlocked(node_address(NODE)));
        assert_eq!(state_of(&flow), UnlockState::Opening);
        assert_eq!(flow.session().node(), Some(&node_address(NODE)));
        assert_eq!(flow.session().tier(), Some(tier));
        let effect = moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(Ok(()))));
        assert_eq!(effect, Effect::None);
        assert!(flow.is_finished());
    }
}

#[test]
fn a_lock_of_a_window_with_no_node_leaves_the_node_step_after_the_unlock() {
    let mut flow = FirstRun::after_lock(
        None,
        LockNote {
            draft_dropped: false,
        },
    );
    moved(&mut flow, Event::Welcome(WelcomeEvent::Launched));
    let start = ProfileStart::ProfileExists { tier: None };
    moved(&mut flow, Event::Welcome(WelcomeEvent::StartChecked(start)));
    moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
    let effect = moved(
        &mut flow,
        Event::Unlock(UnlockEvent::Answered(Ok(unlocked(Tier::SystemLogin)))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &node_step_of_the_opened_account());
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
            let waits = (answer
                && matches!(
                    state,
                    UnlockState::Unlocking
                        | UnlockState::UnlockingAnyway
                        | UnlockState::Improving
                        | UnlockState::ImprovingAnyway
                ))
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
fn a_store_that_cannot_answer_is_apart_from_a_lost_key_and_from_an_unnamed_failure() {
    let faults = [
        (
            UnlockFault::KeyStoreTemporary,
            UnlockState::KeyStoreTemporary,
        ),
        (UnlockFault::KeyLost, UnlockState::KeyLost),
        (UnlockFault::Unclassified, UnlockState::Unclassified),
    ];
    for (fault, state) in faults {
        let mut flow = flow(gate(UnlockState::Unlocking));
        moved(&mut flow, Event::Unlock(UnlockEvent::Answered(Err(fault))));
        assert_eq!(state_of(&flow), state, "{fault:?}");
    }
    // The temporary store offers the retry that a lost key never gets.
    let mut temporary = flow(gate(UnlockState::KeyStoreTemporary));
    moved(&mut temporary, Event::Unlock(UnlockEvent::RetryPressed));
    let mut lost = flow(gate(UnlockState::KeyLost));
    assert_eq!(
        refused(&mut lost, Event::Unlock(UnlockEvent::RetryPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn the_raise_of_the_key_shows_the_improving_state_and_the_answer_still_opens() {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let effect = moved(&mut flow, Event::Unlock(UnlockEvent::RaiseStarted));
    assert_eq!(effect, Effect::None);
    assert_eq!(state_of(&flow), UnlockState::Improving);
    // A second notice is not one the state waits for.
    assert_eq!(
        refused(&mut flow, Event::Unlock(UnlockEvent::RaiseStarted)),
        Refusal::Unexpected
    );
    moved(
        &mut flow,
        Event::Unlock(UnlockEvent::Answered(Ok(unlocked(Tier::SystemLogin)))),
    );
    assert!(matches!(flow.stage(), Stage::Node(_)), "{:?}", flow.stage());
    assert_eq!(flow.session().tier(), Some(Tier::SystemLogin));
}

#[test]
fn a_refusal_after_the_raise_began_is_shown_like_any_other() {
    let mut flow = flow(gate(UnlockState::Improving));
    moved(
        &mut flow,
        Event::Unlock(UnlockEvent::Answered(Err(
            UnlockFault::WrongPasswordOrFactor,
        ))),
    );
    assert_eq!(
        state_of(&flow),
        UnlockState::Form {
            problem: Some(Problem::WrongPassword)
        }
    );
}

#[test]
fn the_notice_of_a_raise_is_refused_everywhere_but_while_the_account_opens() {
    for state in unlock_states() {
        if matches!(state, UnlockState::Unlocking | UnlockState::UnlockingAnyway) {
            continue;
        }
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(UnlockEvent::RaiseStarted)),
            Refusal::Unexpected,
            "{state:?}"
        );
    }
}

#[test]
fn try_anyway_asks_for_the_password_again_and_its_one_submit_skips_the_memory_check() {
    let short = UnlockState::MemoryShort {
        needed: NEEDED,
        available: AVAILABLE,
    };
    let mut flow = flow(gate(short));
    let effect = moved(&mut flow, Event::Unlock(UnlockEvent::TryAnywayPressed));
    assert_eq!(effect, Effect::None, "nothing is sent before the password");
    assert_eq!(state_of(&flow), FORM_TRY_ANYWAY);
    let effect = moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
    assert_eq!(effect, Effect::Unlock(UnlockPolicy::TryAnyway));
    assert_eq!(state_of(&flow), UnlockState::UnlockingAnyway);
    // A short refusal again leads back to the choice, never to a standing
    // permission: the next submit after Retry is the checked one.
    moved(
        &mut flow,
        Event::Unlock(UnlockEvent::Answered(Err(UnlockFault::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        }))),
    );
    assert_eq!(state_of(&flow), short);
    moved(&mut flow, Event::Unlock(UnlockEvent::RetryPressed));
    let effect = moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
    assert_eq!(effect, Effect::Unlock(UnlockPolicy::Checked));
}

#[test]
fn try_anyway_is_offered_by_the_memory_state_only() {
    for state in unlock_states() {
        if matches!(state, UnlockState::MemoryShort { .. }) {
            continue;
        }
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(UnlockEvent::TryAnywayPressed)),
            Refusal::Unexpected,
            "{state:?}"
        );
    }
}

#[test]
fn a_failed_attempt_after_try_anyway_never_keeps_the_choice_in_the_model() {
    // The model holds no flag for the choice: every state that is not the
    // form after Try anyway submits under the checked policy.
    let mut flow = flow(gate(FORM_TRY_ANYWAY));
    moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
    moved(
        &mut flow,
        Event::Unlock(UnlockEvent::Answered(Err(
            UnlockFault::WrongPasswordOrFactor,
        ))),
    );
    let effect = moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
    assert_eq!(effect, Effect::Unlock(UnlockPolicy::Checked));
}

#[test]
fn back_from_the_form_after_try_anyway_sends_nothing_and_returns_to_the_same_refusal() {
    let mut flow = flow(gate(MEMORY_SHORT));
    moved(&mut flow, Event::Unlock(UnlockEvent::TryAnywayPressed));
    let effect = moved(&mut flow, Event::Unlock(UnlockEvent::BackPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(state_of(&flow), MEMORY_SHORT);
    // Back leaves nothing behind: Retry and Try anyway are there as before.
    moved(&mut flow, Event::Unlock(UnlockEvent::TryAnywayPressed));
    assert_eq!(state_of(&flow), FORM_TRY_ANYWAY);
}

#[test]
fn back_is_the_form_after_try_anyway_only() {
    for state in unlock_states() {
        if state == FORM_TRY_ANYWAY {
            continue;
        }
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(UnlockEvent::BackPressed)),
            Refusal::Unexpected,
            "{state:?}"
        );
    }
}

#[test]
fn a_wrong_password_after_the_try_anyway_attempt_says_so_and_the_next_submit_is_checked() {
    let after_one = UnlockState::Form {
        problem: Some(Problem::WrongPasswordAfterOneAttempt),
    };
    for raised in [false, true] {
        let mut flow = flow(gate(FORM_TRY_ANYWAY));
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        if raised {
            moved(&mut flow, Event::Unlock(UnlockEvent::RaiseStarted));
            assert_eq!(state_of(&flow), UnlockState::ImprovingAnyway);
        }
        let effect = moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Err(
                UnlockFault::WrongPasswordOrFactor,
            ))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(state_of(&flow), after_one, "raised {raised}");
        assert_eq!(flow.session(), &Session::new(), "no session fact");
        let effect = moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        assert_eq!(effect, Effect::Unlock(UnlockPolicy::Checked));
    }
}

#[test]
fn only_a_wrong_password_after_try_anyway_gets_the_one_attempt_wording() {
    // Another fault after that attempt shows its usual state.
    for fault in [
        UnlockFault::KeyLost,
        UnlockFault::KeyStoreTemporary,
        UnlockFault::AllocFailed,
        UnlockFault::Unclassified,
    ] {
        let mut anyway = flow(gate(UnlockState::UnlockingAnyway));
        let mut checked = flow(gate(UnlockState::Unlocking));
        moved(
            &mut anyway,
            Event::Unlock(UnlockEvent::Answered(Err(fault))),
        );
        moved(
            &mut checked,
            Event::Unlock(UnlockEvent::Answered(Err(fault))),
        );
        assert_eq!(state_of(&anyway), state_of(&checked), "{fault:?}");
    }
    // A checked wrong password is the plain one.
    let mut checked = flow(gate(UnlockState::Unlocking));
    moved(
        &mut checked,
        Event::Unlock(UnlockEvent::Answered(Err(
            UnlockFault::WrongPasswordOrFactor,
        ))),
    );
    assert_eq!(
        state_of(&checked),
        UnlockState::Form {
            problem: Some(Problem::WrongPassword)
        }
    );
}

#[test]
fn the_ways_that_are_not_built_are_refused_with_their_part() {
    let cases = [
        (
            UnlockState::Form { problem: None },
            UnlockEvent::RestorePressed,
            strings::RESTORE_FROM_SEED,
        ),
        (
            UnlockState::KeyLost,
            UnlockEvent::RestorePressed,
            strings::RESTORE_FROM_SEED,
        ),
        (
            UnlockState::KeyLost,
            UnlockEvent::LinkPressed,
            strings::LINK_DEVICE,
        ),
        (
            UnlockState::KeyStoreAdapterFault,
            UnlockEvent::ClosePressed,
            strings::unlock::CLOSE_APP,
        ),
    ];
    for (state, event, part) in cases {
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(event)),
            Refusal::NotBuilt(part)
        );
    }
}

#[test]
fn restore_is_offered_on_every_state_but_the_ones_that_wait_or_are_past_the_open() {
    use crate::model::first_run::unlock::offers_restore;
    for state in unlock_states() {
        let expected = !matches!(
            state,
            UnlockState::Unlocking
                | UnlockState::UnlockingAnyway
                | UnlockState::Improving
                | UnlockState::ImprovingAnyway
                | UnlockState::Opening
                | UnlockState::HandOverFailed
                | UnlockState::Opened
        );
        assert_eq!(offers_restore(state), expected, "{state:?}");
    }
}

#[test]
fn restore_from_seed_names_its_part_on_every_state_that_offers_it() {
    use crate::model::first_run::unlock::offers_restore;
    for state in unlock_states() {
        if !offers_restore(state) {
            continue;
        }
        let mut flow = flow(gate(state));
        assert_eq!(
            refused(&mut flow, Event::Unlock(UnlockEvent::RestorePressed)),
            Refusal::NotBuilt(strings::RESTORE_FROM_SEED),
            "{state:?}"
        );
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
    for tier in [None, Some(Tier::SystemLogin), Some(Tier::Hardware)] {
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
