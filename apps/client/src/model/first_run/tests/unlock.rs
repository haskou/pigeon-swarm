// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock gate: one test per state and per rule of the attempt.

use super::routing::{unlock_events, unlock_states};
use super::{NODE, NUMBER, flow, flow_with, moved, node_form, refused, take_node};
use crate::model::first_run::unlock::Why;
use crate::model::first_run::{
    Effect, Event, FirstRun, LockNote, NodeFor, NodeStep, Outcome, PasswordDoubt, Problem, Refusal,
    Restore, RestoreEvent, SeedHistory, Session, Stage, Unlock, UnlockEvent, UnlockState, Welcome,
    WelcomeEvent, strings,
};
use crate::port::chat::ContactName;
use crate::port::doubles::{account_number, node_address, saved_node};
use crate::port::first_run::{
    AccountNode, HeldAccount, MemorySize, OpenAppFault, OpenStop, ProfileStart, Tier, Unfinished,
    UnlockFault, UnlockPolicy, Unlocked,
};
use crate::port::notices::Unread;

/// The gate in `state`, for a key file that names no level.
pub(super) fn gate(state: UnlockState) -> Stage {
    Stage::Unlock(Unlock {
        tier: None,
        state,
        revealed: false,
    })
}

/// The state of the gate of `flow`.
pub(super) fn state_of(flow: &FirstRun) -> UnlockState {
    let Stage::Unlock(unlock) = flow.stage() else {
        panic!("not on the unlock gate: {:?}", flow.stage())
    };
    unlock.state
}

/// The amounts of memory of a test.
const NEEDED: MemorySize = MemorySize::bytes(1_000_000_000);
const AVAILABLE: MemorySize = MemorySize::bytes(300_000_000);

/// The answer of a good unlock of an account that keeps no node, in a profile
/// whose settings file lists none.
fn unlocked(tier: Tier) -> Unlocked {
    unlocked_with(tier, AccountNode::None { listed: None })
}

/// The answer of a good unlock of an account with the node `node`.
pub(super) fn unlocked_with(tier: Tier, node: AccountNode) -> Unlocked {
    Unlocked {
        account_number: account_number(NUMBER),
        tier,
        changes: Vec::new(),
        node,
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
        UnlockState::FormAfterSend,
        UnlockState::OpenElsewhere,
        UnlockState::NotOpened(Why::Stopped(OpenStop::Files)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::RecordMissing)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::SelfTest)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::NodeAddress)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::Session)),
        UnlockState::NotOpened(Why::Busy),
        UnlockState::NotOpened(Why::NotKnown),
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

/// The node step for the account the unlock opened, as it first shows with no
/// node to start from.
fn node_step_of_the_opened_account() -> Stage {
    node_step("", false)
}

/// The node step for the account the unlock opened, with `text` in its field.
/// `unreadable` says that the account keeps a node that was not read.
fn node_step(text: &str, unreadable: bool) -> Stage {
    Stage::Node(NodeStep {
        form: node_form(text, None),
        purpose: NodeFor::OpenedAccount { unreadable },
    })
}

#[test]
fn a_good_password_on_an_account_with_no_node_anywhere_asks_for_one_in_an_empty_field() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin] {
        let mut flow = flow(gate(UnlockState::Unlocking));
        let effect = moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Ok(unlocked(tier)))),
        );
        // No hand-over yet: the account keeps no node.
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

/// The name of the account that was locked.
pub(super) fn locked_name() -> ContactName {
    ContactName::chosen("Sam Rivera".to_owned())
}

/// The flow after a lock, at the unlock gate the launch check leads to.
pub(super) fn after_a_lock(draft_dropped: bool) -> FirstRun {
    let mut flow = FirstRun::after_lock(LockNote {
        draft_dropped,
        password: PasswordDoubt::MayHaveChanged,
        name: Some(locked_name()),
        ..LockNote::default()
    });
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
        let note = Some(LockNote {
            draft_dropped,
            password: PasswordDoubt::MayHaveChanged,
            name: Some(locked_name()),
            ..LockNote::default()
        });
        assert_eq!(flow.session().lock_note(), note.as_ref());
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Err(
                UnlockFault::WrongPasswordOrFactor,
            ))),
        );
        assert_eq!(flow.session().lock_note(), note.as_ref());
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        moved(
            &mut flow,
            Event::Unlock(UnlockEvent::Answered(Ok(unlocked(Tier::SystemLogin)))),
        );
        assert_eq!(flow.session().lock_note(), None);
    }
}

/// The name that `flow` holds of the account that was locked.
fn name_in(flow: &FirstRun) -> Option<&ContactName> {
    flow.session().lock_note()?.name.as_ref()
}

#[test]
fn the_name_goes_when_the_account_opens_or_the_folder_leads_elsewhere() {
    // Each way an unlock opens or finds an account.
    let kept = Unlocked {
        node: AccountNode::Kept(saved_node(NODE)),
        ..unlocked(Tier::PasswordOnly)
    };
    let removed = HeldAccount {
        account_number: account_number(NUMBER),
        tier: Tier::PasswordOnly,
    };
    for (case, event) in [
        (
            "no node",
            UnlockEvent::Answered(Ok(unlocked(Tier::PasswordOnly))),
        ),
        ("a node", UnlockEvent::Answered(Ok(kept))),
        (
            "unfinished",
            UnlockEvent::FoundUnfinished(Unfinished::NeverSigned, Tier::PasswordOnly),
        ),
        ("a stopped restore", UnlockEvent::FoundStoppedRestore(None)),
        (
            "removed",
            UnlockEvent::FoundRemoved(removed.clone(), Ok(Vec::new())),
        ),
        (
            "no account",
            UnlockEvent::Answered(Err(UnlockFault::IncompleteCreation)),
        ),
    ] {
        let mut flow = after_a_lock(false);
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        assert_eq!(name_in(&flow), Some(&locked_name()), "{case}");
        moved(&mut flow, Event::Unlock(event));
        assert_eq!(name_in(&flow), None, "{case}");
    }
    // Each folder the look after the lock can find but one with an account.
    for start in [
        ProfileStart::Fresh,
        ProfileStart::KeyFileAlone,
        ProfileStart::UnusableKeyFile,
        ProfileStart::DatabaseAlone,
        ProfileStart::TargetRefused,
        ProfileStart::FolderMissing,
        ProfileStart::Unclassified,
    ] {
        let mut flow = FirstRun::after_lock(LockNote {
            name: Some(locked_name()),
            ..LockNote::default()
        });
        moved(&mut flow, Event::Welcome(WelcomeEvent::Launched));
        assert_eq!(name_in(&flow), Some(&locked_name()), "{start:?}");
        moved(&mut flow, Event::Welcome(WelcomeEvent::StartChecked(start)));
        assert_eq!(name_in(&flow), None, "{start:?}");
    }
    assert_eq!(name_in(&FirstRun::after_deletion()), None);
    // A lock where the state of the device cannot be read.
    let mut flow = after_a_lock(false);
    for event in [
        UnlockEvent::Submitted,
        UnlockEvent::NotRead(removed, Unread::State),
        UnlockEvent::LockPressed,
    ] {
        moved(&mut flow, Event::Unlock(event));
    }
    assert_eq!(state_of(&flow), UnlockState::Form { problem: None });
    assert_eq!(name_in(&flow), None);
}

#[test]
fn a_look_at_the_restore_and_back_keeps_the_name() {
    let mut flow = after_a_lock(false);
    moved(&mut flow, Event::Unlock(UnlockEvent::RestorePressed));
    moved(&mut flow, Event::Restore(RestoreEvent::BackPressed));
    assert_eq!(state_of(&flow), UnlockState::Form { problem: None });
    assert_eq!(name_in(&flow), Some(&locked_name()));
}

#[test]
fn the_name_of_a_locked_account_is_in_no_debug_output_of_the_flow() {
    let flow = after_a_lock(false);
    for printed in [
        format!("{flow:?}"),
        format!("{:?}", flow.session()),
        format!("{:?}", flow.session().lock_note()),
    ] {
        assert!(printed.contains("name: Some("), "{printed}");
        assert!(
            !printed.contains("Sam") && !printed.contains("Rivera"),
            "{printed}"
        );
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

/// The flow after a start and the one after a lock, each while the password is
/// checked: the two ways to an unlock, which must not differ.
pub(super) fn after_a_start_and_after_a_lock() -> [(&'static str, FirstRun); 2] {
    let start = flow(gate(UnlockState::Form { problem: None }));
    [("a start", start), ("a lock", after_a_lock(false))].map(|(way, mut flow)| {
        moved(&mut flow, Event::Unlock(UnlockEvent::Submitted));
        (way, flow)
    })
}

/// The effect of the good unlock of `flow` that answers with `node`.
fn opened_with(flow: &mut FirstRun, tier: Tier, node: AccountNode) -> Effect {
    moved(
        flow,
        Event::Unlock(UnlockEvent::Answered(Ok(unlocked_with(tier, node)))),
    )
}

#[test]
fn after_a_start_and_after_a_lock_the_account_opens_on_the_node_it_keeps_and_asks_nothing() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin] {
        for (way, mut flow) in after_a_start_and_after_a_lock() {
            let effect = opened_with(&mut flow, tier, AccountNode::Kept(saved_node(NODE)));
            // No node step: the hand-over starts on the node of the account.
            assert_eq!(effect, Effect::OpenUnlocked(node_address(NODE)), "{way}");
            assert_eq!(state_of(&flow), UnlockState::Opening, "{way}");
            assert_eq!(flow.session().node(), Some(&node_address(NODE)), "{way}");
            assert_eq!(flow.session().tier(), Some(tier), "{way}");
            let effect = moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(Ok(()))));
            assert_eq!(effect, Effect::None, "{way}");
            assert!(flow.is_finished(), "{way}");
        }
    }
}

#[test]
fn the_gate_of_an_opened_account_shows_the_level_the_account_names() {
    let hints = [
        (Some(Tier::SystemLogin), Tier::PasswordOnly),
        (Some(Tier::PasswordOnly), Tier::SystemLogin),
        (None, Tier::Hardware),
    ];
    for (hint, named) in hints {
        let mut flow = flow(Stage::Unlock(Unlock {
            tier: hint,
            state: UnlockState::Unlocking,
            revealed: false,
        }));
        opened_with(&mut flow, named, AccountNode::Kept(saved_node(NODE)));
        assert_eq!(state_of(&flow), UnlockState::Opening, "{hint:?}");
        let Stage::Unlock(gate) = flow.stage() else {
            panic!("not on the unlock gate: {:?}", flow.stage())
        };
        assert_eq!(gate.tier, Some(named), "{hint:?}");
    }
}

#[test]
fn with_no_node_kept_the_first_listed_one_is_in_the_field_and_is_used_only_after_two_presses() {
    let listed = AccountNode::None {
        listed: Some(saved_node(NODE)),
    };
    for (way, mut flow) in after_a_start_and_after_a_lock() {
        let effect = opened_with(&mut flow, Tier::SystemLogin, listed.clone());
        // Nothing is asked or used by itself, and the name and port in the
        // field name no id: the node that answers shows its whole id.
        assert_eq!(effect, Effect::None, "{way}");
        assert_eq!(
            flow.stage(),
            &node_step(saved_node(NODE).name_and_port(), false),
            "{way}"
        );
        assert_eq!(flow.session().node(), None, "{way}");
        // `take_node` sends the field, uses the node that answered and saves it.
        let effect = take_node(&mut flow, NODE);
        assert_eq!(effect, Effect::OpenUnlocked(node_address(NODE)), "{way}");
    }
}

#[test]
fn a_kept_node_that_cannot_be_read_is_said_and_no_listed_node_takes_its_place() {
    for (way, mut flow) in after_a_start_and_after_a_lock() {
        let effect = opened_with(&mut flow, Tier::SystemLogin, AccountNode::Unreadable);
        assert_eq!(effect, Effect::None, "{way}");
        assert_eq!(flow.stage(), &node_step("", true), "{way}");
        assert_eq!(flow.session().node(), None, "{way}");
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
        let effect = take_node(&mut flow, NODE);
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
        (
            Err(OpenAppFault::NotOpen),
            UnlockState::HandOverFailed(OpenAppFault::NotOpen),
        ),
        (
            Err(OpenAppFault::Unclassified),
            UnlockState::HandOverFailed(OpenAppFault::Unclassified),
        ),
    ];
    for tier in [Tier::SystemLogin, Tier::PasswordOnly, Tier::Unrecognised] {
        for (answer, state) in outcomes {
            let mut flow = flow(gate(UnlockState::Unlocking));
            moved(
                &mut flow,
                Event::Unlock(UnlockEvent::Answered(Ok(unlocked(tier)))),
            );
            assert_eq!(flow.session().tier(), Some(tier), "{tier:?} node step");
            take_node(&mut flow, NODE);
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
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let mut flow = flow(gate(UnlockState::Opening));
        moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(Err(fault))));
        assert_eq!(state_of(&flow), UnlockState::HandOverFailed(fault));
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
    assert_eq!(
        flow.session(),
        &Session::new().seed_history_set(SeedHistory::LeftAtUnlock)
    );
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
            UnlockFault::AnotherKeyStore,
            UnlockState::AnotherKeyStore {
                old_store_gone: false,
            },
        ),
        (
            UnlockFault::KeyStoreAdapterFault,
            UnlockState::KeyStoreAdapterFault,
        ),
        (
            UnlockFault::KeyOfAnotherBuild,
            UnlockState::KeyOfAnotherBuild,
        ),
        (UnlockFault::KeyLost, UnlockState::KeyLost),
        (UnlockFault::OpenElsewhere, UnlockState::OpenElsewhere),
        (UnlockFault::TargetRefused, UnlockState::TargetRefused),
        (
            UnlockFault::Stopped(OpenStop::Files),
            UnlockState::NotOpened(Why::Stopped(OpenStop::Files)),
        ),
        (
            UnlockFault::Stopped(OpenStop::RecordMissing),
            UnlockState::NotOpened(Why::Stopped(OpenStop::RecordMissing)),
        ),
        (
            UnlockFault::Stopped(OpenStop::SelfTest),
            UnlockState::NotOpened(Why::Stopped(OpenStop::SelfTest)),
        ),
        (
            UnlockFault::Stopped(OpenStop::NodeAddress),
            UnlockState::NotOpened(Why::Stopped(OpenStop::NodeAddress)),
        ),
        (
            UnlockFault::Stopped(OpenStop::Session),
            UnlockState::NotOpened(Why::Stopped(OpenStop::Session)),
        ),
        (UnlockFault::Busy, UnlockState::NotOpened(Why::Busy)),
        (
            UnlockFault::Unclassified,
            UnlockState::NotOpened(Why::NotKnown),
        ),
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
            let answer = matches!(
                event,
                Event::Unlock(
                    UnlockEvent::Answered(_)
                        | UnlockEvent::FoundRemoved(..)
                        | UnlockEvent::NotRead(_, _)
                )
            );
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
                        | UnlockState::ReadingAgain(_)
                ))
                || (opened && matches!(state, UnlockState::Opening | UnlockState::OpeningToRead));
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
        UnlockState::AnotherKeyStore {
            old_store_gone: false,
        },
        UnlockState::AnotherKeyStore {
            old_store_gone: true,
        },
        UnlockState::KeyOfAnotherBuild,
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
        // What could not be read is read again, with no form.
        if retrying.contains(&state) || matches!(state, UnlockState::NotRead(_)) {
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
        (
            UnlockFault::Unclassified,
            UnlockState::NotOpened(Why::NotKnown),
        ),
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
fn the_link_with_another_device_is_refused_as_not_built() {
    let mut flow = flow(gate(UnlockState::KeyLost));
    assert_eq!(
        refused(&mut flow, Event::Unlock(UnlockEvent::LinkPressed)),
        Refusal::NotBuilt(strings::LINK_DEVICE)
    );
}

#[test]
fn close_ends_the_app_after_an_unexpected_answer_of_the_key_store_and_nowhere_else() {
    for state in unlock_states() {
        let mut flow = flow(gate(state));
        let expected = if state == UnlockState::KeyStoreAdapterFault {
            Outcome::Moved(Effect::CloseApp)
        } else {
            Outcome::Refused(Refusal::Unexpected)
        };
        let close = Event::Unlock(UnlockEvent::ClosePressed);
        assert_eq!(flow.apply(close), expected, "{state:?}");
        assert_eq!(state_of(&flow), state);
    }
}

#[test]
fn restore_is_offered_on_every_state_where_a_new_folder_helps() {
    use crate::model::first_run::unlock::offers_restore;
    for state in unlock_states() {
        let expected = !matches!(
            state,
            UnlockState::Unlocking
                | UnlockState::UnlockingAnyway
                | UnlockState::Improving
                | UnlockState::ImprovingAnyway
                | UnlockState::AskingOldStoreGone
                // No folder helps on this operating system.
                | UnlockState::TargetRefused
                | UnlockState::Opening
                | UnlockState::HandOverFailed(_)
                | UnlockState::Opened
                | UnlockState::NotRead(_)
                | UnlockState::ReadingAgain(_)
                | UnlockState::OpeningToRead
                | UnlockState::OpenedToRead
        );
        assert_eq!(offers_restore(state), expected, "{state:?}");
    }
}

#[test]
fn restore_from_seed_leads_to_a_new_folder_and_back_to_the_same_state() {
    use crate::model::first_run::unlock::offers_restore;
    for state in unlock_states() {
        for revealed in [false, true] {
            let before = Unlock {
                tier: Some(Tier::SystemLogin),
                state,
                revealed,
            };
            let mut flow = flow(Stage::Unlock(before));
            let press = Event::Unlock(UnlockEvent::RestorePressed);
            if !offers_restore(state) {
                refused(&mut flow, press);
                assert_eq!(flow.stage(), &Stage::Unlock(before), "{state:?}");
                continue;
            }
            // Nothing is asked of the backend, there and back.
            assert_eq!(moved(&mut flow, press), Effect::None, "{state:?}");
            assert!(
                matches!(flow.stage(), Stage::Restore(Restore::NewFolder { .. })),
                "{state:?}"
            );
            let back = Event::Restore(RestoreEvent::BackPressed);
            assert_eq!(moved(&mut flow, back), Effect::None, "{state:?}");
            // The field comes back masked, whatever it was.
            let masked = Unlock {
                revealed: false,
                ..before
            };
            assert_eq!(flow.stage(), &Stage::Unlock(masked));
            assert_eq!(flow.session(), &Session::new());
        }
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

/// The gate after an unlock that another key store answered.
fn another_store() -> FirstRun {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let answer = UnlockEvent::Answered(Err(UnlockFault::AnotherKeyStore));
    assert_eq!(moved(&mut flow, Event::Unlock(answer)), Effect::None);
    flow
}

/// The state of another key store, with what the person said of the old one.
const fn answered(old_store_gone: bool) -> UnlockState {
    UnlockState::AnotherKeyStore { old_store_gone }
}

#[test]
fn only_the_confirm_says_that_the_old_store_is_gone_and_no_answer_has_an_effect() {
    for (event, gone) in [
        (UnlockEvent::OldStoreGoneCancelled, false),
        (UnlockEvent::OldStoreGoneConfirmed, true),
    ] {
        let mut flow = another_store();
        assert_eq!(state_of(&flow), answered(false));
        // `Effect::None`: no file, no record and no item of a store is touched.
        for (event, state) in [
            (
                UnlockEvent::OldStoreGonePressed,
                UnlockState::AskingOldStoreGone,
            ),
            (event, answered(gone)),
        ] {
            assert_eq!(moved(&mut flow, Event::Unlock(event)), Effect::None);
            assert_eq!(state_of(&flow), state);
        }
        // Retry stays, and leads to an empty form.
        let retry = moved(&mut flow, Event::Unlock(UnlockEvent::RetryPressed));
        assert_eq!(retry, Effect::None);
        assert_eq!(state_of(&flow), UnlockState::Form { problem: None });
    }
}

#[test]
fn a_new_refusal_forgets_that_the_old_store_is_gone() {
    let mut flow = another_store();
    for event in [
        UnlockEvent::OldStoreGonePressed,
        UnlockEvent::OldStoreGoneConfirmed,
        UnlockEvent::RetryPressed,
        UnlockEvent::Submitted,
        UnlockEvent::Answered(Err(UnlockFault::AnotherKeyStore)),
    ] {
        moved(&mut flow, Event::Unlock(event));
    }
    assert_eq!(state_of(&flow), answered(false));
}

#[test]
fn the_question_opens_from_the_first_screen_only_and_is_answered_only_while_it_is_open() {
    for state in unlock_states() {
        for (event, taken) in [
            (UnlockEvent::OldStoreGonePressed, state == answered(false)),
            (
                UnlockEvent::OldStoreGoneCancelled,
                state == UnlockState::AskingOldStoreGone,
            ),
            (
                UnlockEvent::OldStoreGoneConfirmed,
                state == UnlockState::AskingOldStoreGone,
            ),
        ] {
            let mut flow = flow(gate(state));
            let outcome = flow.apply(Event::Unlock(event.clone()));
            let moved = matches!(outcome, Outcome::Moved(_));
            assert_eq!(moved, taken, "{state:?} {event:?}");
        }
    }
    // Behind the open question neither way on is taken.
    for event in [UnlockEvent::RetryPressed, UnlockEvent::RestorePressed] {
        let mut flow = flow(gate(UnlockState::AskingOldStoreGone));
        assert_eq!(
            refused(&mut flow, Event::Unlock(event)),
            Refusal::Unexpected
        );
    }
}
