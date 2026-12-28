// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock of a device that was removed, and of one whose state cannot be
//! read: neither opens as normal.

use super::routing::{unlock_events, unlock_states};
use super::unlock::{after_a_start_and_after_a_lock, gate, state_of, unlocked_with};
use super::{NODE, NUMBER, flow, moved, refused};
use crate::model::first_run::{
    Effect, Event, FirstRun, LockNote, Outcome, PasswordDoubt, Refusal, Stage, Unlock, UnlockEvent,
    UnlockState, WelcomeEvent,
};
use crate::port::doubles::{account_number, node_address, saved_node};
use crate::port::first_run::{
    AccountNode, HeldAccount, OpenAppFault, ProfileStart, Tier, UnlockFault,
};
use crate::port::notices::Unread;

/// The account of a device that is not known to belong to it.
fn held(tier: Tier) -> HeldAccount {
    HeldAccount {
        account_number: account_number(NUMBER),
        tier,
    }
}

/// The gate once the unlock could not read the state of this device.
fn state_not_read() -> FirstRun {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let answer = UnlockEvent::NotRead(held(Tier::SystemLogin), Unread::State);
    assert_eq!(moved(&mut flow, Event::Unlock(answer)), Effect::None);
    flow
}

#[test]
fn a_removed_device_goes_to_the_app_for_reading_only_and_asks_for_no_node() {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let found = UnlockEvent::FoundRemoved(held(Tier::SystemLogin), Ok(Vec::new()));
    assert_eq!(moved(&mut flow, Event::Unlock(found)), Effect::OpenToRead);
    assert_eq!(state_of(&flow), UnlockState::OpeningToRead);
    assert!(!flow.is_opened_to_read());
    let opened = Event::Unlock(UnlockEvent::AppOpened(Ok(())));
    assert_eq!(moved(&mut flow, opened), Effect::None);
    assert!(flow.is_opened_to_read());
    assert!(
        !flow.is_finished(),
        "a removed device opened as a normal one"
    );
    assert_eq!(flow.session().tier(), Some(Tier::SystemLogin));
    assert_eq!(
        flow.session().account_number(),
        Some(&account_number(NUMBER))
    );
}

#[test]
fn the_gate_of_a_removed_device_shows_the_level_the_account_names() {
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
        let found = UnlockEvent::FoundRemoved(held(named), Ok(Vec::new()));
        moved(&mut flow, Event::Unlock(found));
        assert_eq!(state_of(&flow), UnlockState::OpeningToRead, "{hint:?}");
        let Stage::Unlock(gate) = flow.stage() else {
            panic!("not on the unlock gate: {:?}", flow.stage())
        };
        assert_eq!(gate.tier, Some(named), "{hint:?}");
    }
}

#[test]
fn after_a_start_and_after_a_lock_a_removed_device_has_no_node() {
    for (way, mut flow) in after_a_start_and_after_a_lock() {
        let found = Event::Unlock(UnlockEvent::FoundRemoved(
            held(Tier::PasswordOnly),
            Ok(Vec::new()),
        ));
        assert_eq!(moved(&mut flow, found), Effect::OpenToRead, "{way}");
        assert_eq!(flow.session().node(), None, "{way}");
        assert_eq!(flow.session().lock_note(), None, "{way}");
    }
}

#[test]
fn a_removed_device_the_app_cannot_take_is_a_dead_end_that_says_so() {
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let mut flow = flow(gate(UnlockState::OpeningToRead));
        moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(Err(fault))));
        assert_eq!(
            state_of(&flow),
            UnlockState::HandOverFailed(fault),
            "{fault:?}"
        );
    }
}

#[test]
fn a_state_that_cannot_be_read_never_opens_as_normal() {
    let mut flow = state_not_read();
    assert_eq!(state_of(&flow), UnlockState::NotRead(Unread::State));
    // No event but the two answers it offers leaves the state.
    for event in unlock_events() {
        let mut tried = flow.clone();
        let outcome = tried.apply(event.clone());
        let offered = matches!(
            event,
            Event::Unlock(UnlockEvent::RetryPressed | UnlockEvent::LockPressed)
        );
        assert_eq!(matches!(outcome, Outcome::Moved(_)), offered, "{event:?}");
        assert!(
            !tried.is_finished() && !tried.is_opened_to_read(),
            "{event:?}"
        );
    }
    // However often the read fails, it stays closed.
    for _ in 0..3 {
        let again = Event::Unlock(UnlockEvent::RetryPressed);
        assert_eq!(moved(&mut flow, again), Effect::ReadStateAgain);
        assert_eq!(state_of(&flow), UnlockState::ReadingAgain(Unread::State));
        let answer = UnlockEvent::NotRead(held(Tier::SystemLogin), Unread::State);
        assert_eq!(moved(&mut flow, Event::Unlock(answer)), Effect::None);
        assert_eq!(state_of(&flow), UnlockState::NotRead(Unread::State));
    }
    let fault = UnlockEvent::Answered(Err(UnlockFault::Unclassified));
    moved(&mut flow, Event::Unlock(UnlockEvent::RetryPressed));
    assert_eq!(moved(&mut flow, Event::Unlock(fault)), Effect::None);
    assert_eq!(state_of(&flow), UnlockState::NotRead(Unread::State));
}

#[test]
fn a_state_that_is_read_at_last_opens_as_what_it_is() {
    let again = Event::Unlock(UnlockEvent::RetryPressed);
    let mut member = state_not_read();
    moved(&mut member, again.clone());
    let no_node = unlocked_with(Tier::SystemLogin, AccountNode::None { listed: None });
    let answer = UnlockEvent::Answered(Ok(no_node));
    // It keeps no node and asks for one, as after any unlock.
    assert_eq!(moved(&mut member, Event::Unlock(answer)), Effect::None);
    assert_ne!(
        member.stage(),
        &gate(UnlockState::ReadingAgain(Unread::State)),
        "the account did not open"
    );
    let mut removed = state_not_read();
    moved(&mut removed, again);
    let answer = UnlockEvent::FoundRemoved(held(Tier::SystemLogin), Ok(Vec::new()));
    assert_eq!(
        moved(&mut removed, Event::Unlock(answer)),
        Effect::OpenToRead
    );
}

#[test]
fn after_a_start_and_after_a_lock_a_state_read_at_last_opens_on_the_kept_node_and_not_before() {
    for (way, mut flow) in after_a_start_and_after_a_lock() {
        let unknown = Event::Unlock(UnlockEvent::NotRead(held(Tier::SystemLogin), Unread::State));
        assert_eq!(moved(&mut flow, unknown), Effect::None, "{way}");
        assert_eq!(flow.session().node(), None, "{way}");
        let again = Event::Unlock(UnlockEvent::RetryPressed);
        assert_eq!(moved(&mut flow, again), Effect::ReadStateAgain, "{way}");
        assert_eq!(flow.session().node(), None, "{way}");
        let kept = unlocked_with(Tier::SystemLogin, AccountNode::Kept(saved_node(NODE)));
        let answer = Event::Unlock(UnlockEvent::Answered(Ok(kept)));
        let opening = Effect::OpenUnlocked(node_address(NODE));
        assert_eq!(moved(&mut flow, answer), opening, "{way}");
    }
}

#[test]
fn lock_closes_the_account_whose_state_cannot_be_read_and_asks_for_the_password() {
    let mut flow = state_not_read();
    let lock = Event::Unlock(UnlockEvent::LockPressed);
    assert_eq!(moved(&mut flow, lock), Effect::CloseUnlocked);
    assert_eq!(state_of(&flow), UnlockState::Form { problem: None });
    assert_eq!(flow.session().lock_note(), Some(&LockNote::default()));
}

#[test]
fn a_lock_where_the_state_cannot_be_read_keeps_the_removal_that_led_to_the_gate() {
    for removed in [false, true] {
        let mut flow = FirstRun::after_lock(LockNote {
            password: PasswordDoubt::Settled,
            draft_dropped: true,
            send_unanswered: true,
            removed,
            name: None,
        });
        let start = ProfileStart::ProfileExists { tier: None };
        for event in [
            Event::Welcome(WelcomeEvent::Launched),
            Event::Welcome(WelcomeEvent::StartChecked(start)),
            Event::Unlock(UnlockEvent::Submitted),
            Event::Unlock(UnlockEvent::NotRead(held(Tier::SystemLogin), Unread::State)),
            Event::Unlock(UnlockEvent::LockPressed),
        ] {
            moved(&mut flow, event);
        }
        // The messages are the ones of this lock: it dropped none.
        let note = LockNote {
            removed,
            ..LockNote::default()
        };
        assert_eq!(flow.session().lock_note(), Some(&note));
    }
}

#[test]
fn lock_waits_for_the_read_that_runs_so_no_late_answer_meets_a_later_unlock() {
    let mut flow = state_not_read();
    moved(&mut flow, Event::Unlock(UnlockEvent::RetryPressed));
    for event in [UnlockEvent::LockPressed, UnlockEvent::RetryPressed] {
        let refusal = refused(&mut flow, Event::Unlock(event));
        assert!(
            matches!(refusal, Refusal::Busy | Refusal::Unexpected),
            "{refusal:?}"
        );
        assert_eq!(state_of(&flow), UnlockState::ReadingAgain(Unread::State));
    }
}

#[test]
fn no_state_but_the_hand_over_of_a_removed_device_is_open_for_reading() {
    for state in unlock_states() {
        assert_eq!(
            flow(gate(state)).is_opened_to_read(),
            state == UnlockState::OpenedToRead,
            "{state:?}"
        );
        assert_eq!(
            flow(gate(state)).is_finished(),
            state == UnlockState::Opened,
            "{state:?}"
        );
    }
}
