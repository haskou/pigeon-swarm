// SPDX-License-Identifier: AGPL-3.0-only
//! The notices about the own devices: what is shown after the password, what an
//! answer needs before it counts, and what a list that cannot be read does.

use super::unlock::{gate, state_of, unlocked_with};
use super::{NODE, NUMBER, flow, flow_with, moved, refused};
use crate::model::first_run::notices::{ChangeNote, Drawn, GuideFrom, Phase, View};
use crate::model::first_run::{
    Effect, Event, FirstRun, LockNote, Notices, NoticesEvent, Outcome, Refusal, Session, Stage,
    UnlockEvent, UnlockState,
};
use crate::port::doubles::{
    account_number, held, in_account, node_address, own_change, saved_node,
};
use crate::port::first_run::{AccountNode, Tier};
use crate::port::notices::{
    AnswerFault, NotRead, OwnAnswer, OwnChange, OwnChangeKind as Kind, OwnChanges, ThisDevice,
    Unread,
};

/// An added device as the change `number`.
fn added(number: u64) -> OwnChange {
    own_change(number, &[Kind::DeviceAdded])
}

/// The flow right after an unlock that found `changes`, on the kept node.
fn opened(changes: Vec<OwnChange>) -> (FirstRun, Effect) {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let mut found = unlocked_with(Tier::SystemLogin, AccountNode::Kept(saved_node(NODE)));
    found.changes = changes;
    let effect = moved(&mut flow, Event::Unlock(UnlockEvent::Answered(Ok(found))));
    (flow, effect)
}

/// The flow of a removed device right after the unlock.
fn opened_removed(changes: Result<Vec<OwnChange>, NotRead>) -> FirstRun {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let found = UnlockEvent::FoundRemoved(held(), changes);
    assert_eq!(moved(&mut flow, Event::Unlock(found)), Effect::OpenToRead);
    flow
}

fn tell(flow: &mut FirstRun, event: NoticesEvent) -> Effect {
    moved(flow, Event::Notices(event))
}

fn turned_down(flow: &mut FirstRun, event: NoticesEvent) -> Refusal {
    refused(flow, Event::Notices(event))
}

fn notices(flow: &FirstRun) -> &Notices {
    flow.session().notices()
}

/// The change on screen.
fn drawn(flow: &FirstRun) -> Drawn {
    let View::Change(drawn) = notices(flow).view() else {
        panic!("no change on screen: {:?}", notices(flow).view())
    };
    drawn.clone()
}

/// Ends the wait of the answers on screen.
fn wait(flow: &mut FirstRun) {
    let round = notices(flow).round();
    assert_eq!(tell(flow, NoticesEvent::WaitOver { round }), Effect::None);
}

fn press(flow: &FirstRun, answer: OwnAnswer) -> NoticesEvent {
    NoticesEvent::AnswerPressed {
        round: notices(flow).round(),
        answer,
    }
}

/// Answers the change on screen after its wait, and stores the answer.
fn answer(flow: &mut FirstRun, answer: OwnAnswer) {
    wait(flow);
    let change = drawn(flow).change.id();
    let event = press(flow, answer);
    assert_eq!(tell(flow, event), Effect::AnswerChange(change, answer));
    let stored = NoticesEvent::Answered {
        change,
        result: Ok(()),
    };
    assert_eq!(tell(flow, stored), Effect::None);
}

#[test]
fn a_pending_change_is_on_screen_at_once_and_the_way_to_the_node_goes_on_behind_it() {
    let (flow, effect) = opened(vec![added(1)]);
    assert_eq!(drawn(&flow).change, added(1));
    // The answer changes nothing in the account, so nothing waits for it.
    assert_eq!(effect, Effect::OpenUnlocked(node_address(NODE)));
    assert_eq!(state_of(&flow), UnlockState::Opening);
}

#[test]
fn an_account_that_keeps_no_node_shows_its_change_over_the_node_step() {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let mut found = unlocked_with(Tier::SystemLogin, AccountNode::None { listed: None });
    found.changes = vec![added(1)];
    let found = Event::Unlock(UnlockEvent::Answered(Ok(found)));
    assert_eq!(moved(&mut flow, found), Effect::None);
    assert!(matches!(flow.stage(), Stage::Node(_)), "{:?}", flow.stage());
    assert_eq!(drawn(&flow).change, added(1));
}

#[test]
fn no_notice_goes_straight_to_the_start() {
    let (flow, effect) = opened(Vec::new());
    assert_eq!(notices(&flow).view(), &View::Away);
    assert_eq!(effect, Effect::OpenUnlocked(node_address(NODE)));
}

#[test]
fn changes_that_cannot_be_read_open_nothing_until_they_are() {
    let mut flow = flow(gate(UnlockState::Unlocking));
    let unread = Event::Unlock(UnlockEvent::NotRead(held(), Unread::Notices));
    assert_eq!(moved(&mut flow, unread.clone()), Effect::None);
    assert_eq!(state_of(&flow), UnlockState::NotRead(Unread::Notices));
    let again = Event::Unlock(UnlockEvent::RetryPressed);
    assert_eq!(moved(&mut flow, again.clone()), Effect::ReadStateAgain);
    assert_eq!(state_of(&flow), UnlockState::ReadingAgain(Unread::Notices));
    moved(&mut flow, unread);
    assert_eq!(state_of(&flow), UnlockState::NotRead(Unread::Notices));
    assert!(!flow.is_finished() && !flow.is_opened_to_read());
    // Read at last, they are on screen first.
    moved(&mut flow, again);
    let mut found = unlocked_with(Tier::SystemLogin, AccountNode::Kept(saved_node(NODE)));
    found.changes = vec![added(1)];
    moved(&mut flow, Event::Unlock(UnlockEvent::Answered(Ok(found))));
    assert_eq!(drawn(&flow).change, added(1));
}

#[test]
fn the_removal_is_shown_first_in_a_full_list() {
    let removal = own_change(8, &[Kind::DeviceAdded, Kind::ThisDeviceRemoved]);
    let displaced = own_change(7, &[Kind::ThisDeviceDisplaced]);
    let full = own_change(5, &[Kind::ObservationFull]);
    let mut listed: Vec<OwnChange> = (1..5).map(added).collect();
    listed.extend([full.clone(), displaced.clone(), removal.clone()]);
    let mut flow = opened_removed(Ok(listed));
    let mut seen = Vec::new();
    while let View::Change(on_screen) = notices(&flow).view().clone() {
        seen.push(on_screen.change);
        answer(&mut flow, OwnAnswer::Mine);
    }
    // After the two that hit this device, the order of the list.
    let mut expected = vec![removal, displaced];
    expected.extend((1..5).map(added));
    expected.push(full);
    assert_eq!(seen, expected);
    assert_eq!(notices(&flow).waiting(), 0);
}

#[test]
fn guidance_opens_only_after_the_answer_is_saved() {
    let (mut flow, _) = opened(vec![added(1), added(2)]);
    wait(&mut flow);
    let event = press(&flow, OwnAnswer::NotMine);
    tell(&mut flow, event);
    assert_eq!(drawn(&flow).phase, Phase::Saving(OwnAnswer::NotMine));
    let stored = NoticesEvent::Answered {
        change: added(1).id(),
        result: Ok(()),
    };
    tell(&mut flow, stored);
    assert_eq!(notices(&flow).view(), &View::Guide(GuideFrom::Answer));
    // The guide leads on to the next change, which waits again.
    tell(&mut flow, NoticesEvent::GuideLeft);
    assert_eq!(drawn(&flow).change, added(2));
    assert_eq!(drawn(&flow).phase, Phase::Waiting);
}

#[test]
fn an_answer_that_fails_keeps_the_notice_and_its_buttons() {
    for said in [OwnAnswer::Mine, OwnAnswer::NotMine] {
        let (mut flow, _) = opened(vec![added(1)]);
        wait(&mut flow);
        let event = press(&flow, said);
        tell(&mut flow, event);
        let failed = NoticesEvent::Answered {
            change: added(1).id(),
            result: Err(AnswerFault::NotSaved),
        };
        assert_eq!(tell(&mut flow, failed), Effect::None);
        let shown = drawn(&flow);
        assert_eq!(shown.change, added(1));
        assert_eq!(shown.note, Some(ChangeNote::NotSaved));
        // The person answers again, and that one is stored.
        answer(&mut flow, OwnAnswer::Mine);
        assert_eq!(notices(&flow).waiting(), 0);
    }
}

#[test]
fn a_replaced_change_is_shown_again_not_answered() {
    let (mut flow, _) = opened(vec![added(1)]);
    wait(&mut flow);
    let event = press(&flow, OwnAnswer::Mine);
    tell(&mut flow, event);
    let gone = NoticesEvent::Answered {
        change: added(1).id(),
        result: Err(AnswerFault::Gone),
    };
    assert_eq!(tell(&mut flow, gone), Effect::ReadChanges);
    assert_eq!(drawn(&flow).phase, Phase::Rereading);
    // The list has another change in its place: it gets no answer.
    tell(&mut flow, NoticesEvent::Listed(in_account(vec![added(2)])));
    let shown = drawn(&flow);
    assert_eq!(shown.change, added(2));
    assert_eq!(shown.note, Some(ChangeNote::ListChanged));
    assert_eq!(shown.phase, Phase::Waiting);
    // With nothing left the notices go, and no word is said about an answer.
    let (mut flow, _) = opened(vec![added(1)]);
    wait(&mut flow);
    let event = press(&flow, OwnAnswer::Mine);
    tell(&mut flow, event);
    let gone = NoticesEvent::Answered {
        change: added(1).id(),
        result: Err(AnswerFault::Gone),
    };
    tell(&mut flow, gone);
    tell(&mut flow, NoticesEvent::Listed(in_account(Vec::new())));
    assert_eq!(notices(&flow).view(), &View::Away);
}

#[test]
fn decide_later_answers_nothing_and_the_view_is_first_again() {
    let (mut flow, _) = opened(vec![added(1)]);
    wait(&mut flow);
    let round = notices(&flow).round();
    let later = NoticesEvent::LaterPressed { round };
    assert_eq!(tell(&mut flow, later), Effect::None);
    assert_eq!(notices(&flow).view(), &View::Away);
    // The bar still counts it, and its button brings it back.
    assert_eq!(notices(&flow).waiting(), 1);
    assert_eq!(tell(&mut flow, NoticesEvent::ViewPressed), Effect::None);
    assert_eq!(drawn(&flow).change, added(1));
    // The next unlock lists it again, and it comes first.
    let (flow, _) = opened(vec![added(1)]);
    assert_eq!(drawn(&flow).change, added(1));
}

#[test]
fn a_change_while_open_moves_only_the_bar() {
    let (mut flow, _) = opened(Vec::new());
    tell(&mut flow, NoticesEvent::Listed(in_account(vec![added(1)])));
    assert_eq!(notices(&flow).view(), &View::Away);
    assert_eq!(notices(&flow).waiting(), 1);
    // Over a change on screen a later one waits its turn.
    tell(&mut flow, NoticesEvent::ViewPressed);
    let round = notices(&flow).round();
    let two = in_account(vec![added(1), added(2)]);
    tell(&mut flow, NoticesEvent::Listed(two));
    assert_eq!(drawn(&flow).change, added(1));
    assert_eq!(notices(&flow).after(&added(1)), 1);
    assert_eq!(notices(&flow).round(), round, "the wait began again");
}

#[test]
fn the_bar_has_no_event_that_closes_it() {
    let (mut flow, _) = opened(Vec::new());
    tell(&mut flow, NoticesEvent::Listed(in_account(vec![added(1)])));
    for event in [
        NoticesEvent::ViewPressed,
        NoticesEvent::LaterPressed { round: 0 },
        NoticesEvent::AnswerPressed {
            round: 0,
            answer: OwnAnswer::Mine,
        },
        NoticesEvent::GuidePressed,
        NoticesEvent::GuideLeft,
        NoticesEvent::WaitOver { round: 0 },
        NoticesEvent::RetryPressed,
        NoticesEvent::Listed(OwnChanges::NOT_READ),
        NoticesEvent::Answered {
            change: added(1).id(),
            result: Ok(()),
        },
    ] {
        let mut tried = flow.clone();
        let _ = tried.apply(Event::Notices(event.clone()));
        assert_eq!(notices(&tried).waiting(), 1, "{event:?}");
    }
}

#[test]
fn a_failed_read_is_never_an_empty_list() {
    let (mut flow, _) = opened(vec![added(1)]);
    tell(&mut flow, NoticesEvent::Listed(OwnChanges::NOT_READ));
    assert_eq!(notices(&flow).unread(), Some(Unread::Notices));
    assert_eq!(notices(&flow).waiting(), 1);
    assert_eq!(drawn(&flow).change, added(1), "the change left the screen");
    // Each half has its own fault.
    for (this_device, changes, unread) in [
        (Err(NotRead), Ok(Vec::new()), Unread::State),
        (Ok(ThisDevice::InAccount), Err(NotRead), Unread::Notices),
    ] {
        let (mut flow, _) = opened(Vec::new());
        let half = OwnChanges {
            this_device,
            changes,
        };
        tell(&mut flow, NoticesEvent::Listed(half));
        assert_eq!(notices(&flow).unread(), Some(unread));
        assert_eq!(
            tell(&mut flow, NoticesEvent::RetryPressed),
            Effect::ReadChanges
        );
        assert!(notices(&flow).reading());
        assert_eq!(
            turned_down(&mut flow, NoticesEvent::RetryPressed),
            Refusal::Busy
        );
        tell(&mut flow, NoticesEvent::Listed(in_account(Vec::new())));
        assert_eq!(notices(&flow).unread(), None);
        assert!(!notices(&flow).reading());
    }
}

/// The three ways the answers of a change come on screen under the pointer.
fn drawn_anew() -> [(&'static str, FirstRun); 3] {
    let (first, _) = opened(vec![added(1), added(2)]);
    let (mut next, _) = opened(vec![added(1), added(2)]);
    answer(&mut next, OwnAnswer::Mine);
    let (mut failed, _) = opened(vec![added(1), added(2)]);
    wait(&mut failed);
    let event = press(&failed, OwnAnswer::Mine);
    tell(&mut failed, event);
    let result = NoticesEvent::Answered {
        change: added(1).id(),
        result: Err(AnswerFault::NotSaved),
    };
    tell(&mut failed, result);
    [("first", first), ("next", next), ("failed", failed)]
}

#[test]
fn a_press_in_the_wait_answers_nothing() {
    for (way, flow) in drawn_anew() {
        let round = notices(&flow).round();
        for event in [
            press(&flow, OwnAnswer::Mine),
            press(&flow, OwnAnswer::NotMine),
            NoticesEvent::LaterPressed { round },
        ] {
            let mut tried = flow.clone();
            assert_eq!(turned_down(&mut tried, event), Refusal::Unexpected, "{way}");
            assert_eq!(tried, flow, "{way}");
        }
    }
}

#[test]
fn the_wait_ends_and_the_answer_is_taken() {
    for (way, mut flow) in drawn_anew() {
        wait(&mut flow);
        let change = drawn(&flow).change.id();
        let event = press(&flow, OwnAnswer::NotMine);
        let effect = Effect::AnswerChange(change, OwnAnswer::NotMine);
        assert_eq!(tell(&mut flow, event), effect, "{way}");
    }
}

#[test]
fn an_answer_of_an_earlier_drawing_is_for_nothing() {
    // The press was made on the first change; the second one is on screen, and
    // its wait is over.
    let (mut flow, _) = opened(vec![added(1), added(2)]);
    let old = press(&flow, OwnAnswer::Mine);
    answer(&mut flow, OwnAnswer::Mine);
    wait(&mut flow);
    assert_eq!(drawn(&flow).change, added(2));
    assert_eq!(turned_down(&mut flow, old), Refusal::Unexpected);
    // So is the end of the wait of an earlier drawing.
    let (mut flow, _) = opened(vec![added(1)]);
    let round = notices(&flow).round();
    tell(&mut flow, NoticesEvent::GuidePressed);
    tell(&mut flow, NoticesEvent::GuideLeft);
    let old = NoticesEvent::WaitOver { round };
    assert_eq!(turned_down(&mut flow, old), Refusal::Unexpected);
    assert_eq!(drawn(&flow).phase, Phase::Waiting);
}

#[test]
fn a_double_click_answers_one_of_two_changes() {
    let (mut flow, _) = opened(vec![added(1), added(2)]);
    answer(&mut flow, OwnAnswer::Mine);
    // The second press lands on the next change, which was just drawn.
    let second = press(&flow, OwnAnswer::Mine);
    assert_eq!(turned_down(&mut flow, second), Refusal::Unexpected);
    assert_eq!(notices(&flow).waiting(), 1);
    assert_eq!(drawn(&flow).change, added(2));
}

#[test]
fn a_new_list_draws_the_answers_anew_only_when_the_change_is_another_one() {
    let (mut flow, _) = opened(vec![added(1)]);
    wait(&mut flow);
    let round = notices(&flow).round();
    tell(&mut flow, NoticesEvent::Listed(in_account(vec![added(1)])));
    assert_eq!(
        (drawn(&flow).phase, notices(&flow).round()),
        (Phase::Ready, round)
    );
    // The same change with one more part is another question.
    let more = own_change(1, &[Kind::DeviceAdded, Kind::SiblingRemoved]);
    tell(
        &mut flow,
        NoticesEvent::Listed(in_account(vec![more.clone()])),
    );
    let shown = drawn(&flow);
    assert_eq!(shown.change, more);
    assert_eq!(shown.phase, Phase::Waiting);
    assert_eq!(shown.note, Some(ChangeNote::ListChanged));
}

#[test]
fn the_link_of_the_guide_works_in_the_wait_and_leads_back_to_the_same_change() {
    let (mut flow, _) = opened(vec![added(1)]);
    tell(&mut flow, NoticesEvent::GuidePressed);
    assert_eq!(
        notices(&flow).view(),
        &View::Guide(GuideFrom::Change(added(1)))
    );
    tell(&mut flow, NoticesEvent::GuideLeft);
    assert_eq!(drawn(&flow).change, added(1));
    assert_eq!(drawn(&flow).note, None);
    // A change that was replaced meanwhile is not the one that comes back.
    tell(&mut flow, NoticesEvent::GuidePressed);
    tell(&mut flow, NoticesEvent::Listed(in_account(vec![added(2)])));
    tell(&mut flow, NoticesEvent::GuideLeft);
    assert_eq!(drawn(&flow).change, added(2));
    assert_eq!(drawn(&flow).note, Some(ChangeNote::ListChanged));
}

#[test]
fn the_link_of_a_screen_with_no_notice_leads_back_to_that_screen() {
    let stage = gate(UnlockState::OpenedToRead);
    let mut flow = flow(stage.clone());
    tell(&mut flow, NoticesEvent::GuidePressed);
    assert_eq!(notices(&flow).view(), &View::Guide(GuideFrom::Screen));
    tell(&mut flow, NoticesEvent::GuideLeft);
    assert_eq!(notices(&flow).view(), &View::Away);
    assert_eq!(flow.stage(), &stage);
}

#[test]
fn a_removed_device_is_known_as_removed_whatever_else_cannot_be_read() {
    for changes in [Ok(Vec::new()), Err(NotRead)] {
        let (mut flow, _) = opened(Vec::new());
        let read = OwnChanges {
            this_device: Ok(ThisDevice::Removed),
            changes,
        };
        tell(&mut flow, NoticesEvent::Listed(read));
        assert!(notices(&flow).removed());
        // The lines at the top say nothing of a list that was not read.
        assert_eq!(notices(&flow).unread(), None);
        // The app is being locked: no later read is taken.
        let late = NoticesEvent::Listed(OwnChanges::NOT_READ);
        assert_eq!(turned_down(&mut flow, late), Refusal::Unexpected);
        assert!(notices(&flow).removed());
    }
}

#[test]
fn a_removed_device_whose_changes_are_read_at_last_shows_them() {
    let mut flow = opened_removed(Err(NotRead));
    assert_eq!(notices(&flow).unread(), Some(Unread::Notices));
    assert_eq!(notices(&flow).view(), &View::Away);
    // It opens for reading all the same.
    moved(&mut flow, Event::Unlock(UnlockEvent::AppOpened(Ok(()))));
    assert!(flow.is_opened_to_read());
    let removal = own_change(1, &[Kind::ThisDeviceRemoved]);
    let read = OwnChanges {
        this_device: Ok(ThisDevice::Removed),
        changes: Ok(vec![removal.clone()]),
    };
    assert_eq!(
        tell(&mut flow, NoticesEvent::RetryPressed),
        Effect::ReadChanges
    );
    tell(&mut flow, NoticesEvent::Listed(read));
    assert_eq!(drawn(&flow).change, removal);
}

#[test]
fn a_lock_leaves_no_notice_in_memory() {
    let note = LockNote {
        removed: true,
        ..LockNote::default()
    };
    let mut locked = FirstRun::after_lock(note.clone());
    assert_eq!(notices(&locked), &Notices::none());
    assert_eq!(locked.session().lock_note(), Some(&note));
    // What was read or answered before the lock comes too late.
    for late in [
        NoticesEvent::Listed(in_account(vec![added(1)])),
        NoticesEvent::Answered {
            change: added(1).id(),
            result: Ok(()),
        },
        NoticesEvent::WaitOver { round: 1 },
    ] {
        assert_eq!(turned_down(&mut locked, late), Refusal::Unexpected);
    }
}

#[test]
fn a_notice_event_moves_no_stage_and_replaces_no_form() {
    let session = Session::new().account_number_set(account_number(NUMBER));
    for stage in super::routing::stages() {
        let mut flow = flow_with(stage.clone(), session.clone());
        let forms = flow.forms();
        let listed = NoticesEvent::Listed(in_account(vec![added(1)]));
        assert!(matches!(
            flow.apply(Event::Notices(listed)),
            Outcome::Moved(Effect::None)
        ));
        tell(&mut flow, NoticesEvent::ViewPressed);
        assert_eq!(flow.stage(), &stage);
        assert_eq!(flow.forms(), forms);
    }
}

/// A read that finds this device removed, with `changes` as the list.
fn found_removed(changes: Result<Vec<OwnChange>, NotRead>) -> NoticesEvent {
    NoticesEvent::Listed(OwnChanges {
        this_device: Ok(ThisDevice::Removed),
        changes,
    })
}

#[test]
fn a_removal_found_while_the_app_is_open_takes_the_notices_off_the_window() {
    let removal = own_change(9, &[Kind::ThisDeviceRemoved]);
    // With no notice on screen: the app closes, and the line of the bar with
    // its button goes.
    let (mut flow, _) = opened(Vec::new());
    tell(&mut flow, found_removed(Ok(vec![removal.clone()])));
    assert!(notices(&flow).removed());
    assert_eq!(notices(&flow).waiting(), 0);
    assert_eq!(
        turned_down(&mut flow, NoticesEvent::ViewPressed),
        Refusal::Unexpected
    );
    // With a notice on screen whose answers are ready, and with one whose
    // answer is being stored.
    for saving in [false, true] {
        let (mut flow, _) = opened(vec![added(1)]);
        wait(&mut flow);
        let press = press(&flow, OwnAnswer::Mine);
        if saving {
            tell(&mut flow, press.clone());
        }
        let list = vec![added(1), removal.clone()];
        tell(&mut flow, found_removed(Ok(list.clone())));
        assert_eq!(notices(&flow).view(), &View::Away, "saving: {saving}");
        let stored = NoticesEvent::Answered {
            change: added(1).id(),
            result: Ok(()),
        };
        // No later read brings one back: only the next unlock shows them.
        for late in [press, stored, found_removed(Ok(list))] {
            let mut tried = flow.clone();
            let _ = tried.apply(Event::Notices(late.clone()));
            assert_eq!(notices(&tried).view(), &View::Away, "{late:?}");
            assert_eq!(notices(&tried).waiting(), 0, "{late:?}");
            assert!(notices(&tried).removed(), "{late:?}");
        }
    }
}

#[test]
fn a_change_that_removes_this_device_counts_when_its_state_cannot_be_read() {
    let removal = own_change(1, &[Kind::DeviceAdded, Kind::ThisDeviceRemoved]);
    for (changes, removed) in [(vec![removal], true), (vec![added(1)], false)] {
        let (mut flow, _) = opened(Vec::new());
        let read = OwnChanges {
            this_device: Err(NotRead),
            changes: Ok(changes),
        };
        tell(&mut flow, NoticesEvent::Listed(read));
        assert_eq!(notices(&flow).removed(), removed);
    }
}

#[test]
fn the_state_of_a_removed_device_is_known_and_only_its_changes_can_be_unread() {
    let removal = own_change(1, &[Kind::ThisDeviceRemoved]);
    for (changes, unread) in [
        (Ok(vec![removal]), None),
        (Err(NotRead), Some(Unread::Notices)),
    ] {
        let mut flow = opened_removed(Err(NotRead));
        tell(&mut flow, NoticesEvent::RetryPressed);
        let read = OwnChanges {
            this_device: Err(NotRead),
            changes,
        };
        tell(&mut flow, NoticesEvent::Listed(read));
        assert!(notices(&flow).removed());
        assert_eq!(notices(&flow).unread(), unread);
    }
}

/// The notices in every way a lock can meet them: what the way is, and the
/// flow. The last two are of a removed device.
fn before_a_lock() -> Vec<(&'static str, FirstRun)> {
    let (none, _) = opened(Vec::new());
    let (on_screen, _) = opened(vec![added(1)]);
    let mut later = on_screen.clone();
    wait(&mut later);
    let mut saving = later.clone();
    let event = press(&saving, OwnAnswer::Mine);
    tell(&mut saving, event);
    let round = notices(&later).round();
    tell(&mut later, NoticesEvent::LaterPressed { round });
    let mut guide = on_screen.clone();
    tell(&mut guide, NoticesEvent::GuidePressed);
    let mut unread = later.clone();
    tell(&mut unread, NoticesEvent::Listed(OwnChanges::NOT_READ));
    let mut reading = opened_removed(Err(NotRead));
    tell(&mut reading, NoticesEvent::RetryPressed);
    let removal = own_change(9, &[Kind::ThisDeviceRemoved]);
    vec![
        ("none", none),
        ("on screen", on_screen),
        ("later", later),
        ("saving", saving),
        ("guide", guide),
        ("not read", unread),
        ("removed", opened_removed(Ok(vec![removal]))),
        ("removed, reading", reading),
    ]
}

#[test]
fn a_lock_ends_the_notices_and_then_only_a_removal_is_taken() {
    let removal = own_change(9, &[Kind::ThisDeviceRemoved]);
    for (way, mut flow) in before_a_lock() {
        let removed = notices(&flow).removed();
        let stage = flow.stage().clone();
        let round = notices(&flow).round();
        assert_eq!(tell(&mut flow, NoticesEvent::LockStarted), Effect::None);
        let assert_ended = |flow: &FirstRun, removed: bool| {
            assert!(notices(flow).ended(), "{way}");
            assert_eq!(notices(flow).view(), &View::Away, "{way}");
            assert_eq!(notices(flow).waiting(), 0, "{way}");
            assert_eq!(notices(flow).unread(), None, "{way}");
            assert!(!notices(flow).reading(), "{way}");
            assert_eq!(notices(flow).removed(), removed, "{way}");
            assert_eq!(flow.stage(), &stage, "{way}");
        };
        assert_ended(&flow, removed);
        for late in [
            NoticesEvent::ViewPressed,
            NoticesEvent::LaterPressed { round },
            NoticesEvent::AnswerPressed {
                round,
                answer: OwnAnswer::Mine,
            },
            NoticesEvent::GuidePressed,
            NoticesEvent::GuideLeft,
            NoticesEvent::WaitOver { round },
            NoticesEvent::RetryPressed,
            NoticesEvent::Listed(in_account(vec![added(1)])),
            NoticesEvent::Listed(OwnChanges::NOT_READ),
            NoticesEvent::Answered {
                change: added(1).id(),
                result: Ok(()),
            },
            NoticesEvent::LockStarted,
        ] {
            let before = flow.clone();
            assert_eq!(turned_down(&mut flow, late), Refusal::Unexpected, "{way}");
            assert_eq!(flow, before, "{way}");
        }
        // The removal is taken once, and with it only that it happened.
        let found = found_removed(Ok(vec![removal.clone()]));
        if !removed {
            assert_eq!(tell(&mut flow, found.clone()), Effect::None);
        }
        assert_ended(&flow, true);
        assert_eq!(turned_down(&mut flow, found), Refusal::Unexpected, "{way}");
    }
}

/// What the window reads aloud of the notices of `flow`: whether a change waits,
/// and what cannot be read.
fn said(flow: &FirstRun) -> (bool, Option<Unread>) {
    (notices(flow).says_change(), notices(flow).says_unread())
}

/// A new list, read while the app is open.
fn list(flow: &mut FirstRun, changes: impl IntoIterator<Item = u64>) {
    let changes = changes.into_iter().map(added).collect();
    let listed = NoticesEvent::Listed(in_account(changes));
    assert_eq!(tell(flow, listed), Effect::None);
}

/// A read that fails for the state of this device, with no change that waits.
fn lose_the_state(flow: &mut FirstRun) {
    lose_the_state_with(flow, Vec::new());
}

/// A read that fails for the state of this device while `changes` wait.
fn lose_the_state_with(flow: &mut FirstRun, changes: Vec<OwnChange>) {
    let read = OwnChanges {
        this_device: Err(NotRead),
        changes: Ok(changes),
    };
    tell(flow, NoticesEvent::Listed(read));
}

/// "Decide later" on the change on screen, after its wait.
fn decide_later(flow: &mut FirstRun) {
    wait(flow);
    let round = notices(flow).round();
    tell(flow, NoticesEvent::LaterPressed { round });
}

#[test]
fn many_changes_are_said_once_until_the_person_opens_a_notice() {
    let (mut flow, _) = opened(Vec::new());
    assert_eq!(said(&flow), (false, None));
    // The words stand from the first change on: nothing ends them or puts them
    // there again.
    for most in 1..=10 {
        list(&mut flow, 1..=most);
        assert_eq!(said(&flow), (true, None), "{most} changes");
    }
    tell(&mut flow, NoticesEvent::ViewPressed);
    assert_eq!(said(&flow), (false, None));
    decide_later(&mut flow);
    assert_eq!(notices(&flow).waiting(), 10);
    assert_eq!(said(&flow), (false, None));
    // Neither the same list nor one that failed in between is a new change.
    list(&mut flow, 1..=10);
    assert_eq!(said(&flow), (false, None));
    tell(&mut flow, NoticesEvent::Listed(OwnChanges::NOT_READ));
    list(&mut flow, 1..=10);
    assert!(!notices(&flow).says_change());
    // A change that no list held before is.
    list(&mut flow, 1..=11);
    assert!(notices(&flow).says_change());
}

#[test]
fn a_change_with_another_part_is_a_new_one_and_a_list_with_none_says_nothing() {
    let (mut flow, _) = opened(vec![added(1)]);
    decide_later(&mut flow);
    let more = own_change(1, &[Kind::DeviceAdded, Kind::SiblingRemoved]);
    tell(&mut flow, NoticesEvent::Listed(in_account(vec![more])));
    assert_eq!(said(&flow), (true, None));
    list(&mut flow, []);
    assert_eq!(said(&flow), (false, None));
}

#[test]
fn a_change_that_comes_behind_a_notice_is_said_after_it_unless_it_was_drawn() {
    // It came while another one was read, and "Decide later" left that one.
    let (mut flow, _) = opened(vec![added(1)]);
    list(&mut flow, 1..=2);
    assert_eq!(said(&flow), (false, None));
    let mut drawn_meanwhile = flow.clone();
    decide_later(&mut flow);
    assert_eq!(said(&flow), (true, None));
    // It was drawn after the answer to the first one, so the person saw it.
    answer(&mut drawn_meanwhile, OwnAnswer::Mine);
    assert_eq!(drawn(&drawn_meanwhile).change, added(2));
    decide_later(&mut drawn_meanwhile);
    assert_eq!(said(&drawn_meanwhile), (false, None));
}

#[test]
fn a_state_that_is_lost_and_found_again_is_said_once_until_the_person_asks() {
    let (mut flow, _) = opened(Vec::new());
    lose_the_state(&mut flow);
    assert_eq!(said(&flow), (false, Some(Unread::State)));
    for time in 1..=5 {
        list(&mut flow, []);
        assert_eq!(said(&flow), (false, None), "{time}");
        lose_the_state(&mut flow);
        assert_eq!(notices(&flow).unread(), Some(Unread::State), "{time}");
        assert_eq!(said(&flow), (false, None), "{time}");
    }
    // "Try again" is answered aloud when it fails, and what stands keeps its
    // first words.
    tell(&mut flow, NoticesEvent::RetryPressed);
    assert_eq!(said(&flow), (false, None));
    lose_the_state(&mut flow);
    assert_eq!(said(&flow), (false, Some(Unread::State)));
    tell(&mut flow, NoticesEvent::Listed(OwnChanges::NOT_READ));
    assert_eq!(notices(&flow).unread(), Some(Unread::Notices));
    assert_eq!(said(&flow), (false, Some(Unread::State)));
}

#[test]
fn a_notice_that_the_person_opens_lets_the_next_fault_be_said() {
    let (mut flow, _) = opened(vec![added(1)]);
    decide_later(&mut flow);
    tell(&mut flow, NoticesEvent::Listed(OwnChanges::NOT_READ));
    assert_eq!(said(&flow), (false, Some(Unread::Notices)));
    list(&mut flow, [1]);
    tell(&mut flow, NoticesEvent::Listed(OwnChanges::NOT_READ));
    assert_eq!(said(&flow), (false, None));
    tell(&mut flow, NoticesEvent::ViewPressed);
    tell(&mut flow, NoticesEvent::Listed(OwnChanges::NOT_READ));
    // Behind the notice the window is silent.
    assert_eq!(said(&flow), (false, None));
    decide_later(&mut flow);
    assert_eq!(said(&flow), (false, Some(Unread::Notices)));
}

#[test]
fn a_fault_behind_a_notice_is_said_after_it_only_while_it_stands() {
    let (mut flow, _) = opened(vec![added(1)]);
    lose_the_state_with(&mut flow, vec![added(1)]);
    assert!(notices(&flow).covers());
    assert_eq!(said(&flow), (false, None));
    let mut other_fault = flow.clone();

    // It came and went before anybody heard it: the next one is said, once.
    list(&mut flow, [1]);
    decide_later(&mut flow);
    assert_eq!(said(&flow), (false, None));
    lose_the_state_with(&mut flow, vec![added(1)]);
    assert_eq!(said(&flow), (false, Some(Unread::State)));
    list(&mut flow, [1]);
    lose_the_state_with(&mut flow, vec![added(1)]);
    assert_eq!(notices(&flow).unread(), Some(Unread::State));
    assert_eq!(said(&flow), (false, None));

    // Another one took its place: the last one is said, as the bar says it.
    tell(&mut other_fault, NoticesEvent::Listed(OwnChanges::NOT_READ));
    assert!(notices(&other_fault).covers());
    decide_later(&mut other_fault);
    assert_eq!(notices(&other_fault).unread(), Some(Unread::Notices));
    assert_eq!(said(&other_fault), (false, Some(Unread::Notices)));
}

#[test]
fn a_removed_device_and_a_lock_say_nothing() {
    let mut removed = opened_removed(Err(NotRead));
    tell(&mut removed, NoticesEvent::RetryPressed);
    let read = OwnChanges {
        this_device: Ok(ThisDevice::Removed),
        changes: Err(NotRead),
    };
    tell(&mut removed, NoticesEvent::Listed(read));
    assert_eq!(notices(&removed).unread(), Some(Unread::Notices));
    assert_eq!(said(&removed), (false, None));

    let (mut flow, _) = opened(Vec::new());
    list(&mut flow, [1]);
    tell(&mut flow, NoticesEvent::Listed(OwnChanges::NOT_READ));
    assert_eq!(said(&flow), (true, Some(Unread::Notices)));
    tell(&mut flow, NoticesEvent::LockStarted);
    assert_eq!(said(&flow), (false, None));
    for late in [
        NoticesEvent::Listed(in_account(vec![added(2)])),
        NoticesEvent::Listed(OwnChanges::NOT_READ),
    ] {
        assert_eq!(turned_down(&mut flow, late), Refusal::Unexpected);
        assert_eq!(said(&flow), (false, None));
    }
}
