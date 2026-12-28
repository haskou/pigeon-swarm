// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a restore that can never be finished: what offers it, the
//! question, and each end.

use super::restore::{every_restore, faults};
use super::{NODE, NUMBER, OTHER_NODE, flow_with, moved, node_form, refused, take_node};
use crate::model::first_run::restore::attempt::{WayOn, offers_to_give_up};
use crate::model::first_run::{
    Effect, Event, Existing, FirstRun, GivingUp, NodeFor, NodeStep, Ready, ReadyFor, ReadyPhase,
    Refusal, Restore, RestoreEvent, SeedForm, Session, Setup, Stage, Welcome,
};
use crate::model::removed::{DeletionEvent, Question};
use crate::port::deletion::{DeletionEnd, DeletionRefusal, LeftBehind as Rest};
use crate::port::doubles::{account_number, node_address};
use crate::port::first_run::{
    FindFault, GiveUp, GiveUpCause, GiveUpFault, LowerTierChoice, RemovedBecause, RestoreEnd,
    RestoreFailure, RestoreFault, RestoreLeft, Tier, UnlockFault,
};

/// The question about a device that was removed.
pub(super) const REMOVED: GiveUp = GiveUp {
    cause: GiveUpCause::DeviceRemoved,
    contacts: 2,
};

/// The question about a restore the node refuses for good.
const STUCK: GiveUp = GiveUp {
    cause: GiveUpCause::Stuck,
    contacts: 0,
};

/// Both causes, with the fault whose screen offers the way out.
const CAUSES: [(GiveUp, RestoreFault); 2] = [
    (REMOVED, RestoreFault::DeviceRemoved),
    (STUCK, RestoreFault::Stuck),
];

/// The refusal of a password that does not open the restore.
const WRONG: DeletionRefusal = DeletionRefusal::Password(UnlockFault::WrongPasswordOrFactor);

/// The question `question` for `why`.
const fn asking(why: GiveUp, question: Question) -> GivingUp {
    GivingUp::Asking { why, question }
}

/// A question that can be answered.
fn ready() -> Question {
    Question {
        waiting: false,
        ..Question::opened()
    }
}

/// Every state on the way out.
pub(super) fn every_state() -> impl Iterator<Item = GivingUp> {
    [
        GivingUp::Checking,
        asking(REMOVED, Question::opened()),
        asking(REMOVED, ready()),
        asking(STUCK, ready()),
        asking(STUCK, Question::again(0, WRONG)),
        GivingUp::Running {
            why: STUCK,
            attempt: 0,
        },
        GivingUp::Ended(DeletionEnd::Left(Rest::KeyStoreEntry)),
        GivingUp::Ended(DeletionEnd::NotFinished),
    ]
    .into_iter()
}

/// The session of a restore that stopped, on the way to `setup`.
fn session(setup: Setup) -> Session {
    Session::new()
        .node_set(node_address(NODE))
        .setup_set(setup)
        .tier_set(Tier::PasswordOnly)
}

/// The flow at `restore`, on the way to `setup`.
fn at(restore: Restore, setup: Setup) -> FirstRun {
    flow_with(Stage::Restore(restore), session(setup))
}

/// A restore that failed with `fault` and was kept.
const fn kept(fault: RestoreFault) -> Restore {
    Restore::Failed {
        fault,
        left: RestoreLeft::Kept,
    }
}

const fn event(event: RestoreEvent) -> Event {
    Event::Restore(event)
}

/// A press on the way out.
const fn press(event: DeletionEvent) -> Event {
    Event::Restore(RestoreEvent::GiveUp(event))
}

/// The answer that deletes, with something typed.
const DELETE: Event = press(DeletionEvent::Confirmed { typed: true });

/// The answer of the backend after it.
const fn gave_up(answer: Result<RestoreEnd, GiveUpFault>) -> Event {
    event(RestoreEvent::GaveUp(answer))
}

/// The seed field with nothing said over it.
const fn seed() -> Stage {
    Stage::Restore(Restore::Form(SeedForm::empty()))
}

/// The flow while the restore of `why` is given up.
fn running(why: GiveUp) -> FirstRun {
    let mut flow = at(Restore::GiveUp(asking(why, ready())), Setup::StoppedRestore);
    assert_eq!(moved(&mut flow, DELETE), Effect::GiveUp);
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::GiveUp(GivingUp::Running { why, attempt: 0 }))
    );
    flow
}

#[test]
fn a_device_that_was_removed_opens_the_question_of_the_restore_that_goes_on() {
    let mut flow = at(Restore::Restoring, Setup::StoppedRestore);
    let end = event(RestoreEvent::Ended(Ok(RestoreEnd::CanGiveUp(REMOVED))));
    // Nothing follows by itself: the person answers.
    assert_eq!(moved(&mut flow, end), Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::GiveUp(asking(REMOVED, Question::opened())))
    );
}

#[test]
fn a_stuck_restore_asks_for_the_seed_and_then_whether_it_can_be_given_up() {
    let mut flow = at(kept(RestoreFault::Stuck), Setup::StoppedRestore);
    let offer = press(DeletionEvent::OfferPressed);
    assert_eq!(moved(&mut flow, offer), Effect::None);
    assert_eq!(flow.stage(), &seed());
    assert_eq!(flow.session().setup(), Setup::GivingUp(GiveUpCause::Stuck));
    moved(&mut flow, event(RestoreEvent::Submitted));
    let number = account_number(NUMBER);
    // The node of the last try is asked, with no step in between.
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::SeedRead(Ok(number.clone())))),
        Effect::FindAccount(node_address(NODE), LowerTierChoice::FollowSelection)
    );
    let mut flow = at(
        Restore::Found { number },
        Setup::GivingUp(GiveUpCause::Stuck),
    );
    // The restore does not go on.
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::ConfirmPressed)),
        Effect::AskToGiveUp(GiveUpCause::Stuck)
    );
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::GiveUp(GivingUp::Checking))
    );
    let end = event(RestoreEvent::Ended(Ok(RestoreEnd::CanGiveUp(STUCK))));
    assert_eq!(moved(&mut flow, end), Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::GiveUp(asking(STUCK, Question::opened())))
    );
}

#[test]
fn back_from_the_seed_of_the_way_out_returns_to_the_screen_that_offered_it() {
    for (why, fault) in CAUSES {
        let mut flow = at(kept(fault.clone()), Setup::StoppedRestore);
        moved(&mut flow, press(DeletionEvent::OfferPressed));
        assert_eq!(flow.session().setup(), Setup::GivingUp(why.cause));
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::BackPressed)),
            Effect::None
        );
        assert_eq!(flow.stage(), &Stage::Restore(kept(fault)));
        assert_eq!(flow.session(), &session(Setup::StoppedRestore));
    }
}

#[test]
fn keep_it_changes_nothing_and_drops_the_account_that_was_found() {
    for (why, fault) in CAUSES {
        for question in [Question::opened(), ready(), Question::again(0, WRONG)] {
            for setup in [Setup::StoppedRestore, Setup::GivingUp(why.cause)] {
                let mut flow = at(Restore::GiveUp(asking(why, question)), setup);
                assert_eq!(
                    moved(&mut flow, press(DeletionEvent::KeepPressed)),
                    Effect::DiscardRestoreSeed
                );
                assert_eq!(flow.stage(), &Stage::Restore(kept(fault.clone())));
                assert_eq!(flow.session().setup(), Setup::StoppedRestore);
            }
        }
    }
}

#[test]
fn the_answer_that_deletes_needs_the_wait_and_a_password() {
    for (why, _) in CAUSES {
        let opened = Restore::GiveUp(asking(why, Question::opened()));
        let mut flow = at(opened, Setup::StoppedRestore);
        assert_eq!(refused(&mut flow, DELETE), Refusal::Busy);
        assert_eq!(
            moved(&mut flow, press(DeletionEvent::WaitOver)),
            Effect::None
        );
        let empty = press(DeletionEvent::Confirmed { typed: false });
        assert_eq!(refused(&mut flow, empty), Refusal::Unexpected);
        assert_eq!(moved(&mut flow, DELETE), Effect::GiveUp);
    }
}

#[test]
fn show_flips_the_password_and_keeps_the_form() {
    let mut flow = at(
        Restore::GiveUp(asking(REMOVED, ready())),
        Setup::StoppedRestore,
    );
    let forms = flow.forms();
    for revealed in [true, false] {
        moved(&mut flow, press(DeletionEvent::RevealPressed));
        let question = Question {
            revealed,
            ..ready()
        };
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::GiveUp(asking(REMOVED, question)))
        );
    }
    assert_eq!(flow.forms(), forms);
}

#[test]
fn a_password_that_is_refused_asks_again_and_needs_no_seed() {
    for (why, _) in CAUSES {
        let mut flow = running(why);
        for attempt in 1..3 {
            let refusal = GiveUpFault::Refused(UnlockFault::WrongPasswordOrFactor);
            assert_eq!(moved(&mut flow, gave_up(Err(refusal))), Effect::None);
            let question = Question::again(attempt - 1, WRONG);
            assert_eq!(question.attempt, attempt);
            assert_eq!(
                flow.stage(),
                &Stage::Restore(Restore::GiveUp(asking(why, question)))
            );
            assert_eq!(moved(&mut flow, DELETE), Effect::GiveUp);
        }
    }
}

#[test]
fn a_restore_that_is_gone_leads_to_a_new_one_in_the_same_folder() {
    for (why, because) in [
        (REMOVED, RemovedBecause::Deleted),
        (STUCK, RemovedBecause::GivenUp),
    ] {
        let mut flow = running(why);
        let gone = gave_up(Ok(RestoreEnd::Removed(because)));
        assert_eq!(moved(&mut flow, gone), Effect::None);
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::Form(SeedForm {
                removed: Some(because),
                ..SeedForm::empty()
            }))
        );
        assert_eq!(flow.session().setup(), Setup::Restore);
        assert_eq!(flow.session().tier(), None);
    }
}

#[test]
fn a_last_step_the_node_takes_after_all_opens_the_account_and_says_that_nothing_was_deleted() {
    let mut flow = running(STUCK);
    let restored = gave_up(Ok(RestoreEnd::Restored(Tier::SystemLogin)));
    assert_eq!(moved(&mut flow, restored), Effect::OpenRestored);
    let opened = RestoreEvent::SessionOpened(Ok(account_number(NUMBER)));
    moved(&mut flow, event(opened));
    assert_eq!(
        flow.stage(),
        &Stage::Ready(Ready {
            node: node_address(NODE),
            tier: Tier::SystemLogin,
            account_number: account_number(NUMBER),
            username: None,
            account: ReadyFor::NotGivenUp,
            phase: ReadyPhase::Shown,
        })
    );
}

#[test]
fn an_end_that_left_something_reads_the_folder_and_one_that_did_not_finish_can_close_the_app() {
    let after = |end| {
        let mut flow = running(REMOVED);
        moved(&mut flow, gave_up(Err(GiveUpFault::Ended(end))));
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::GiveUp(GivingUp::Ended(end)))
        );
        // Nothing of the restore goes over: a new one starts from the folder.
        assert_eq!(flow.session().setup(), Setup::NewAccount);
        flow
    };
    for left in [Rest::KeyStoreEntry, Rest::KeyStoreNote, Rest::DamagedNote] {
        let mut flow = after(DeletionEnd::Left(left));
        assert_eq!(flow.session().tier(), None, "{left:?}");
        for other in [DeletionEvent::AgainPressed, DeletionEvent::ClosePressed] {
            assert_eq!(refused(&mut flow, press(other)), Refusal::Unexpected);
        }
        assert_eq!(
            moved(&mut flow, press(DeletionEvent::ContinuePressed)),
            Effect::CheckFolder
        );
        assert_eq!(flow.stage(), &Stage::ExistingAccount(Existing::Looking));
    }
    // The profile may still be there, so its level is still said.
    let level = Some(Tier::PasswordOnly);
    let mut flow = after(DeletionEnd::NotFinished);
    assert_eq!(flow.session().tier(), level);
    let continues = press(DeletionEvent::ContinuePressed);
    assert_eq!(refused(&mut flow, continues), Refusal::Unexpected);
    assert_eq!(
        moved(&mut flow, press(DeletionEvent::ClosePressed)),
        Effect::CloseApp
    );
    assert_eq!(flow.session().tier(), level);
    assert_eq!(
        moved(&mut flow, press(DeletionEvent::AgainPressed)),
        Effect::CheckStart
    );
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Opening));
    assert_eq!(flow.session().tier(), None);
}

#[test]
fn a_restore_that_was_not_wholly_deleted_keeps_its_level_until_the_folder_is_read_again() {
    let session = Session::new()
        .node_set(node_address(NODE))
        .setup_set(Setup::GivingUp(GiveUpCause::Stuck));
    let state = GivingUp::Running {
        why: STUCK,
        attempt: 0,
    };
    let mut flow = flow_with(Stage::Restore(Restore::GiveUp(state)), session);
    let end = GiveUpFault::Ended(DeletionEnd::NotFinished);
    moved(&mut flow, gave_up(Err(end)));
    // Nobody named the level, and that is what is said.
    assert_eq!(flow.session().tier(), Some(Tier::Unrecognised));
    moved(&mut flow, press(DeletionEvent::AgainPressed));
    assert_eq!(flow.session().tier(), None);
}

#[test]
fn a_restore_that_was_not_given_up_keeps_the_offer_where_nothing_speaks_against_it() {
    let mut flow = running(STUCK);
    let fault = RestoreFault::Node(FindFault::Unreachable);
    let failure = RestoreFailure {
        fault: fault.clone(),
        left: RestoreLeft::Kept,
    };
    moved(&mut flow, gave_up(Err(GiveUpFault::Failed(failure))));
    assert_eq!(flow.stage(), &Stage::Restore(kept(fault)));
    assert_eq!(
        moved(&mut flow, press(DeletionEvent::OfferPressed)),
        Effect::None
    );
    assert_eq!(flow.stage(), &seed());
    assert_eq!(flow.session().setup(), Setup::GivingUp(GiveUpCause::Stuck));
}

#[test]
fn only_a_proof_offers_the_deletion() {
    let press = press(DeletionEvent::OfferPressed);
    for fault in faults() {
        let expected = if fault == RestoreFault::Stuck {
            Some(GiveUpCause::Stuck)
        } else {
            (fault == RestoreFault::DeviceRemoved).then_some(GiveUpCause::DeviceRemoved)
        };
        let offered = |left| offers_to_give_up(&fault, left, Setup::StoppedRestore);
        assert_eq!(offered(RestoreLeft::Kept), expected);
        assert_eq!(offered(RestoreLeft::Nothing), None);
        let mut flow = at(kept(fault.clone()), Setup::StoppedRestore);
        if expected.is_none() {
            assert_eq!(refused(&mut flow, press.clone()), Refusal::Unexpected);
        }
    }
    // A node can hide the list for a time, so these two never offer it, also
    // after a try to give the restore up.
    for fault in [
        RestoreFault::DeviceNotListed,
        RestoreFault::RemovalNotShown,
        RestoreFault::LastStepRefused,
    ] {
        for cause in [GiveUpCause::Stuck, GiveUpCause::DeviceRemoved] {
            let mut flow = at(kept(fault.clone()), Setup::GivingUp(cause));
            assert_eq!(refused(&mut flow, press.clone()), Refusal::Unexpected);
        }
    }
}

#[test]
fn a_removal_the_node_does_not_show_leads_to_another_node() {
    let fault = RestoreFault::RemovalNotShown;
    assert_eq!(WayOn::after(&fault, RestoreLeft::Kept), WayOn::AnotherNode);
    let mut flow = at(kept(fault), Setup::StoppedRestore);
    let finish = event(RestoreEvent::FinishPressed);
    assert_eq!(refused(&mut flow, finish), Refusal::Unexpected);
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::AnotherNodePressed)),
        Effect::None
    );
    // The node that cannot help is not in the field.
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form("", None),
            purpose: NodeFor::StoppedRestore,
        })
    );
    assert_eq!(take_node(&mut flow, OTHER_NODE), Effect::None);
    assert_eq!(flow.stage(), &seed());
    assert_eq!(flow.session().setup(), Setup::StoppedRestore);
}

#[test]
fn a_device_that_was_removed_has_no_way_to_finish() {
    let mut flow = at(kept(RestoreFault::DeviceRemoved), Setup::StoppedRestore);
    for other in [
        RestoreEvent::FinishPressed,
        RestoreEvent::AnotherNodePressed,
        RestoreEvent::TypeAgainPressed,
    ] {
        assert_eq!(refused(&mut flow, event(other)), Refusal::Unexpected);
    }
}

#[test]
fn nothing_is_pressed_while_the_library_works() {
    for state in [
        GivingUp::Checking,
        GivingUp::Running {
            why: STUCK,
            attempt: 0,
        },
    ] {
        for other in [
            press(DeletionEvent::KeepPressed),
            DELETE,
            event(RestoreEvent::BackPressed),
            event(RestoreEvent::NewFolderPressed),
        ] {
            let mut flow = at(Restore::GiveUp(state), Setup::StoppedRestore);
            assert_eq!(refused(&mut flow, other), Refusal::Busy);
        }
    }
}

#[test]
fn an_answer_nobody_waits_for_is_refused() {
    let gone = gave_up(Ok(RestoreEnd::Removed(RemovedBecause::Deleted)));
    for state in every_restore() {
        if matches!(state, Restore::GiveUp(GivingUp::Running { .. })) {
            continue;
        }
        refused(&mut at(state, Setup::StoppedRestore), gone.clone());
    }
}

#[test]
fn a_node_that_does_not_show_the_removal_sends_the_next_one_through_the_restore_again() {
    let gives_up = Setup::GivingUp(GiveUpCause::DeviceRemoved);
    let mut flow = at(Restore::GiveUp(GivingUp::Checking), gives_up);
    let hidden = RestoreFailure {
        fault: RestoreFault::RemovalNotShown,
        left: RestoreLeft::Kept,
    };
    moved(&mut flow, event(RestoreEvent::Ended(Err(hidden))));
    assert_eq!(
        flow.stage(),
        &Stage::Restore(kept(RestoreFault::RemovalNotShown))
    );
    // The way out is no longer where the steps lead, so the next node proves the
    // removal first.
    assert_eq!(flow.session().setup(), Setup::StoppedRestore);
}
