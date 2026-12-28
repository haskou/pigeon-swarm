// SPDX-License-Identifier: AGPL-3.0-only
//! The restore: a node, a password, a typed seed, one question to one node.

use super::{NODE, NUMBER, OTHER_NODE, flow_with, form, moved, node_form, refused, take_node};
use crate::model::first_run::{
    CameFrom, Effect, Event, Existing, ExistingEvent, FirstRun, GivingUp, LockNote, NodeEvent,
    NodeFor, NodeStep, Protect, ProtectEvent, Ready, ReadyEvent, ReadyFor, ReadyPhase, Refusal,
    Restore, RestoreEvent, SeedForm, SeedHistory, Session, Setup, Stage, Unlock, UnlockEvent,
    UnlockState, Welcome,
};
use crate::port::doubles::{CHARACTER_SEVEN, account_number, node_address, saved_node};
use crate::port::first_run::{
    AccountNumber, FindFault, GroupPlaces, Lookup, LowerTierChoice, ProfileStart, RemovedBecause,
    RestoreEnd, RestoreFailure, RestoreFault, RestoreLeft, SeedProblem, SessionFault, Tier,
};
use crate::secret::PasswordVerdict;

/// Every reason a typed seed is not taken.
fn seed_problems() -> [SeedProblem; 6] {
    [
        SeedProblem::TooShort,
        SeedProblem::Character(CHARACTER_SEVEN),
        SeedProblem::TooLong,
        SeedProblem::BetweenForms,
        SeedProblem::Groups(GroupPlaces::new(vec![2, 16])),
        SeedProblem::Unclassified,
    ]
}

/// Every reason a node gave no answer.
const FIND_FAULTS: [FindFault; 6] = [
    FindFault::Unreachable,
    FindFault::AddressRefused,
    FindFault::Refused,
    FindFault::DeviceListMissing,
    FindFault::RecordsRefused,
    FindFault::Unclassified,
];

fn number() -> AccountNumber {
    account_number(NUMBER)
}

/// A session on the way to a restore, at the node [`NODE`].
fn restoring() -> Session {
    Session::new()
        .node_set(node_address(NODE))
        .setup_set(Setup::Restore)
}

/// The flow at `restore`.
fn at(restore: Restore) -> FirstRun {
    flow_with(Stage::Restore(restore), restoring())
}

/// The seed form with `problem` and a masked field.
const fn typing(problem: Option<SeedProblem>) -> Restore {
    Restore::Form(SeedForm {
        problem,
        removed: None,
        revealed: false,
    })
}

const fn event(event: RestoreEvent) -> Event {
    Event::Restore(event)
}

/// The effect that asks the node at `text`.
fn find_at(text: &str) -> Effect {
    Effect::FindAccount(node_address(text), LowerTierChoice::FollowSelection)
}

/// The states that hold a number and wait for the person.
fn answered() -> Vec<Restore> {
    let mut all = vec![
        Restore::Found { number: number() },
        Restore::NoAccount { number: number() },
    ];
    all.extend(FIND_FAULTS.map(|fault| Restore::NodeProblem {
        number: number(),
        fault,
    }));
    all
}

#[test]
fn restore_leads_to_the_node_then_the_password_then_the_seed_field() {
    let mut flow = flow_with(Stage::ExistingAccount(Existing::Choosing), Session::new());
    let effect = moved(&mut flow, Event::Existing(ExistingEvent::RestorePressed));
    assert_eq!(effect, Effect::CheckFolder);
    let fresh = ExistingEvent::FolderChecked(ProfileStart::Fresh);
    assert_eq!(moved(&mut flow, Event::Existing(fresh)), Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form("", None),
            purpose: NodeFor::Restore,
        })
    );
    assert_eq!(take_node(&mut flow, NODE), Effect::ReadOffer);
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Reading));
    let protect = |event| Event::Protect(event);
    moved(
        &mut flow,
        protect(ProtectEvent::OfferRead(Ok(Tier::PasswordOnly))),
    );
    moved(
        &mut flow,
        protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
    );
    let effect = moved(&mut flow, protect(ProtectEvent::PasswordSet(Ok(()))));
    // No seed is made and no account: the person types the seed.
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
}

#[test]
fn back_leads_one_step_back_each_time_and_the_way_in_is_open_again() {
    let mut flow = at(typing(None));
    // The password the backend kept is dropped; the fields come back empty.
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::BackPressed)),
        Effect::CancelSetup
    );
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Editing(form(None))));
    moved(&mut flow, Event::Protect(ProtectEvent::BackPressed));
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form(NODE, None),
            purpose: NodeFor::Restore,
        })
    );
    moved(&mut flow, Event::Node(NodeEvent::BackPressed));
    assert_eq!(flow.stage(), &Stage::ExistingAccount(Existing::Choosing));
    assert_eq!(flow.session().setup(), Setup::NewAccount);
}

#[test]
fn a_submitted_seed_is_read_and_the_form_is_replaced() {
    let mut flow = at(typing(Some(SeedProblem::TooShort)));
    let first = flow.forms();
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::Submitted)),
        Effect::ReadSeed
    );
    assert_eq!(flow.stage(), &Stage::Restore(Restore::Reading));
    assert_ne!(flow.forms(), first);
}

#[test]
fn show_flips_the_flag_and_keeps_the_problem_and_the_form() {
    let problem = Some(SeedProblem::TooLong);
    let mut flow = at(typing(problem.clone()));
    let first = flow.forms();
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::RevealToggled)),
        Effect::None
    );
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Form(SeedForm {
            problem: problem.clone(),
            removed: None,
            revealed: true,
        }))
    );
    moved(&mut flow, event(RestoreEvent::RevealToggled));
    assert_eq!(flow.stage(), &Stage::Restore(typing(problem)));
    assert_eq!(flow.forms(), first);
}

#[test]
fn each_seed_problem_comes_back_to_the_form() {
    for problem in seed_problems() {
        let mut flow = at(Restore::Reading);
        let answer = RestoreEvent::SeedRead(Err(problem.clone()));
        // Nothing is held and no node is asked.
        assert_eq!(moved(&mut flow, event(answer)), Effect::None);
        assert_eq!(flow.stage(), &Stage::Restore(typing(Some(problem))));
    }
}

#[test]
fn a_read_seed_is_looked_for_on_the_accepted_node() {
    let mut flow = at(Restore::Reading);
    let effect = moved(&mut flow, event(RestoreEvent::SeedRead(Ok(number()))));
    assert_eq!(effect, find_at(NODE));
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Looking { number: number() })
    );
}

#[test]
fn the_choice_for_a_key_store_that_cannot_answer_goes_with_the_question() {
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    let mut flow = flow_with(
        Stage::Restore(Restore::Reading),
        restoring().lower_tier_set(choice),
    );
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::SeedRead(Ok(number())))),
        Effect::FindAccount(node_address(NODE), choice)
    );
}

#[test]
fn the_restore_starts_only_from_a_found_account() {
    let mut flow = at(Restore::Looking { number: number() });
    let effect = moved(&mut flow, event(RestoreEvent::Looked(Ok(Lookup::Found))));
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Found { number: number() })
    );
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::ConfirmPressed)),
        Effect::Restore
    );
    assert_eq!(flow.stage(), &Stage::Restore(Restore::Restoring));
    // No other state takes the press.
    for state in every_restore() {
        if matches!(state, Restore::Found { .. }) {
            continue;
        }
        let mut flow = at(state);
        refused(&mut flow, event(RestoreEvent::ConfirmPressed));
    }
}

#[test]
fn no_account_offers_the_seed_and_another_node_and_no_way_on() {
    let mut flow = at(Restore::Looking { number: number() });
    moved(
        &mut flow,
        event(RestoreEvent::Looked(Ok(Lookup::NoAccount))),
    );
    let none = Restore::NoAccount { number: number() };
    assert_eq!(flow.stage(), &Stage::Restore(none.clone()));
    for press in [
        RestoreEvent::ConfirmPressed,
        RestoreEvent::TryAgainPressed,
        RestoreEvent::Submitted,
        RestoreEvent::RevealToggled,
    ] {
        assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
    }
    for (press, stage) in [
        (RestoreEvent::BackPressed, Stage::Restore(typing(None))),
        (
            RestoreEvent::AnotherNodePressed,
            Stage::Node(NodeStep {
                form: node_form("", None),
                purpose: NodeFor::RestoreElsewhere { number: number() },
            }),
        ),
    ] {
        let mut flow = at(none.clone());
        moved(&mut flow, event(press));
        assert_eq!(flow.stage(), &stage);
    }
}

#[test]
fn each_node_problem_keeps_the_number_and_may_be_tried_again() {
    for fault in FIND_FAULTS {
        let mut flow = at(Restore::Looking { number: number() });
        let effect = moved(&mut flow, event(RestoreEvent::Looked(Err(fault))));
        assert_eq!(effect, Effect::None);
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::NodeProblem {
                number: number(),
                fault,
            })
        );
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::TryAgainPressed)),
            find_at(NODE)
        );
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::Looking { number: number() })
        );
    }
}

#[test]
fn going_back_drops_the_seed() {
    for state in answered() {
        let mut flow = at(state);
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::BackPressed)),
            Effect::DiscardRestoreSeed
        );
        assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
    }
    // So does "Back" on the step for another node.
    let mut flow = at(Restore::NoAccount { number: number() });
    moved(&mut flow, event(RestoreEvent::AnotherNodePressed));
    assert_eq!(
        moved(&mut flow, Event::Node(NodeEvent::BackPressed)),
        Effect::DiscardRestoreSeed
    );
    assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
}

#[test]
fn another_node_keeps_the_seed_and_looks_again() {
    let mut flow = at(Restore::NodeProblem {
        number: number(),
        fault: FindFault::DeviceListMissing,
    });
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::AnotherNodePressed)),
        Effect::None
    );
    // The accepted node is asked, and it is the node of the session now.
    assert_eq!(take_node(&mut flow, OTHER_NODE), find_at(OTHER_NODE));
    assert_eq!(flow.session().node(), Some(&node_address(OTHER_NODE)));
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Looking { number: number() })
    );
}

#[test]
fn a_second_press_while_the_node_is_asked_is_refused() {
    for state in [Restore::Reading, Restore::Looking { number: number() }] {
        for press in [
            RestoreEvent::Submitted,
            RestoreEvent::RevealToggled,
            RestoreEvent::BackPressed,
            RestoreEvent::ConfirmPressed,
            RestoreEvent::TryAgainPressed,
            RestoreEvent::AnotherNodePressed,
        ] {
            let mut flow = at(state.clone());
            assert_eq!(refused(&mut flow, event(press)), Refusal::Busy);
        }
    }
    // An answer nobody asked for is not a press.
    let mut flow = at(Restore::Reading);
    assert_eq!(
        refused(&mut flow, event(RestoreEvent::Looked(Ok(Lookup::Found)))),
        Refusal::Unexpected
    );
}

// ---- the restore itself --------------------------------------------------------

/// Every fault of a restore, but [`RestoreFault::NoProfile`], which leaves this
/// step.
pub(super) fn faults() -> Vec<RestoreFault> {
    let mut all = vec![
        RestoreFault::DevicesChanged,
        RestoreFault::ListNotTaken,
        RestoreFault::DeviceNotListed,
        RestoreFault::DeviceRemoved,
        RestoreFault::RemovalNotShown,
        RestoreFault::ProfileExists,
        RestoreFault::OpenElsewhere,
        RestoreFault::OtherAccount,
        RestoreFault::Stuck,
        RestoreFault::LastStepRefused,
        RestoreFault::OtherNode {
            node: node_address(OTHER_NODE),
            hours: 5,
        },
        RestoreFault::Memory,
        RestoreFault::KeyStoreTemporary,
        RestoreFault::KeyStoreUnusable,
        RestoreFault::Unclassified,
    ];
    all.extend(FIND_FAULTS.map(RestoreFault::Node));
    all
}

/// The state after a restore that failed with `fault` and left `left`.
const fn failed(fault: RestoreFault, left: RestoreLeft) -> Restore {
    Restore::Failed { fault, left }
}

/// Every state of the step.
pub(super) fn every_restore() -> Vec<Restore> {
    let mut all = answered();
    all.extend([
        typing(None),
        Restore::Reading,
        Restore::Looking { number: number() },
        Restore::Stopped { listed: None },
        Restore::Restoring,
        Restore::OpeningSession,
        Restore::SessionFailed(SessionFault::Unclassified),
        Restore::NewFolder {
            from: CameFrom::ExistingAccount,
        },
    ]);
    all.extend(super::give_up::every_state().map(Restore::GiveUp));
    for left in [RestoreLeft::Nothing, RestoreLeft::Kept] {
        all.extend(faults().into_iter().map(|fault| failed(fault, left)));
    }
    all
}

/// The end `end` of a restore.
const fn ended(end: Result<RestoreEnd, RestoreFailure>) -> Event {
    event(RestoreEvent::Ended(end))
}

/// The end of a restore that failed with `fault` and left `left`.
const fn ended_with(fault: RestoreFault, left: RestoreLeft) -> Event {
    ended(Err(RestoreFailure { fault, left }))
}

/// The node step of a restore that stopped, with `text` in its field.
fn stopped_node(text: &str) -> Stage {
    Stage::Node(NodeStep {
        form: node_form(text, None),
        purpose: NodeFor::StoppedRestore,
    })
}

#[test]
fn restored_is_reached_only_from_the_answer_of_the_library() {
    let restored = ended(Ok(RestoreEnd::Restored(Tier::SystemLogin)));
    let mut flow = at(Restore::Restoring);
    assert_eq!(moved(&mut flow, restored.clone()), Effect::OpenRestored);
    assert_eq!(flow.stage(), &Stage::Restore(Restore::OpeningSession));
    assert_eq!(flow.session().tier(), Some(Tier::SystemLogin));
    // The last screen needs the account open too.
    let opened = event(RestoreEvent::SessionOpened(Ok(number())));
    assert_eq!(moved(&mut flow, opened.clone()), Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Ready(Ready {
            node: node_address(NODE),
            tier: Tier::SystemLogin,
            account_number: number(),
            username: None,
            account: ReadyFor::RestoredAccount,
            phase: ReadyPhase::Shown,
        })
    );
    assert_eq!(flow.session().account_number(), Some(&number()));
    // No other state takes the two answers.
    for state in every_restore() {
        // A look at a restore that is given up can find that it had ended well.
        if state != Restore::Restoring && state != Restore::GiveUp(GivingUp::Checking) {
            refused(&mut at(state.clone()), restored.clone());
        }
        if state != Restore::OpeningSession {
            refused(&mut at(state), opened.clone());
        }
    }
}

#[test]
fn a_failure_with_nothing_left_asks_for_the_seed_again() {
    for fault in faults() {
        if fault == RestoreFault::ProfileExists {
            continue;
        }
        let state = failed(fault.clone(), RestoreLeft::Nothing);
        let mut flow = at(Restore::Restoring);
        assert_eq!(
            moved(&mut flow, ended_with(fault, RestoreLeft::Nothing)),
            Effect::None
        );
        assert_eq!(flow.stage(), &Stage::Restore(state.clone()));
        assert_eq!(flow.session().setup(), Setup::Restore);
        refused(&mut flow, event(RestoreEvent::FinishPressed));
        refused(&mut flow, event(RestoreEvent::BackToStartPressed));
        // The password is held, so the seed is all that is typed again.
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::TypeAgainPressed)),
            Effect::None
        );
        assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
        // "Back" leads to the password and drops the held one.
        let mut flow = at(state);
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::BackPressed)),
            Effect::CancelSetup
        );
        assert_eq!(flow.stage(), &Stage::Protect(Protect::Editing(form(None))));
    }
}

#[test]
fn a_folder_that_got_an_account_leads_back_to_the_start() {
    let mut flow = at(Restore::Restoring);
    moved(
        &mut flow,
        ended_with(RestoreFault::ProfileExists, RestoreLeft::Nothing),
    );
    for press in [
        RestoreEvent::TypeAgainPressed,
        RestoreEvent::FinishPressed,
        RestoreEvent::BackPressed,
    ] {
        assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
    }
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::BackToStartPressed)),
        Effect::CancelSetup
    );
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
    assert_eq!(flow.session().setup(), Setup::NewAccount);
}

#[test]
fn a_failure_that_kept_the_profile_offers_only_to_finish_it() {
    // The two faults of a device that was removed have ways of their own.
    let removed = [RestoreFault::DeviceRemoved, RestoreFault::RemovalNotShown];
    for fault in faults()
        .into_iter()
        .filter(|fault| !removed.contains(fault))
    {
        // The node the restore began with is the one to go on with.
        let node = if matches!(fault, RestoreFault::OtherNode { .. }) {
            OTHER_NODE
        } else {
            NODE
        };
        let mut flow = at(Restore::Restoring);
        moved(&mut flow, ended_with(fault, RestoreLeft::Kept));
        // The way to a new folder beside it has a test of its own.
        for press in [
            RestoreEvent::TypeAgainPressed,
            RestoreEvent::BackPressed,
            RestoreEvent::BackToStartPressed,
            RestoreEvent::TryAgainPressed,
        ] {
            assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
        }
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::FinishPressed)),
            Effect::None
        );
        assert_eq!(flow.stage(), &stopped_node(node));
        assert_eq!(flow.session().setup(), Setup::StoppedRestore);
        // The seed comes next, and no step asks for the password again.
        assert_eq!(take_node(&mut flow, NODE), Effect::None);
        assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
    }
}

#[test]
fn a_restore_that_left_a_profile_has_a_level_and_one_that_left_nothing_has_none() {
    for (held, left, level) in [
        (None, RestoreLeft::Kept, Some(Tier::Unrecognised)),
        (None, RestoreLeft::Nothing, None),
        (
            Some(Tier::SystemLogin),
            RestoreLeft::Kept,
            Some(Tier::SystemLogin),
        ),
        (Some(Tier::SystemLogin), RestoreLeft::Nothing, None),
    ] {
        let session = match held {
            Some(tier) => restoring().tier_set(tier),
            None => restoring(),
        };
        let mut flow = flow_with(Stage::Restore(Restore::Restoring), session);
        moved(&mut flow, ended_with(RestoreFault::Unclassified, left));
        assert_eq!(flow.session().tier(), level, "{held:?} {left:?}");
    }
}

#[test]
fn an_unfinished_restore_at_the_unlock_leads_to_its_node_and_the_seed() {
    for (listed, field) in [
        (Some(saved_node("node.test:4001")), "node.test:4001"),
        (None, ""),
    ] {
        let note = LockNote::default();
        let mut flow = flow_with(
            Stage::Unlock(Unlock {
                tier: Some(Tier::PasswordOnly),
                state: UnlockState::Unlocking,
                revealed: false,
            }),
            Session::new().locked_set(note),
        );
        let found = Event::Unlock(UnlockEvent::FoundStoppedRestore(listed.clone()));
        assert_eq!(moved(&mut flow, found), Effect::None);
        assert_eq!(flow.stage(), &Stage::Restore(Restore::Stopped { listed }));
        assert_eq!(flow.session().setup(), Setup::StoppedRestore);
        assert_eq!(flow.session().tier(), Some(Tier::PasswordOnly));
        assert_eq!(flow.session().lock_note(), None);
        moved(&mut flow, event(RestoreEvent::FinishPressed));
        assert_eq!(flow.stage(), &stopped_node(field));
        assert_eq!(take_node(&mut flow, NODE), Effect::None);
        assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
        // One step back is the node, and from there the gate, with no password
        // held.
        moved(&mut flow, event(RestoreEvent::BackPressed));
        assert_eq!(flow.stage(), &stopped_node(NODE));
        assert_eq!(
            moved(&mut flow, Event::Node(NodeEvent::BackPressed)),
            Effect::CancelSetup
        );
        assert_eq!(
            flow.stage(),
            &Stage::Unlock(Unlock::fresh(Some(Tier::PasswordOnly)))
        );
        assert_eq!(flow.session(), &Session::new());
    }
}

#[test]
fn an_unfinished_restore_nobody_waits_for_is_refused() {
    let mut flow = flow_with(Stage::Unlock(Unlock::fresh(None)), Session::new());
    let found = Event::Unlock(UnlockEvent::FoundStoppedRestore(None));
    assert_eq!(refused(&mut flow, found), Refusal::Unexpected);
}

#[test]
fn each_removed_restore_says_why_and_starts_again() {
    for because in [
        RemovedBecause::NothingWasSent,
        RemovedBecause::KeyRevoked,
        RemovedBecause::Deleted,
        RemovedBecause::GivenUp,
    ] {
        let session = restoring()
            .setup_set(Setup::StoppedRestore)
            .tier_set(Tier::PasswordOnly);
        let mut flow = flow_with(Stage::Restore(Restore::Restoring), session);
        assert_eq!(
            moved(&mut flow, ended(Ok(RestoreEnd::Removed(because)))),
            Effect::None
        );
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::Form(SeedForm {
                problem: None,
                removed: Some(because),
                revealed: false,
            }))
        );
        // The next one makes a new profile, whose level nobody knows yet.
        assert_eq!(flow.session().setup(), Setup::Restore);
        assert_eq!(flow.session().tier(), None);
        // The reason is there until a seed is sent.
        moved(&mut flow, event(RestoreEvent::RevealToggled));
        let Stage::Restore(Restore::Form(form)) = flow.stage() else {
            panic!("{:?}", flow.stage());
        };
        assert_eq!(form.removed, Some(because));
        moved(&mut flow, event(RestoreEvent::Submitted));
        let refused = RestoreEvent::SeedRead(Err(SeedProblem::TooShort));
        moved(&mut flow, event(refused));
        assert_eq!(
            flow.stage(),
            &Stage::Restore(typing(Some(SeedProblem::TooShort)))
        );
    }
}

#[test]
fn the_leftover_of_a_profile_leads_to_the_welcome_as_at_the_unlock() {
    for left in [RestoreLeft::Nothing, RestoreLeft::Kept] {
        let mut flow = at(Restore::Restoring);
        assert_eq!(
            moved(&mut flow, ended_with(RestoreFault::NoProfile, left)),
            Effect::CancelSetup
        );
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Interrupted));
        // No seed of this flow was made, so nobody is told to throw notes away.
        assert_eq!(flow.session().seed_history(), SeedHistory::First);
        assert_eq!(flow.session().setup(), Setup::NewAccount);
    }
}

#[test]
fn a_session_that_does_not_open_is_not_a_failed_restore() {
    for fault in [SessionFault::KeyStoreTemporary, SessionFault::Unclassified] {
        let mut flow = at(Restore::OpeningSession);
        let answer = event(RestoreEvent::SessionOpened(Err(fault)));
        assert_eq!(moved(&mut flow, answer), Effect::None);
        assert_eq!(flow.stage(), &Stage::Restore(Restore::SessionFailed(fault)));
        for press in [RestoreEvent::FinishPressed, RestoreEvent::TypeAgainPressed] {
            assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
        }
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::TryAgainPressed)),
            Effect::OpenRestored
        );
        assert_eq!(flow.stage(), &Stage::Restore(Restore::OpeningSession));
    }
}

#[test]
fn a_restored_account_without_a_password_is_opened_by_the_unlock() {
    let mut flow = at(Restore::OpeningSession);
    let gone = RestoreEvent::SessionOpened(Err(SessionFault::PasswordGone));
    assert_eq!(moved(&mut flow, event(gone)), Effect::None);
    assert!(
        matches!(
            flow.stage(),
            Stage::Unlock(Unlock {
                state: UnlockState::Form { problem: None },
                ..
            })
        ),
        "{:?}",
        flow.stage()
    );
}

#[test]
fn the_restored_account_opens_the_app() {
    let mut flow = at(Restore::OpeningSession);
    moved(&mut flow, event(RestoreEvent::SessionOpened(Ok(number()))));
    assert!(!flow.is_finished());
    assert_eq!(
        moved(&mut flow, Event::Ready(ReadyEvent::OpenPressed)),
        Effect::OpenApp
    );
    moved(&mut flow, Event::Ready(ReadyEvent::AppOpened(Ok(()))));
    assert!(flow.is_finished());
}

#[test]
fn nothing_is_pressed_while_the_restore_runs_or_the_account_opens() {
    for state in [Restore::Restoring, Restore::OpeningSession] {
        for press in [
            RestoreEvent::Submitted,
            RestoreEvent::RevealToggled,
            RestoreEvent::BackPressed,
            RestoreEvent::ConfirmPressed,
            RestoreEvent::TryAgainPressed,
            RestoreEvent::AnotherNodePressed,
            RestoreEvent::FinishPressed,
            RestoreEvent::TypeAgainPressed,
            RestoreEvent::BackToStartPressed,
            RestoreEvent::NewFolderPressed,
        ] {
            let mut flow = at(state.clone());
            assert_eq!(refused(&mut flow, event(press)), Refusal::Busy);
        }
    }
}
