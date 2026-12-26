// SPDX-License-Identifier: AGPL-3.0-only
//! A restore where the folder holds account data: the screen that says how to
//! restore in a new folder. The ways in from the unlock gate are in `unlock`.

use super::{NODE, NUMBER, PROFILE_STARTS, flow_with, moved, node_form, refused, with_node};
use crate::model::first_run::{
    CameFrom, Effect, Event, Existing, ExistingEvent, Finishing, FinishingEvent, FirstRun,
    FolderPage, NodeEvent, NodeFor, NodeForm, NodeFormEvent, NodePhase, NodeSite, NodeStep,
    Refusal, Restore, RestoreEvent, SeedHistory, Session, Setup, Stage, Welcome, WelcomeEvent,
};
use crate::port::doubles::{account_number, node_address, reached_node};
use crate::port::first_run::{
    CreateFault, FindFault, GiveUpCause, NodeEntry, ProfileStart, RestoreEnd, RestoreFailure,
    RestoreFault, RestoreLeft, Tier,
};

const RESTORE: Event = Event::Existing(ExistingEvent::RestorePressed);
const BACK: Event = Event::Restore(RestoreEvent::BackPressed);

/// The answer of a restore.
const fn ended(answer: Result<RestoreEnd, RestoreFailure>) -> Event {
    Event::Restore(RestoreEvent::Ended(answer))
}

/// The flow after "Restore with your recovery seed" in a folder that holds
/// `start`, in the run of `session`.
#[track_caller]
fn looked_in(start: ProfileStart, session: Session) -> FirstRun {
    let mut flow = flow_with(Stage::ExistingAccount(Existing::Choosing), session);
    assert_eq!(moved(&mut flow, RESTORE), Effect::CheckFolder);
    assert_eq!(flow.stage(), &Stage::ExistingAccount(Existing::Looking));
    let answer = Event::Existing(ExistingEvent::FolderChecked(start));
    assert_eq!(moved(&mut flow, answer), Effect::None);
    flow
}

/// As [`looked_in`], in a run that starts.
#[track_caller]
fn looked(start: ProfileStart) -> FirstRun {
    looked_in(start, Session::new())
}

/// The node step of a restore, with an empty field.
fn node_of_a_restore() -> Stage {
    Stage::Node(NodeStep {
        form: node_form("", None),
        purpose: NodeFor::Restore,
    })
}

#[test]
fn a_folder_with_account_data_leads_to_a_new_folder_and_back_to_the_two_ways() {
    for start in [
        ProfileStart::ProfileExists { tier: None },
        ProfileStart::ProfileExists {
            tier: Some(Tier::SystemLogin),
        },
        ProfileStart::KeyFileAlone,
        ProfileStart::UnusableKeyFile,
        ProfileStart::DatabaseAlone,
        // A folder that cannot be read.
        ProfileStart::Unclassified,
    ] {
        let mut flow = looked(start);
        let screen = Stage::Restore(Restore::NewFolder {
            from: CameFrom::ExistingAccount,
        });
        assert_eq!(flow.stage(), &screen, "{start:?}");
        assert_eq!(moved(&mut flow, BACK), Effect::None);
        assert_eq!(flow.stage(), &Stage::ExistingAccount(Existing::Choosing));
        assert_eq!(flow.session(), &Session::new());
    }
}

#[test]
fn a_new_folder_takes_no_other_press() {
    for event in [
        RestoreEvent::Submitted,
        RestoreEvent::ConfirmPressed,
        RestoreEvent::TryAgainPressed,
        RestoreEvent::AnotherNodePressed,
        RestoreEvent::FinishPressed,
        RestoreEvent::NewFolderPressed,
    ] {
        let mut flow = looked(ProfileStart::Unclassified);
        assert_eq!(
            refused(&mut flow, Event::Restore(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn an_empty_folder_takes_the_restore() {
    let flow = looked(ProfileStart::Fresh);
    assert_eq!(flow.stage(), &node_of_a_restore());
    assert_eq!(flow.session().setup(), Setup::Restore);
}

/// A folder that holds account data.
const EXISTS: ProfileStart = ProfileStart::ProfileExists { tier: None };

/// The screen that says how to restore in a new folder, from "I already have an
/// account".
const NEW_FOLDER: Stage = Stage::Restore(Restore::NewFolder {
    from: CameFrom::ExistingAccount,
});

#[test]
fn the_folder_and_never_the_history_of_a_seed_decides_the_way() {
    for history in [
        SeedHistory::First,
        SeedHistory::Discarded,
        SeedHistory::Interrupted,
        SeedHistory::LeftAtUnlock,
    ] {
        let run = Session::new().seed_history_set(history);
        // Another program may have made an account here in the meantime.
        let flow = looked_in(EXISTS, run.clone());
        assert_eq!(flow.stage(), &NEW_FOLDER, "{history:?}");
        // What an unfinished setup left reads as a folder that takes an account.
        let flow = looked_in(ProfileStart::Fresh, run.clone());
        assert_eq!(flow.stage(), &node_of_a_restore(), "{history:?}");
        // What cannot be read is not known to be that leftover.
        let flow = looked_in(ProfileStart::Unclassified, run);
        assert_eq!(flow.stage(), &NEW_FOLDER, "{history:?}");
    }
}

/// Presses "I already have an account" and then the restore, in a folder that
/// holds `start`.
#[track_caller]
fn restores_from_the_welcome(flow: &mut FirstRun, start: ProfileStart) {
    let _ = moved(flow, Event::Welcome(WelcomeEvent::ExistingPressed));
    let _ = moved(flow, RESTORE);
    let _ = moved(flow, Event::Existing(ExistingEvent::FolderChecked(start)));
}

#[test]
fn a_restore_that_finds_a_leftover_can_be_started_again_in_the_folder() {
    for left in [RestoreLeft::Nothing, RestoreLeft::Kept] {
        let mut flow = flow_with(Stage::Restore(Restore::Restoring), with_node());
        let fault = RestoreFault::NoProfile;
        let _ = moved(&mut flow, ended(Err(RestoreFailure { fault, left })));
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Interrupted));
        let mut later = flow.clone();
        restores_from_the_welcome(&mut flow, ProfileStart::Fresh);
        assert!(matches!(flow.stage(), Stage::Node(_)), "{left:?}");
        // An account that came after the leftover was named is not restored over.
        restores_from_the_welcome(&mut later, EXISTS);
        assert_eq!(later.stage(), &NEW_FOLDER, "{left:?}");
    }
}

#[test]
fn a_restore_can_start_after_a_new_setup_that_stopped() {
    let found = with_node();
    // The creation failed and wrote nothing: back to the start.
    let failed = Stage::Finishing(Finishing::CreateFailed {
        fault: CreateFault::TargetRefused,
        dialog: false,
    });
    let mut flow = flow_with(failed, found.clone());
    let _ = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::BackToStartPressed),
    );
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
    assert_eq!(flow.session().seed_history(), SeedHistory::Discarded);
    restores_from_the_welcome(&mut flow, ProfileStart::Fresh);
    assert!(matches!(flow.stage(), Stage::Node(_)), "{:?}", flow.stage());
    // The profile was made: what is in the folder now is an account.
    let mut flow = flow_with(Stage::Finishing(Finishing::Creating), found);
    let made = FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly));
    let _ = moved(&mut flow, Event::Finishing(made));
    assert_eq!(flow.session(), &with_node().tier_set(Tier::PasswordOnly));
}

#[test]
fn a_missing_folder_and_a_refused_system_keep_their_own_words() {
    for (start, welcome) in [
        (
            ProfileStart::FolderMissing,
            Welcome::Folder(FolderPage::Missing),
        ),
        (ProfileStart::TargetRefused, Welcome::TargetRefused),
    ] {
        let flow = looked(start);
        assert_eq!(flow.stage(), &Stage::Welcome(welcome));
    }
}

#[test]
fn a_press_waits_while_the_folder_is_looked_at_and_no_answer_comes_unasked() {
    for press in [
        ExistingEvent::BackPressed,
        ExistingEvent::LinkPressed,
        ExistingEvent::RestorePressed,
    ] {
        let mut flow = flow_with(Stage::ExistingAccount(Existing::Looking), Session::new());
        assert_eq!(refused(&mut flow, Event::Existing(press)), Refusal::Busy);
    }
    for start in PROFILE_STARTS {
        let mut flow = flow_with(Stage::ExistingAccount(Existing::Choosing), Session::new());
        let answer = Event::Existing(ExistingEvent::FolderChecked(start));
        assert_eq!(refused(&mut flow, answer), Refusal::Unexpected);
    }
}

#[test]
fn only_a_restore_that_may_never_end_leads_to_a_new_folder() {
    let session = with_node().setup_set(Setup::StoppedRestore);
    let press = Event::Restore(RestoreEvent::NewFolderPressed);
    let at = |fault: &RestoreFault, left| {
        let fault = fault.clone();
        flow_with(
            Stage::Restore(Restore::Failed { fault, left }),
            session.clone(),
        )
    };
    for fault in [
        RestoreFault::Stuck,
        RestoreFault::LastStepRefused,
        RestoreFault::DeviceNotListed,
        RestoreFault::DeviceRemoved,
        RestoreFault::RemovalNotShown,
    ] {
        let mut flow = at(&fault, RestoreLeft::Kept);
        let before = flow.stage().clone();
        assert_eq!(moved(&mut flow, press.clone()), Effect::None);
        let from = CameFrom::Endless(fault.clone());
        assert_eq!(flow.stage(), &Stage::Restore(Restore::NewFolder { from }));
        // The kept restore is still there, with its ways on.
        assert_eq!(moved(&mut flow, BACK), Effect::None);
        assert_eq!(flow.stage(), &before);
        assert_eq!(flow.session(), &session);
        // With nothing left the seed is typed again here.
        let mut flow = at(&fault, RestoreLeft::Nothing);
        assert_eq!(refused(&mut flow, press.clone()), Refusal::Unexpected);
    }
    for fault in [
        RestoreFault::ListNotTaken,
        RestoreFault::OtherNode {
            node: node_address(NODE),
            hours: 5,
        },
        RestoreFault::Node(FindFault::Unreachable),
        RestoreFault::Unclassified,
    ] {
        let mut flow = at(&fault, RestoreLeft::Kept);
        assert_eq!(refused(&mut flow, press.clone()), Refusal::Unexpected);
    }
}

/// The node step for `purpose` while the node that was reached is saved.
fn saving(purpose: NodeFor) -> Stage {
    let node = reached_node(NODE);
    Stage::Node(NodeStep {
        form: NodeForm {
            entry: NodeEntry::typed(NODE.to_owned()),
            phase: NodePhase::Saving(node),
        },
        purpose,
    })
}

/// The effect of "Use this node" on the node step for `purpose`, on the way to
/// `setup`.
fn used_for(purpose: NodeFor, setup: Setup) -> Effect {
    let stage = Stage::Node(NodeStep {
        form: NodeForm {
            entry: NodeEntry::typed(NODE.to_owned()),
            phase: NodePhase::Reached(reached_node(NODE)),
        },
        purpose,
    });
    let mut flow = flow_with(stage, Session::new().setup_set(setup));
    let used = NodeEvent::Form(NodeFormEvent::UsePressed);
    moved(&mut flow, Event::Node(used))
}

/// The node step for another node of a seed that is held.
fn elsewhere() -> NodeFor {
    NodeFor::RestoreElsewhere {
        number: account_number(NUMBER),
    }
}

#[test]
fn only_the_node_of_a_restore_with_no_profile_yet_is_saved_after_a_look() {
    let looks = Effect::SaveNodeOfARestore(reached_node(NODE));
    assert_eq!(used_for(NodeFor::Restore, Setup::Restore), looks);
    assert_eq!(used_for(elsewhere(), Setup::Restore), looks);
    // The profile in the folder is the one of the restore that stopped, or none
    // was asked for.
    let saves = Effect::SaveNode(NodeSite::Step, reached_node(NODE));
    let stuck = Setup::GivingUp(GiveUpCause::Stuck);
    for (purpose, setup) in [
        (NodeFor::NewAccount, Setup::NewAccount),
        (NodeFor::StoppedRestore, Setup::StoppedRestore),
        (elsewhere(), Setup::StoppedRestore),
        (elsewhere(), stuck),
    ] {
        assert_eq!(used_for(purpose, setup), saves);
    }
    // The node of the account that is open is asked for it first.
    let opened = NodeFor::OpenedAccount { unreadable: false };
    let asks = Effect::AskAccount(reached_node(NODE));
    assert_eq!(used_for(opened, Setup::NewAccount), asks);
}

#[test]
fn a_folder_that_got_account_data_before_the_save_leads_to_a_new_one() {
    for purpose in [NodeFor::Restore, elsewhere()] {
        for start in [
            ProfileStart::ProfileExists { tier: None },
            ProfileStart::KeyFileAlone,
            ProfileStart::UnusableKeyFile,
            ProfileStart::DatabaseAlone,
            ProfileStart::Unclassified,
        ] {
            let session = Session::new().setup_set(Setup::Restore);
            let mut flow = flow_with(saving(purpose.clone()), session);
            let taken = Event::Node(NodeEvent::FolderTaken(start));
            // What the backend holds of the restore is dropped.
            assert_eq!(moved(&mut flow, taken), Effect::CancelSetup);
            assert_eq!(flow.stage(), &NEW_FOLDER);
            assert_eq!(flow.session(), &Session::new());
        }
    }
}

#[test]
fn a_look_nobody_waits_for_changes_nothing() {
    let taken = Event::Node(NodeEvent::FolderTaken(ProfileStart::KeyFileAlone));
    for stage in [
        saving(NodeFor::NewAccount),
        saving(NodeFor::StoppedRestore),
        Stage::Node(NodeStep {
            form: node_form(NODE, None),
            purpose: NodeFor::Restore,
        }),
    ] {
        let mut flow = flow_with(stage, Session::new());
        assert_eq!(refused(&mut flow, taken.clone()), Refusal::Unexpected);
    }
}
