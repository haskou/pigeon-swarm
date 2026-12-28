// SPDX-License-Identifier: AGPL-3.0-only
//! The standing listener test: over the whole flow the page asks for no kind
//! of event outside the closed list. With any other listener the page script
//! would send what is typed in a secret field before its form is submitted.

use std::collections::BTreeSet;

use super::{Run, check, every_state, protect, restore_form, with_node};
use crate::model::first_run::{Existing, Session, Stage, Welcome};
use crate::port::chat::Findable;
use crate::port::doubles::{Call, Script, account_number, group};
use crate::port::first_run::{
    AfterPublish, CreateFault, FindFault, GroupCheck, Lookup, LowerTierChoice, NamesFault,
    NodeRefusal, OpenAppFault, ProtectRefusal, PublishFault, RemovedBecause, RestoreEnd,
    RestoreFailure, RestoreFault, RestoreLeft, SeedFault, SeedProblem, SessionFault, Tier,
};
use crate::port::username::UsernameFault;
use crate::screens::first_run::handlers::Control;

/// The kinds of event a page of the client may listen for.
const ALLOWED: [&str; 5] = ["copy", "cut", "keydown", "submit", "toggle"];

/// Checks that the page of `run` never asked for a kind outside the list.
fn assert_allowed(run: &Run, at: &str) {
    let allowed: BTreeSet<&str> = ALLOWED.into_iter().collect();
    let asked = run.page.listener_kinds();
    assert!(asked.is_subset(&allowed), "{at}: {asked:?}");
}

/// The fields a walk fills: every form finds its own among them.
const FIELDS: [(&str, &str); 9] = [
    (
        "node-address",
        "/dns4/node.test/tcp/4001/p2p/12D3KooWTestNode",
    ),
    ("password", "long enough words"),
    ("password-repeat", "long enough words"),
    ("written-down", "yes"),
    ("group-answer", "gggg"),
    ("display-name", "Ada"),
    ("username", "ada"),
    ("findable", "by-name"),
    ("recovery-seed", "a planted text in place of a seed"),
];

#[test]
fn the_first_screen_listens_for_submit_and_for_the_two_guards_of_the_seed() {
    // Copy and Cut are heard by the root of the flow on every screen; their
    // events carry no data. The root stops them while a seed is on screen.
    let run = Run::new();
    assert_eq!(
        run.page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["copy", "cut", "submit"]
    );
    assert_eq!(run.page.listener_count("copy"), 1);
    assert_eq!(run.page.listener_count("cut"), 1);
}

#[test]
fn the_walk_from_the_welcome_to_the_last_screen_listens_only_for_the_closed_list() {
    let mut run = Run::new();
    for control in [
        Control::WelcomeExisting,
        Control::ExistingLink,
        Control::ExistingRestore,
        Control::NodeBack,
        Control::ExistingBack,
        Control::WelcomeCreate,
        Control::NodeConnect,
        Control::NodeUse,
        Control::ProtectBack,
        Control::NodeConnect,
        Control::NodeUse,
        Control::ProtectContinue,
        Control::SeedGateCancel,
        Control::SeedGateKeepGoing,
        Control::SeedShow,
        Control::SeedShownCancel,
        Control::SeedShownKeepGoing,
        Control::SeedContinue,
        Control::CheckSubmit,
        Control::NamesDone,
        Control::ReadyOpen,
    ] {
        assert!(run.submit(control, &FIELDS), "{control:?}");
        assert_allowed(&run, control.form());
    }
    assert!(matches!(run.stage(), Stage::Ready(_)), "{:?}", run.stage());
    // The walk met every kind of the list, and the list is all it met.
    assert_eq!(
        run.page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ALLOWED
    );
    assert_eq!(
        run.backend.calls(),
        [
            Call::ProfileStart,
            // The folder is looked at before a restore starts.
            Call::ProfileStart,
            Call::ReachNode(FIELDS[0].1.to_owned()),
            Call::SaveNode(FIELDS[0].1.to_owned()),
            Call::ProtectionOffer,
            Call::ReachNode(FIELDS[0].1.to_owned()),
            Call::SaveNode(FIELDS[0].1.to_owned()),
            Call::ProtectionOffer,
            Call::SetPassword(
                "long enough words".to_owned(),
                LowerTierChoice::FollowSelection
            ),
            Call::RevealSeed,
            Call::ConfirmGroup("gggg".to_owned()),
            Call::CreateProfile(LowerTierChoice::FollowSelection),
            Call::Publish(FIELDS[0].1.to_owned()),
            Call::OpenSession,
            Call::PublishDisplayName("Ada".to_owned()),
            Call::PublishUsername("ada".to_owned(), Findable::ByName),
            Call::OpenApp,
        ]
    );
}

#[test]
fn the_walk_of_the_restore_listens_only_for_the_closed_list() {
    let mut run = Run::with(
        Stage::ExistingAccount(Existing::Choosing),
        Session::new(),
        {
            let mut script = Script::all_good();
            script.read_seed = Err(SeedProblem::TooShort);
            script.find = Err(FindFault::Unreachable);
            script
        },
    );
    for control in [
        Control::ExistingRestore,
        Control::NodeConnect,
        Control::NodeUse,
        Control::ProtectContinue,
        Control::RestoreContinue,
    ] {
        press(&mut run, control);
    }
    run.backend
        .rewrite(|script| script.read_seed = Ok(account_number("1111 2222 3333 4444")));
    press(&mut run, Control::RestoreContinue);
    press(&mut run, Control::RestoreTryAgain);
    run.backend
        .rewrite(|script| script.find = Ok(Lookup::NoAccount));
    press(&mut run, Control::RestoreTryAgain);
    run.backend
        .rewrite(|script| script.find = Ok(Lookup::Found));
    press(&mut run, Control::RestoreAnotherNode);
    press(&mut run, Control::NodeConnect);
    press(&mut run, Control::NodeUse);
    press(&mut run, Control::RestoreBack);
    press(&mut run, Control::RestoreContinue);
    // A restore that is kept leads to its node, and the next one is removed.
    run.backend.rewrite(|script| {
        script.restore = Err(RestoreFailure {
            fault: RestoreFault::ListNotTaken,
            left: RestoreLeft::Kept,
        });
    });
    press(&mut run, Control::RestoreConfirm);
    press(&mut run, Control::RestoreFinish);
    press(&mut run, Control::NodeConnect);
    press(&mut run, Control::NodeUse);
    press(&mut run, Control::RestoreContinue);
    run.backend.rewrite(|script| {
        script.restore = Ok(RestoreEnd::Removed(RemovedBecause::NothingWasSent));
    });
    press(&mut run, Control::RestoreConfirm);
    press(&mut run, Control::RestoreContinue);
    // One that left nothing asks for the seed again, and the last one ends.
    run.backend.rewrite(|script| {
        script.restore = Err(RestoreFailure {
            fault: RestoreFault::Memory,
            left: RestoreLeft::Nothing,
        });
    });
    press(&mut run, Control::RestoreConfirm);
    press(&mut run, Control::RestoreTypeAgain);
    press(&mut run, Control::RestoreContinue);
    run.backend.rewrite(|script| {
        script.restore = Ok(RestoreEnd::Restored(Tier::PasswordOnly));
        script.open = Err(SessionFault::Unclassified);
    });
    press(&mut run, Control::RestoreConfirm);
    run.backend
        .rewrite(|script| script.open = Ok(account_number("1111 2222 3333 4444")));
    press(&mut run, Control::RestoreTryAgain);
    assert!(matches!(run.stage(), Stage::Ready(_)), "{:?}", run.stage());
}

/// Presses `control` with the fields of the walk and checks the listeners.
fn press(run: &mut Run, control: Control) {
    assert!(run.submit(control, &FIELDS), "{control:?}");
    assert_allowed(run, control.form());
}

/// A backend for which every call fails once.
fn every_fault() -> Script {
    let mut script = Script::all_good();
    script.node = Some(NodeRefusal::Malformed);
    script.password = Err(ProtectRefusal::KeyStoreTemporary);
    script.reveal = Err(SeedFault::CouldNotMake);
    script.confirm = Ok(GroupCheck::Mismatch);
    script.create = Err(CreateFault::KeyStoreTemporary);
    script.publish = Err(super::publish_failure(
        PublishFault::Unreachable,
        AfterPublish::CanPublish,
    ));
    script.open = Err(SessionFault::KeyStoreTemporary);
    script.display_name = Err(NamesFault::DisplayNameRefused);
    script.username = Err(NamesFault::Username(UsernameFault::Unreachable));
    script.open_app = Err(OpenAppFault::Unclassified);
    script
}

/// From the welcome to the gate: the node refuses once, and the key store
/// cannot answer, so the question is asked and answered both ways.
fn walk_to_the_gate(run: &mut Run) {
    press(run, Control::WelcomeCreate);
    press(run, Control::NodeConnect);
    assert!(matches!(run.stage(), Stage::Node(_)), "{:?}", run.stage());
    run.backend.rewrite(|script| script.node = None);
    press(run, Control::NodeConnect);
    press(run, Control::NodeUse);
    press(run, Control::ProtectContinue);
    press(run, Control::ProtectLowerAsk);
    press(run, Control::ProtectLowerCancel);
    press(run, Control::ProtectLowerAsk);
    press(run, Control::ProtectLowerConfirm);
    run.backend.rewrite(|script| script.password = Ok(()));
    press(run, Control::ProtectContinue);
    assert!(
        matches!(run.stage(), Stage::SeedGate(_)),
        "{:?}",
        run.stage()
    );
}

/// From the gate to a creation that fails: no seed, a seed whose group does
/// not match, a seed that is started again, and a seed that matches.
fn walk_the_seeds(run: &mut Run) {
    press(run, Control::SeedShow);
    assert!(
        matches!(run.stage(), Stage::SeedGate(_)),
        "{:?}",
        run.stage()
    );
    run.backend.rewrite(|script| script.reveal = Ok(group(3)));
    press(run, Control::SeedShow);
    press(run, Control::SeedContinue);
    press(run, Control::CheckSubmit);
    assert!(
        matches!(run.stage(), Stage::Mismatch(_)),
        "{:?}",
        run.stage()
    );
    press(run, Control::MismatchCancel);
    press(run, Control::MismatchKeepGoing);
    press(run, Control::MismatchNewSeed);
    press(run, Control::SeedShow);
    press(run, Control::SeedContinue);
    press(run, Control::CheckStartAgain);
    press(run, Control::SeedShow);
    press(run, Control::SeedContinue);
    run.backend
        .rewrite(|script| script.confirm = Ok(GroupCheck::Matched));
    press(run, Control::CheckSubmit);
    assert!(
        matches!(run.stage(), Stage::Finishing(_)),
        "{:?}",
        run.stage()
    );
}

/// From a creation that failed to the last screen: the question about the
/// lower level, a new seed, and one fault of each later call.
fn walk_to_the_last_screen(run: &mut Run) {
    press(run, Control::FinishingLowerAsk);
    press(run, Control::FinishingLowerCancel);
    press(run, Control::FinishingLowerAsk);
    press(run, Control::FinishingLowerConfirm);
    press(run, Control::FinishingNewSeed);
    run.backend
        .rewrite(|script| script.create = Ok(Tier::PasswordOnly));
    press(run, Control::SeedShow);
    press(run, Control::SeedContinue);
    press(run, Control::CheckSubmit);
    assert!(
        matches!(run.stage(), Stage::Finishing(_)),
        "{:?}",
        run.stage()
    );
    run.backend.rewrite(|script| script.publish = Ok(()));
    press(run, Control::FinishingNodeConnect);
    press(run, Control::FinishingNodeUse);
    run.backend
        .rewrite(|script| script.open = Ok(account_number("1111 2222 3333 4444")));
    press(run, Control::FinishingRetry);
    assert!(matches!(run.stage(), Stage::Names(_)), "{:?}", run.stage());
    press(run, Control::NamesDone);
    run.backend.rewrite(|script| script.display_name = Ok(()));
    press(run, Control::NamesDone);
    run.backend.rewrite(|script| script.username = Ok(()));
    press(run, Control::NamesDone);
    assert!(matches!(run.stage(), Stage::Ready(_)), "{:?}", run.stage());
    press(run, Control::ReadyOpen);
    assert!(!run.model().is_finished());
    run.backend.rewrite(|script| script.open_app = Ok(()));
    press(run, Control::ReadyOpen);
    assert!(run.model().is_finished());
}

#[test]
fn the_walk_through_every_fault_listens_only_for_the_closed_list() {
    let mut run = Run::with(Stage::Welcome(Welcome::Idle), Session::new(), every_fault());
    walk_to_the_gate(&mut run);
    walk_the_seeds(&mut run);
    walk_to_the_last_screen(&mut run);
    assert_eq!(
        run.page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ALLOWED
    );
    // The lower level was chosen by its question, and the creation that
    // worked was made with that choice.
    let last_creation = run
        .backend
        .calls()
        .into_iter()
        .rev()
        .find_map(|call| match call {
            Call::CreateProfile(choice) => Some(choice),
            Call::ProfileStart
            | Call::ReachNode(_)
            | Call::ReachNodeKeeping(..)
            | Call::AccountAt(_)
            | Call::SaveNode(_)
            | Call::RemoveNode(..)
            | Call::ProtectionOffer
            | Call::SetPassword(..)
            | Call::RevealSeed
            | Call::ConfirmGroup(_)
            | Call::DiscardSeed
            | Call::Publish(_)
            | Call::SendAgain(_)
            | Call::RemoveUnfinished
            | Call::DeleteRemains
            | Call::OpenSession
            | Call::PublishDisplayName(_)
            | Call::PublishUsername(..)
            | Call::CloseSession
            | Call::Restore
            | Call::AskToGiveUp(_)
            | Call::GiveUp(_)
            | Call::OpenApp
            | Call::Cancel
            | Call::Unlock(..)
            | Call::OpenUnlocked(_)
            | Call::ReadStateAgain
            | Call::OpenToRead
            | Call::CloseUnlocked
            | Call::OwnChanges
            | Call::AnswerChange(..)
            | Call::ReadSeed(_)
            | Call::FindAccount(..)
            | Call::DiscardRestoreSeed => None,
        });
    assert_eq!(
        last_creation,
        Some(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
    );
}

#[test]
fn every_state_listens_only_for_the_closed_list_also_after_each_of_its_controls() {
    for (name, stage, session) in every_state() {
        let run = Run::at(stage.clone(), session.clone());
        assert_allowed(&run, &name);
        for control in run.shown() {
            let mut run = Run::at(stage.clone(), session.clone());
            run.submit(control, &FIELDS);
            assert_allowed(&run, &format!("{name} after {control:?}"));
        }
    }
}

#[test]
fn a_screen_with_a_secret_field_hears_nothing_while_the_person_types() {
    // The check screen has the Escape scope: its key listener hears Escape and
    // nothing else (the page script drops every other key), so a character
    // typed in the field reaches no handler.
    for (stage, toggles, keydown) in [
        (protect(None), 2, 0),
        (check(), 1, 1),
        (restore_form(None), 1, 0),
    ] {
        let run = Run::at(stage, with_node());
        let kinds = run.page.listener_kinds().into_iter().collect::<Vec<_>>();
        if keydown == 0 {
            assert_eq!(kinds, ["copy", "cut", "submit", "toggle"]);
        } else {
            assert_eq!(kinds, ["copy", "cut", "keydown", "submit", "toggle"]);
        }
        assert_eq!(run.page.listener_count("keydown"), keydown);
        // One Show control for each field, and Copy and Cut stopped on each;
        // the root of the flow hears the two as well.
        assert_eq!(run.page.listener_count("toggle"), toggles);
        assert_eq!(run.page.listener_count("copy"), toggles + 1);
        assert_eq!(run.page.listener_count("cut"), toggles + 1);
        for kind in [
            "input", "change", "keyup", "keypress", "click", "focus", "blur",
        ] {
            assert_eq!(run.page.listener_count(kind), 0, "{kind}");
        }
    }
}

#[test]
fn a_matched_group_runs_to_the_names_step_without_a_second_press() {
    // The chain of the creation, the publication and the open belongs to the
    // root of the flow: it goes on after the check screen is gone.
    let mut run = Run::at(check(), with_node());
    assert!(run.submit(Control::CheckSubmit, &[("group-answer", "gggg")]));
    assert!(matches!(run.stage(), Stage::Names(_)), "{:?}", run.stage());
    assert!(run.html().contains("How people see you"));
    assert_eq!(run.backend.calls().len(), 4);
}
