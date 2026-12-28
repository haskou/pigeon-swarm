// SPDX-License-Identifier: AGPL-3.0-only
//! Wiring tests of the first-run flow: one per control, and one per Show or
//! Hide control. A test presses the control by a real `submit` of its form, as
//! the window does, and reads what the model and the backend saw. Every press
//! is stopped before the webview navigates.

use dioxus::html::input_data::keyboard_types::Key;

use super::{
    CREATE_FAULTS, NODE, NUMBER, PUBLISH_FAULTS, Run, UNSENDABLE, check, create_failed, created,
    entry, folder, gate, names, node_fault, node_form, node_reached, node_step, not_all_removed,
    not_confirmed, opened, other_address, protect, protect_without_key_store, publish_failure,
    ready, ready_at, ready_named, say, unsendable, with_node,
};
use crate::model::first_run::finishing::can_start_again;
use crate::model::first_run::notices::ANSWER_WAIT;
use crate::model::first_run::strings;
use crate::model::first_run::{
    CheckNotes, Existing, Finishing, FolderPage, MismatchStep, Names, NamesPhase, NodeFor,
    NodePhase, NodeStep, Protect, ProtectForm, ProtectNotice, ReadyPhase, Reveal, SeedGate,
    SeedHistory, SeedShown, Session, Stage, Unlock, Welcome,
};
use crate::port::chat::Findable;
use crate::port::deletion::LeftBehind;
use crate::port::doubles::chat::own_name;
use crate::port::doubles::{
    Call, PLANTED_NODE_ID, Script, account_number, group, node_address, reached_node,
};
use crate::port::first_run::{
    AfterPublish, CreateFault, DisplayName, Leftover, LowerTierChoice, NamesFault, NodeRefusal,
    OpenAppFault, ProfileStart, ProtectRefusal, PublishFault, SendAgainFault, SessionFault, Tier,
    Unfinished,
};
use crate::port::username::{NodeFault, UsernameFault};
use crate::screens::first_run::handlers::Control;
use crate::secret::PasswordRefusal;
use crate::test_probes::key_press;

/// The account number the scripted backend answers with.
const SCRIPTED_NUMBER: &str = "0000 0000 0000 0000";

/// A second node address, typed after a failed publication.
const OTHER_NODE: &str = "/dns4/other.test/tcp/4001/p2p/12D3KooWOtherNode";

/// A script that changes one answer of the walk in which every call succeeds.
fn script(change: impl FnOnce(&mut Script)) -> Script {
    let mut script = Script::all_good();
    change(&mut script);
    script
}

/// Checks that a press of `control` changes nothing: the page, the model and
/// the calls of the backend are as before.
fn assert_does_nothing(run: &mut Run, control: Control) {
    let (html, model, calls) = (run.html(), run.model(), run.backend.calls());
    assert!(run.press(control), "the submit must not leave the page");
    assert_eq!(run.html(), html);
    assert_eq!(run.model().stage(), model.stage());
    assert_eq!(run.model().session(), model.session());
    assert_eq!(run.backend.calls(), calls);
}

// ---- welcome and "I already have an account" ---------------------------------------

#[test]
fn create_a_new_account_asks_the_backend_about_the_folder_and_goes_to_the_node() {
    let mut run = Run::new();
    assert!(run.press(Control::WelcomeCreate));
    assert_eq!(run.backend.calls(), [Call::ProfileStart]);
    assert_eq!(run.stage(), node_step("", None));
}

#[test]
fn create_a_new_account_stays_on_the_welcome_on_a_system_that_makes_none() {
    let mut run = Run::with(
        Stage::Welcome(Welcome::Idle),
        Session::new(),
        script(|script| script.start = ProfileStart::TargetRefused),
    );
    // The button can be pressed again, and asks again.
    for asked in 1..=2 {
        assert!(run.press(Control::WelcomeCreate));
        assert_eq!(run.stage(), Stage::Welcome(Welcome::TargetRefused));
        assert_eq!(run.backend.count(|call| *call == Call::ProfileStart), asked);
    }
}

#[test]
fn create_a_new_account_shows_the_page_of_a_folder_that_takes_none() {
    for (start, page) in [
        (
            ProfileStart::KeyFileAlone,
            FolderPage::KeyFileAlone { waiting: false },
        ),
        (ProfileStart::UnusableKeyFile, FolderPage::UnusableKeyFile),
        (ProfileStart::DatabaseAlone, FolderPage::DatabaseAlone),
        (ProfileStart::FolderMissing, FolderPage::Missing),
        (ProfileStart::Unclassified, FolderPage::NotRead),
    ] {
        let mut run = Run::with(
            Stage::Welcome(Welcome::Idle),
            Session::new(),
            script(|script| script.start = start),
        );
        assert!(run.press(Control::WelcomeCreate));
        run.page.redraw();
        assert_eq!(run.stage(), folder(page));
        assert_eq!(run.backend.calls(), [Call::ProfileStart]);
    }
}

#[test]
fn create_a_new_account_on_a_folder_that_holds_one_opens_its_unlock_gate() {
    let mut run = Run::with(
        Stage::Welcome(Welcome::Idle),
        Session::new(),
        script(|script| script.start = ProfileStart::ProfileExists { tier: None }),
    );
    assert!(run.press(Control::WelcomeCreate));
    assert_eq!(run.backend.calls(), [Call::ProfileStart]);
    assert_eq!(run.stage(), Stage::Unlock(Unlock::fresh(None)));
}

#[test]
fn i_already_have_an_account_goes_to_the_two_ways_without_the_backend() {
    let mut run = Run::new();
    assert!(run.press(Control::WelcomeExisting));
    assert_eq!(run.stage(), Stage::ExistingAccount(Existing::Choosing));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn back_on_the_two_ways_goes_to_the_welcome() {
    let mut run = Run::at(Stage::ExistingAccount(Existing::Choosing), Session::new());
    assert!(run.press(Control::ExistingBack));
    assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn link_with_another_device_does_nothing() {
    let mut run = Run::at(Stage::ExistingAccount(Existing::Choosing), Session::new());
    assert_does_nothing(&mut run, Control::ExistingLink);
}

// ---- choose a node ---------------------------------------------------------------

#[test]
fn back_on_the_node_step_goes_to_the_welcome() {
    let mut run = Run::at(node_step("", None), Session::new());
    assert!(run.press(Control::NodeBack));
    assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn a_key_store_that_cannot_answer_at_the_offer_opens_the_step_with_its_notice() {
    let mut run = Run::at(node_step("", None), Session::new());
    run.backend
        .rewrite(|script| script.offer = Err(ProtectRefusal::KeyStoreTemporary));
    run.take_node(NODE);
    assert_eq!(run.stage(), protect_without_key_store(false));
    // Nothing was lowered by the answer, and no level is shown.
    assert_eq!(run.session(), with_node());
}

#[test]
fn using_the_node_that_was_reached_saves_it_reads_the_offer_and_goes_to_the_password() {
    let mut run = Run::at(node_step("", None), Session::new());
    run.take_node(NODE);
    assert_eq!(
        run.backend.calls(),
        [
            Call::ReachNode(NODE.to_owned()),
            Call::SaveNode(NODE.to_owned()),
            Call::ProtectionOffer
        ]
    );
    assert_eq!(run.stage(), protect(None));
    assert_eq!(
        run.session(),
        with_node().offered_tier_set(Tier::PasswordOnly)
    );
}

#[test]
fn connect_shows_the_node_that_answered_and_saves_nothing_until_it_is_used() {
    let mut run = Run::at(node_step("", None), Session::new());
    assert!(run.submit(Control::NodeConnect, &[("node-address", NODE)]));
    assert_eq!(run.backend.calls(), [Call::ReachNode(NODE.to_owned())]);
    assert_eq!(run.stage(), node_reached(NODE));
    assert_eq!(run.session(), Session::new());
    let html = run.html();
    assert!(html.contains("<form id=\"node-use\""), "{html}");
}

#[test]
fn use_this_node_saves_that_node_and_goes_on() {
    let mut run = Run::at(node_reached(NODE), Session::new());
    assert!(run.press(Control::NodeUse));
    assert_eq!(
        run.backend.calls(),
        [Call::SaveNode(NODE.to_owned()), Call::ProtectionOffer]
    );
    assert_eq!(run.stage(), protect(None));
    assert_eq!(run.session().node(), Some(&node_address(NODE)));
}

#[test]
fn a_node_that_could_not_be_saved_is_not_used_and_the_person_is_told() {
    let mut run = Run::with(
        node_reached(NODE),
        Session::new(),
        script(|script| script.node_save = Some(NodeRefusal::NotSaved)),
    );
    assert!(run.press(Control::NodeUse));
    assert_eq!(run.backend.calls(), [Call::SaveNode(NODE.to_owned())]);
    assert_eq!(run.stage(), node_step(NODE, Some(NodeRefusal::NotSaved)));
    assert_eq!(run.session(), Session::new());
}

/// Every place of the first run that saves a node, at the node that was
/// reached, with the button that saves it.
fn places_that_save_a_node() -> Vec<(&'static str, Stage, Control)> {
    let reached = || node_form(NODE, NodePhase::Reached(reached_node(NODE)));
    let step = |purpose| {
        Stage::Node(NodeStep {
            form: reached(),
            purpose,
        })
    };
    let retry = Stage::Finishing(Finishing::NodeFault {
        fault: PublishFault::Unreachable,
        form: reached(),
    });
    let opened = |unreadable| step(NodeFor::OpenedAccount { unreadable });
    vec![
        ("new account", step(NodeFor::NewAccount), Control::NodeUse),
        ("after an unlock", opened(false), Control::NodeUse),
        ("node not readable", opened(true), Control::NodeUse),
        ("restore", step(NodeFor::Restore), Control::NodeUse),
        ("retry", retry, Control::FinishingNodeUse),
        (
            "other address",
            other_address(reached()),
            Control::FinishingNodeUse,
        ),
    ]
}

#[test]
fn a_full_list_has_its_own_text_wherever_a_node_is_saved_and_a_failed_write_names_the_folder() {
    let full = "Four nodes are already saved on this device. Use one of them.";
    let folder = "Check that the profile folder is yours and closed to other users";
    for (refusal, says, never) in [
        (NodeRefusal::ListFull, full, folder),
        (NodeRefusal::NotSaved, folder, full),
    ] {
        for (place, stage, uses) in places_that_save_a_node() {
            let mut run = Run::with(
                stage,
                created(Tier::SystemLogin),
                script(|script| script.node_save = Some(refusal.clone())),
            );
            assert!(run.press(uses), "{place}");
            // Only the node of an opened account is asked first, and only the
            // folder of a new restore is looked at again.
            let first = match place {
                "after an unlock" | "node not readable" => Some(Call::AccountAt(NODE.to_owned())),
                "restore" => Some(Call::ProfileStart),
                _ => None,
            };
            let calls: Vec<Call> = first
                .into_iter()
                .chain([Call::SaveNode(NODE.to_owned())])
                .collect();
            assert_eq!(run.backend.calls(), calls, "{place}");
            let html = run.html();
            assert!(html.contains(says), "{place} {refusal:?}: {html}");
            assert!(!html.contains(never), "{place} {refusal:?}: {html}");
        }
    }
}

#[test]
fn after_a_refused_save_the_notice_has_the_focus_of_the_button_that_is_gone() {
    for refusal in [NodeRefusal::ListFull, NodeRefusal::NotSaved] {
        for (place, stage, uses) in places_that_save_a_node() {
            let mut run = Run::with(
                stage,
                created(Tier::SystemLogin),
                script(|script| script.node_save = Some(refusal.clone())),
            );
            assert!(run.press(uses), "{place}");
            let html = run.html();
            assert_eq!(
                html.matches("autofocus=true").count(),
                1,
                "{place} {refusal:?}: {html}"
            );
            assert!(
                html.contains("tabindex=\"-1\" autofocus=true><div class=\"note "),
                "{place} {refusal:?}: {html}"
            );
        }
    }
    // The control: a node that was not reached leaves the person in the form.
    let mut run = Run::with(
        node_step("", None),
        Session::new(),
        script(|script| script.node = Some(NodeRefusal::Unreachable)),
    );
    assert!(run.submit(Control::NodeConnect, &[("node-address", NODE)]));
    let html = run.html();
    assert!(html.contains("class=\"note danger\""), "{html}");
    assert!(!html.contains("autofocus=true"), "{html}");
}

#[test]
fn after_a_refused_save_the_address_is_not_drawn_as_wrong_and_has_no_hint() {
    for refusal in [NodeRefusal::ListFull, NodeRefusal::NotSaved] {
        for (place, stage, uses) in places_that_save_a_node() {
            let mut run = Run::with(
                stage,
                created(Tier::SystemLogin),
                script(|script| script.node_save = Some(refusal.clone())),
            );
            assert!(run.press(uses), "{place}");
            let html = run.html();
            assert!(
                html.contains(&format!("initial_value=\"{NODE}\"")),
                "{place} {refusal:?}: {html}"
            );
            assert!(
                html.contains("<div class=\"field\">"),
                "{place} {refusal:?}: {html}"
            );
            assert!(!html.contains("field error"), "{place} {refusal:?}: {html}");
            assert!(!html.contains("field-help"), "{place} {refusal:?}: {html}");
        }
    }
    // The control: an address of a wrong form is, and the hint is there.
    let mut run = Run::with(
        node_step("", None),
        Session::new(),
        script(|script| script.node = Some(NodeRefusal::Name)),
    );
    assert!(run.submit(Control::NodeConnect, &[("node-address", NODE)]));
    let html = run.html();
    assert!(html.contains("<div class=\"field error\">"), "{html}");
    assert!(
        html.contains("The owner of the node can give you the name and port."),
        "{html}"
    );
}

#[test]
fn connect_keeps_a_refused_address_in_the_field_and_saves_nothing() {
    let mut run = Run::with(
        node_step("", None),
        Session::new(),
        script(|script| script.node = Some(NodeRefusal::Malformed)),
    );
    assert!(run.submit(Control::NodeConnect, &[("node-address", "not an address")]));
    assert_eq!(
        run.backend.calls(),
        [Call::ReachNode("not an address".to_owned())]
    );
    assert_eq!(
        run.stage(),
        node_step("not an address", Some(NodeRefusal::Malformed))
    );
    assert_eq!(run.session(), Session::new());
}

// ---- protect this device ---------------------------------------------------------

#[test]
fn back_on_the_protect_step_goes_to_the_node_with_its_address() {
    let mut run = Run::at(protect(None), with_node());
    assert!(run.press(Control::ProtectBack));
    assert_eq!(run.stage(), node_step(NODE, None));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn continue_sends_the_password_to_the_backend_and_goes_to_the_gate() {
    let mut run = Run::at(protect(None), with_node());
    assert!(run.submit(
        Control::ProtectContinue,
        &[
            ("password", "long enough words"),
            ("password-repeat", "long enough words")
        ]
    ));
    assert_eq!(
        run.backend.calls(),
        [Call::SetPassword(
            "long enough words".to_owned(),
            LowerTierChoice::FollowSelection
        )]
    );
    assert_eq!(run.stage(), gate());
}

#[test]
fn continue_comes_back_with_the_refusal_of_the_backend() {
    let mut run = Run::with(
        protect(None),
        with_node(),
        script(|script| script.password = Err(ProtectRefusal::KeyStoreTemporary)),
    );
    assert!(run.submit(
        Control::ProtectContinue,
        &[
            ("password", "long enough words"),
            ("password-repeat", "long enough words")
        ]
    ));
    assert_eq!(run.stage(), protect_without_key_store(false));
    // The level did not go down on its own.
    assert_eq!(run.session().lower_tier(), LowerTierChoice::FollowSelection);
}

#[test]
fn use_password_only_instead_opens_the_question_and_only_while_it_is_offered() {
    let mut run = Run::at(protect_without_key_store(false), with_node());
    assert!(run.press(Control::ProtectLowerAsk));
    assert_eq!(run.stage(), protect_without_key_store(true));
    assert_eq!(run.session().lower_tier(), LowerTierChoice::FollowSelection);
    assert_eq!(run.backend.calls(), []);
    // The form of the control is on the screen also when the button is not.
    let mut run = Run::at(protect(None), with_node());
    assert_does_nothing(&mut run, Control::ProtectLowerAsk);
}

#[test]
fn cancel_of_the_question_keeps_the_protection() {
    let mut run = Run::at(protect_without_key_store(true), with_node());
    assert!(run.press(Control::ProtectLowerCancel));
    assert_eq!(run.stage(), protect_without_key_store(false));
    assert_eq!(run.session().lower_tier(), LowerTierChoice::FollowSelection);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn use_password_only_is_the_one_control_that_lowers_the_protection() {
    let mut run = Run::with(
        protect_without_key_store(true),
        with_node(),
        script(|script| script.password = Err(ProtectRefusal::KeyStoreTemporary)),
    );
    assert!(run.press(Control::ProtectLowerConfirm));
    assert_eq!(run.stage(), protect_without_key_store(false));
    assert_eq!(
        run.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
    assert_eq!(run.backend.calls(), []);
    // The choice travels with the next password, and with nothing before it.
    run.backend.rewrite(|script| script.password = Ok(()));
    assert!(run.submit(
        Control::ProtectContinue,
        &[
            ("password", "long enough words"),
            ("password-repeat", "long enough words")
        ]
    ));
    assert_eq!(
        run.backend.calls(),
        [Call::SetPassword(
            "long enough words".to_owned(),
            LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
        )]
    );
}

#[test]
fn show_of_the_password_field_flips_its_flag_and_nothing_else() {
    let mut run = Run::at(protect(None), with_node());
    let generation = run.model().forms();
    run.page.toggle("Show password");
    assert_eq!(
        run.stage(),
        Stage::Protect(Protect::Editing(ProtectForm {
            notice: None,
            reveal: Reveal {
                password: true,
                repeat: false,
            },
            dialog: false,
        }))
    );
    // Show does not replace the form: what was typed stays in its field.
    assert_eq!(run.model().forms(), generation);
    assert_eq!(run.backend.calls(), []);
    run.page.toggle("Show password");
    assert_eq!(run.stage(), protect(None));
}

#[test]
fn show_of_the_repeat_field_flips_its_flag_and_nothing_else() {
    let mut run = Run::at(protect(None), with_node());
    let generation = run.model().forms();
    run.page.toggle("Show repeated password");
    assert_eq!(
        run.stage(),
        Stage::Protect(Protect::Editing(ProtectForm {
            notice: None,
            reveal: Reveal {
                password: false,
                repeat: true,
            },
            dialog: false,
        }))
    );
    assert_eq!(run.model().forms(), generation);
    assert_eq!(run.backend.calls(), []);
    run.page.toggle("Show repeated password");
    assert_eq!(run.stage(), protect(None));
}

// ---- the recovery seed -----------------------------------------------------------

#[test]
fn show_my_seed_asks_the_backend_for_one_seed_and_shows_it() {
    let mut run = Run::at(gate(), with_node());
    assert!(run.press(Control::SeedShow));
    assert_eq!(run.backend.calls(), [Call::RevealSeed]);
    assert_eq!(
        run.stage(),
        Stage::SeedShown(SeedShown::Shown {
            group: group(7),
            new_seed: false,
        })
    );
    assert!(run.html().contains(">gggg</span>"));
}

#[test]
fn cancel_setup_on_the_gate_opens_the_question() {
    let mut run = Run::at(gate(), with_node());
    assert!(run.press(Control::SeedGateCancel));
    assert_eq!(
        run.stage(),
        Stage::SeedGate(SeedGate::CancelAsked { fault: None })
    );
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn keep_going_on_the_gate_closes_the_question() {
    let mut run = Run::at(
        Stage::SeedGate(SeedGate::CancelAsked { fault: None }),
        with_node(),
    );
    assert!(run.press(Control::SeedGateKeepGoing));
    assert_eq!(run.stage(), gate());
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn stop_setup_on_the_gate_cancels_in_the_backend_and_goes_to_the_welcome() {
    let mut run = Run::at(
        Stage::SeedGate(SeedGate::CancelAsked { fault: None }),
        with_node().lower_tier_set(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer),
    );
    assert!(run.press(Control::SeedGateStop));
    assert_eq!(run.backend.calls(), [Call::Cancel]);
    assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle));
    // The node stays; the choice that belonged to the password does not.
    assert_eq!(run.session(), with_node());
}

#[test]
fn continue_under_the_seed_needs_the_tick_and_then_asks_for_a_group() {
    let mut run = Run::with_seed_shown(with_node());
    // Without the tick the seed stays where it is.
    assert!(run.submit(Control::SeedContinue, &[]));
    assert!(matches!(
        run.stage(),
        Stage::SeedShown(SeedShown::Shown { .. })
    ));
    assert!(run.html().contains(">gggg</span>"));
    assert!(run.submit(Control::SeedContinue, &[("written-down", "yes")]));
    assert_eq!(run.stage(), check());
    assert_eq!(run.backend.calls(), [Call::RevealSeed]);
}

#[test]
fn cancel_setup_under_the_seed_opens_the_question() {
    let mut run = Run::with_seed_shown(with_node());
    assert!(run.press(Control::SeedShownCancel));
    assert_eq!(
        run.stage(),
        Stage::SeedShown(SeedShown::CancelAsked {
            group: group(7),
            new_seed: false,
        })
    );
    assert_eq!(run.backend.calls(), [Call::RevealSeed]);
}

#[test]
fn keep_going_over_the_seed_shows_the_same_seed_again() {
    let mut run = Run::with_seed_shown(with_node());
    assert!(run.press(Control::SeedShownCancel));
    assert!(run.press(Control::SeedShownKeepGoing));
    assert_eq!(
        run.stage(),
        Stage::SeedShown(SeedShown::Shown {
            group: group(7),
            new_seed: false,
        })
    );
    assert!(run.html().contains(">gggg</span>"));
    assert!(!run.html().contains("covered"));
    // It is the seed that was shown: the backend made no second one.
    assert_eq!(run.backend.calls(), [Call::RevealSeed]);
}

#[test]
fn stop_setup_over_the_seed_cancels_in_the_backend_and_takes_the_seed_away() {
    let mut run = Run::with_seed_shown(with_node());
    assert!(run.press(Control::SeedShownCancel));
    assert!(run.press(Control::SeedShownStop));
    assert_eq!(run.backend.calls(), [Call::RevealSeed, Call::Cancel]);
    assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle));
    assert_eq!(
        run.session(),
        with_node().seed_history_set(SeedHistory::Interrupted)
    );
    assert!(!run.html().contains("gggg"));
}

// ---- check your notes ------------------------------------------------------------

#[test]
fn check_sends_the_group_and_a_match_runs_to_the_names_step() {
    let mut run = Run::at(check(), with_node());
    assert!(run.submit(Control::CheckSubmit, &[("group-answer", "gggg")]));
    assert_eq!(
        run.backend.calls(),
        [
            Call::ConfirmGroup("gggg".to_owned()),
            Call::CreateProfile(LowerTierChoice::FollowSelection),
            Call::Publish(NODE.to_owned()),
            Call::OpenSession,
        ]
    );
    assert_eq!(run.stage(), names(None, None));
    assert_eq!(
        run.session(),
        created(Tier::PasswordOnly).account_number_set(account_number(SCRIPTED_NUMBER))
    );
}

#[test]
fn show_of_the_answer_field_flips_its_flag_and_nothing_else() {
    let mut run = Run::at(check(), with_node());
    let generation = run.model().forms();
    run.page.toggle("Show group");
    assert_eq!(
        run.stage(),
        Stage::CheckNotes(CheckNotes {
            group: group(7),
            malformed: false,
            reveal: true,
            asked: false,
        })
    );
    assert_eq!(run.model().forms(), generation);
    assert_eq!(run.backend.calls(), []);
    run.page.toggle("Show group");
    assert_eq!(run.stage(), check());
}

#[test]
fn start_again_with_a_new_seed_drops_the_seed_and_goes_to_the_gate() {
    let mut run = Run::at(check(), with_node());
    assert!(run.press(Control::CheckStartAgain));
    assert_eq!(run.backend.calls(), [Call::DiscardSeed]);
    assert_eq!(run.stage(), gate());
    assert_eq!(
        run.session(),
        with_node().seed_history_set(SeedHistory::Discarded)
    );
}

#[test]
fn show_a_new_seed_after_a_mismatch_goes_to_the_gate() {
    let discarded = with_node().seed_history_set(SeedHistory::Discarded);
    let mut run = Run::at(Stage::Mismatch(MismatchStep::Shown), discarded.clone());
    assert!(run.press(Control::MismatchNewSeed));
    assert_eq!(run.stage(), gate());
    assert_eq!(run.session(), discarded);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn cancel_setup_after_a_mismatch_opens_the_question() {
    let mut run = Run::at(Stage::Mismatch(MismatchStep::Shown), with_node());
    assert!(run.press(Control::MismatchCancel));
    assert_eq!(run.stage(), Stage::Mismatch(MismatchStep::CancelAsked));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn keep_going_after_a_mismatch_closes_the_question() {
    let mut run = Run::at(Stage::Mismatch(MismatchStep::CancelAsked), with_node());
    assert!(run.press(Control::MismatchKeepGoing));
    assert_eq!(run.stage(), Stage::Mismatch(MismatchStep::Shown));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn stop_setup_after_a_mismatch_cancels_in_the_backend_and_goes_to_the_welcome() {
    let mut run = Run::at(Stage::Mismatch(MismatchStep::CancelAsked), with_node());
    assert!(run.press(Control::MismatchStop));
    assert_eq!(run.backend.calls(), [Call::Cancel]);
    assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle));
    assert_eq!(
        run.session(),
        with_node().seed_history_set(SeedHistory::Interrupted)
    );
}

// ---- finishing -------------------------------------------------------------------

#[test]
fn show_a_new_seed_after_a_failed_creation_drops_the_seed_and_goes_to_the_gate() {
    let mut run = Run::at(create_failed(CreateFault::Unclassified, false), with_node());
    assert!(run.press(Control::FinishingNewSeed));
    assert_eq!(run.backend.calls(), [Call::DiscardSeed]);
    assert_eq!(run.stage(), gate());
    assert_eq!(
        run.session(),
        with_node().seed_history_set(SeedHistory::Discarded)
    );
}

#[test]
fn back_to_the_start_after_a_creation_that_ended_the_setup_goes_to_the_welcome() {
    for fault in CREATE_FAULTS {
        if can_start_again(fault) {
            continue;
        }
        let mut run = Run::at(create_failed(fault, false), with_node());
        assert!(run.press(Control::FinishingBackToStart), "{fault:?}");
        assert_eq!(run.backend.calls(), [Call::Cancel], "{fault:?}");
        assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle), "{fault:?}");
        assert_eq!(
            run.session(),
            with_node().seed_history_set(SeedHistory::Discarded),
            "{fault:?}"
        );
    }
}

#[test]
fn back_to_the_start_is_not_on_the_page_while_a_new_seed_can_help() {
    for fault in CREATE_FAULTS {
        if !can_start_again(fault) {
            continue;
        }
        let run = Run::at(create_failed(fault, false), with_node());
        assert!(
            !run.page.shows_id(Control::FinishingBackToStart.form()),
            "{fault:?}"
        );
        assert!(
            run.page.shows_id(Control::FinishingNewSeed.form()),
            "{fault:?}"
        );
    }
}

#[test]
fn use_password_only_instead_after_a_failed_creation_opens_the_question() {
    let mut run = Run::at(
        create_failed(CreateFault::KeyStoreTemporary, false),
        with_node(),
    );
    assert!(run.press(Control::FinishingLowerAsk));
    assert_eq!(
        run.stage(),
        create_failed(CreateFault::KeyStoreTemporary, true)
    );
    assert_eq!(run.session().lower_tier(), LowerTierChoice::FollowSelection);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn cancel_of_the_question_after_a_failed_creation_keeps_the_protection() {
    let mut run = Run::at(
        create_failed(CreateFault::KeyStoreTemporary, true),
        with_node(),
    );
    assert!(run.press(Control::FinishingLowerCancel));
    assert_eq!(
        run.stage(),
        create_failed(CreateFault::KeyStoreTemporary, false)
    );
    assert_eq!(run.session().lower_tier(), LowerTierChoice::FollowSelection);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn use_password_only_after_a_failed_creation_lowers_the_protection_of_the_next_try() {
    let mut run = Run::at(
        create_failed(CreateFault::KeyStoreTemporary, true),
        with_node(),
    );
    assert!(run.press(Control::FinishingLowerConfirm));
    assert_eq!(
        run.stage(),
        create_failed(CreateFault::KeyStoreTemporary, false)
    );
    assert_eq!(
        run.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
    // Nothing is created by the answer: the seed of the failed try is used up.
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn connect_after_a_failed_publication_publishes_on_the_new_node() {
    let mut run = Run::at(
        node_fault(PublishFault::Unreachable, NODE, None),
        created(Tier::SystemLogin),
    );
    run.take_node_again(OTHER_NODE);
    assert_eq!(
        run.backend.calls(),
        [
            Call::ReachNode(OTHER_NODE.to_owned()),
            Call::SaveNode(OTHER_NODE.to_owned()),
            Call::Publish(OTHER_NODE.to_owned()),
            Call::OpenSession,
        ]
    );
    assert_eq!(run.stage(), names(None, None));
    assert_eq!(run.session().node(), Some(&node_address(OTHER_NODE)));
}

#[test]
fn connect_after_a_failed_publication_keeps_a_refused_address_in_the_field() {
    let mut run = Run::with(
        node_fault(PublishFault::Unreachable, NODE, None),
        created(Tier::SystemLogin),
        script(|script| script.node = Some(NodeRefusal::Malformed)),
    );
    assert!(run.submit(
        Control::FinishingNodeConnect,
        &[("node-address", "typed again")]
    ));
    assert_eq!(
        run.backend.calls(),
        [Call::ReachNode("typed again".to_owned())]
    );
    assert_eq!(
        run.stage(),
        node_fault(
            PublishFault::Unreachable,
            "typed again",
            Some(NodeRefusal::Malformed)
        )
    );
    assert_eq!(run.session().node(), Some(&node_address(NODE)));
}

#[test]
fn a_publication_that_leaves_signed_records_shows_their_node_and_sends_nothing_alone() {
    for fault in PUBLISH_FAULTS {
        let mut run = Run::with(
            node_fault(PublishFault::Unreachable, NODE, None),
            created(Tier::SystemLogin),
            script(|script| {
                script.publish = Err(publish_failure(
                    fault,
                    AfterPublish::Unfinished(Unfinished::NotConfirmed {
                        node: node_address(NODE),
                    }),
                ));
            }),
        );
        run.take_node_again(OTHER_NODE);
        // Nothing else is asked of the backend until the person presses.
        assert_eq!(
            run.backend.calls(),
            [
                Call::ReachNode(OTHER_NODE.to_owned()),
                Call::SaveNode(OTHER_NODE.to_owned()),
                Call::Publish(OTHER_NODE.to_owned()),
            ],
            "{fault:?}"
        );
        assert_eq!(run.stage(), not_confirmed(Some(fault)), "{fault:?}");
        assert!(!run.html().contains("finishing-node-connect"), "{fault:?}");
    }
}

#[test]
fn a_publication_that_fails_before_signing_asks_the_backend_for_nothing_more() {
    for fault in PUBLISH_FAULTS {
        let mut run = Run::with(
            node_fault(PublishFault::Unreachable, NODE, None),
            created(Tier::SystemLogin),
            script(|script| {
                script.publish = Err(publish_failure(fault, AfterPublish::CanPublish));
            }),
        );
        run.take_node_again(NODE);
        // This node again: the identity is kept for the next try.
        assert_eq!(
            run.backend.calls(),
            [
                Call::ReachNode(NODE.to_owned()),
                Call::SaveNode(NODE.to_owned()),
                Call::Publish(NODE.to_owned()),
            ],
            "{fault:?}"
        );
        assert_eq!(run.stage(), node_fault(fault, NODE, None), "{fault:?}");
    }
}

#[test]
fn close_on_an_account_that_is_not_finished_closes_the_window_and_changes_nothing() {
    let stages = PUBLISH_FAULTS
        .map(|fault| not_confirmed(Some(fault)))
        .into_iter()
        .chain(UNSENDABLE.map(unsendable))
        .chain([Finishing::NeverSigned].map(Stage::Finishing))
        .chain(
            [
                Leftover::KeyFile,
                Leftover::KeyStore(LeftBehind::DamagedNote),
                Leftover::NotRead,
            ]
            .map(|left| Stage::Finishing(Finishing::NotAllRemoved(left))),
        );
    for stage in stages {
        let mut run = Run::at(stage.clone(), created(Tier::SystemLogin));
        let html = run.html();
        assert!(!html.contains("todo-"), "{stage:?}: {html}");
        assert_does_nothing(&mut run, Control::FinishingClose);
        assert_eq!(run.closed.get(), 1, "{stage:?}");
        assert_eq!(run.backend.calls(), [], "{stage:?}");
    }
}

#[test]
fn a_new_account_in_the_place_of_a_never_signed_one_removes_it_only_after_the_answer() {
    let mut run = Run::at(
        Stage::Finishing(Finishing::NeverSigned),
        created(Tier::SystemLogin),
    );
    assert!(run.press(Control::FinishingNewAccount));
    assert!(matches!(
        run.stage(),
        Stage::Finishing(Finishing::AskingToRemove { .. })
    ));
    assert!(run.press(Control::FinishingKeep));
    assert_eq!(run.stage(), Stage::Finishing(Finishing::NeverSigned));
    assert_eq!(run.backend.calls(), []);
    assert!(run.press(Control::FinishingNewAccount));
    run.page.redraw();
    assert!(run.press(Control::FinishingRemove));
    assert_eq!(run.backend.calls(), [Call::RemoveUnfinished]);
    assert_eq!(run.stage(), node_step(NODE, None));
    assert_eq!(run.session(), with_node());
}

#[test]
fn escape_in_the_question_about_the_removal_keeps_the_account() {
    let mut run = Run::at(
        Stage::Finishing(Finishing::AskingToRemove { waiting: false }),
        created(Tier::SystemLogin),
    );
    run.page.send_last("keydown", key_press(Key::Escape));
    assert_eq!(run.stage(), Stage::Finishing(Finishing::NeverSigned));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn the_second_press_of_a_double_click_on_the_offer_removes_nothing() {
    let mut run = Run::with(
        Stage::Finishing(Finishing::NeverSigned),
        created(Tier::SystemLogin),
        script(|script| script.pause_ends = false),
    );
    assert!(run.press(Control::FinishingNewAccount));
    run.page.redraw();
    assert_eq!(run.backend.pauses(), [ANSWER_WAIT]);
    // The button is in its place, belongs to no form and is said to be off.
    let html = run.html();
    assert_eq!(
        html.matches("form=\"finishing-remove\"").count(),
        0,
        "{html}"
    );
    assert!(
        html.contains("aria-disabled=\"true\">Remove it and make a new account</button>"),
        "{html}"
    );
    // A press that reaches the form all the same is refused by the model.
    assert!(run.press(Control::FinishingRemove));
    assert_eq!(run.backend.calls(), []);
    // The wait ends, and the question that was read can be answered.
    run.backend.rewrite(|script| script.pause_ends = true);
    run.page.redraw();
    run.page.redraw();
    assert!(run.press(Control::FinishingRemove));
    assert_eq!(run.backend.calls(), [Call::RemoveUnfinished]);
}

#[test]
fn an_account_that_was_not_removed_is_opened_with_its_password_again() {
    let mut run = Run::with(
        Stage::Finishing(Finishing::AskingToRemove { waiting: false }),
        created(Tier::SystemLogin),
        script(|script| script.remove_unfinished = Err(Leftover::Account)),
    );
    assert!(run.press(Control::FinishingRemove));
    assert_eq!(run.stage(), not_all_removed(Leftover::Account));
    assert!(run.press(Control::FinishingContinue));
    assert!(matches!(run.stage(), Stage::Unlock(_)));
    // Nothing is asked again before the person types.
    assert_eq!(run.backend.calls(), [Call::RemoveUnfinished]);
}

#[test]
fn try_this_node_again_sends_to_the_node_of_the_screen_and_opens_the_account() {
    let mut run = Run::at(not_confirmed(None), Session::new());
    assert!(run.press(Control::FinishingSendAgain));
    assert_eq!(
        run.backend.calls(),
        [Call::SendAgain(NODE.to_owned()), Call::OpenSession]
    );
    assert_eq!(run.stage(), names(None, None));
    assert_eq!(run.session().node(), Some(&node_address(NODE)));
}

#[test]
fn a_send_that_fails_sends_nothing_more_until_the_next_press() {
    let mut run = Run::with(
        not_confirmed(None),
        Session::new(),
        script(|script| {
            script.send_again = Err(SendAgainFault::NotConfirmed(PublishFault::Refused));
        }),
    );
    assert!(run.press(Control::FinishingSendAgain));
    assert_eq!(run.backend.calls(), [Call::SendAgain(NODE.to_owned())]);
    assert_eq!(run.stage(), not_confirmed(Some(PublishFault::Refused)));
    assert!(run.press(Control::FinishingSendAgain));
    assert_eq!(run.backend.calls().len(), 2);
}

#[test]
fn another_address_opens_the_form_and_back_closes_it() {
    let mut run = Run::at(not_confirmed(None), Session::new());
    assert!(run.press(Control::FinishingOtherAddress));
    assert_eq!(
        run.stage(),
        other_address(node_form(NODE, NodePhase::Typing { problem: None }))
    );
    assert!(run.press(Control::FinishingAddressBack));
    assert_eq!(run.stage(), not_confirmed(None));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn another_address_of_the_node_is_reached_used_and_sent_to() {
    // The node every scripted answer proves, at two addresses.
    let kept = format!("/dns4/node.test/tcp/4001/p2p/{PLANTED_NODE_ID}");
    let moved_node = format!("/dns4/moved.test/tcp/4001/p2p/{PLANTED_NODE_ID}");
    let stage = Stage::Finishing(Finishing::NotConfirmed {
        fault: None,
        node: node_address(&kept),
        form: None,
    });
    let mut run = Run::at(stage, Session::new());
    assert!(run.press(Control::FinishingOtherAddress));
    run.take_node_again(&moved_node);
    assert_eq!(
        run.backend.calls(),
        [
            Call::ReachNode(moved_node.clone()),
            Call::SaveNode(moved_node.clone()),
            Call::SendAgain(moved_node),
            Call::OpenSession,
        ]
    );
    assert_eq!(run.stage(), names(None, None));
}

#[test]
fn try_again_after_a_failed_open_opens_the_account() {
    let mut run = Run::at(
        Stage::Finishing(Finishing::OpenFailed(SessionFault::KeyStoreTemporary)),
        created(Tier::SystemLogin),
    );
    assert!(run.press(Control::FinishingRetry));
    assert_eq!(run.backend.calls(), [Call::OpenSession]);
    assert_eq!(run.stage(), names(None, None));
    assert_eq!(
        run.session(),
        created(Tier::SystemLogin).account_number_set(account_number(SCRIPTED_NUMBER))
    );
}

// ---- how people see you, and the last screen ---------------------------------------

#[test]
fn done_publishes_the_two_names_and_goes_to_the_last_screen_with_the_account_open() {
    let mut run = Run::at(names(None, None), opened(Tier::PasswordOnly));
    assert!(run.submit(
        Control::NamesDone,
        &[
            ("display-name", "Ada Lovelace"),
            ("username", "ada.l"),
            ("findable", "by-name"),
        ]
    ));
    assert_eq!(
        run.backend.calls(),
        [
            Call::PublishDisplayName("Ada Lovelace".to_owned()),
            Call::PublishUsername("ada.l".to_owned(), Findable::ByName),
        ]
    );
    let held = own_name("ada.l", Findable::ByName);
    assert_eq!(run.stage(), ready_named(held));
    assert!(run.html().contains(NUMBER));
    assert!(run.html().contains("ada.l#7K2M-91QF-H3TD-X8RB"));
}

#[test]
fn done_sends_the_choice_of_the_form() {
    for (value, findable) in [
        ("not-published", Findable::NotPublished),
        ("full-username", Findable::FullUsernameOnly),
        ("by-name", Findable::ByName),
    ] {
        let mut run = Run::at(names(None, None), opened(Tier::PasswordOnly));
        assert!(run.submit(
            Control::NamesDone,
            &[
                ("display-name", "Ada"),
                ("username", "ada"),
                ("findable", value)
            ]
        ));
        assert_eq!(
            run.backend.calls()[1],
            Call::PublishUsername("ada".to_owned(), findable),
            "{value}"
        );
    }
}

#[test]
fn done_with_no_choice_of_the_form_is_refused_and_publishes_nothing() {
    let typed = [("display-name", "Ada"), ("username", "ada")];
    for choice in [None, Some(""), Some("everyone"), Some("By-Name")] {
        let mut run = Run::at(names(None, None), opened(Tier::PasswordOnly));
        let mut values = typed.to_vec();
        values.extend(choice.map(|choice| ("findable", choice)));
        assert!(run.submit(Control::NamesDone, &values));
        assert_eq!(run.backend.calls(), [], "{choice:?}");
        assert_eq!(run.stage(), names(None, None), "{choice:?}");
    }
}

/// The node has no room for one more account under the typed name.
const TAKEN: NamesFault = NamesFault::Username(UsernameFault::Node(NodeFault::KeyFull));

#[test]
fn done_comes_back_to_the_form_with_the_fault_and_what_was_typed() {
    let mut run = Run::with(
        names(None, None),
        opened(Tier::PasswordOnly),
        script(|script| script.username = Err(TAKEN)),
    );
    assert!(run.submit(
        Control::NamesDone,
        &[
            ("display-name", "Ada"),
            ("username", "ada"),
            ("findable", "full-username"),
        ]
    ));
    assert_eq!(
        run.backend.calls(),
        [
            Call::PublishDisplayName("Ada".to_owned()),
            Call::PublishUsername("ada".to_owned(), Findable::FullUsernameOnly),
        ]
    );
    assert_eq!(
        run.stage(),
        Stage::Names(Names {
            phase: NamesPhase::Editing {
                fault: Some(TAKEN.into()),
                last: Some(entry("Ada", "ada", Findable::FullUsernameOnly)),
            },
            published_name: Some(DisplayName::typed("Ada".to_owned())),
        })
    );
    // The display name is on the node already: a second submit does not send it again.
    run.backend.rewrite(|script| script.username = Ok(()));
    assert!(run.submit(
        Control::NamesDone,
        &[
            ("display-name", "Ada"),
            ("username", "ada2"),
            ("findable", "by-name")
        ]
    ));
    assert_eq!(
        run.backend
            .count(|call| matches!(call, Call::PublishDisplayName(_))),
        1
    );
    let held = own_name("ada2", Findable::ByName);
    assert_eq!(run.stage(), ready_named(held));
}

#[test]
fn open_pigeon_swarm_hands_the_account_to_the_app_and_finishes_the_first_run() {
    let mut run = Run::at(ready(Tier::SystemLogin), opened(Tier::SystemLogin));
    assert!(run.press(Control::ReadyOpen));
    assert_eq!(run.backend.calls(), [Call::OpenApp]);
    assert_eq!(run.stage(), ready_at(Tier::SystemLogin, ReadyPhase::Opened));
    assert!(run.model().is_finished());
}

#[test]
fn open_pigeon_swarm_that_failed_shows_why_and_a_second_press_tries_again() {
    let mut run = Run::at(ready(Tier::SystemLogin), opened(Tier::SystemLogin));
    run.backend
        .rewrite(|script| script.open_app = Err(OpenAppFault::NotOpen));
    assert!(run.press(Control::ReadyOpen));
    assert_eq!(
        run.stage(),
        ready_at(Tier::SystemLogin, ReadyPhase::Failed(OpenAppFault::NotOpen))
    );
    assert!(!run.model().is_finished());
    assert!(run.html().contains(&say(
        strings::ready::open_fault(OpenAppFault::NotOpen).title
    )));
    run.backend.rewrite(|script| script.open_app = Ok(()));
    assert!(run.press(Control::ReadyOpen));
    assert_eq!(run.backend.calls(), [Call::OpenApp, Call::OpenApp]);
    assert!(run.model().is_finished());
}

#[test]
fn open_pigeon_swarm_while_the_account_goes_over_does_nothing() {
    let mut run = Run::at(
        ready_at(Tier::SystemLogin, ReadyPhase::Opening),
        opened(Tier::SystemLogin),
    );
    assert_does_nothing(&mut run, Control::ReadyOpen);
}

// ---- every control, in every state -------------------------------------------------

#[test]
fn every_press_in_every_state_is_stopped_before_the_webview_navigates() {
    let mut presses = 0;
    for (name, stage, session) in super::every_state() {
        for control in Run::at(stage.clone(), session.clone()).shown() {
            let mut run = Run::at(stage.clone(), session.clone());
            assert!(run.press(control), "{name}: {control:?} left the page");
            presses += 1;
        }
    }
    assert!(presses > 100, "{presses}");
}

#[test]
fn a_notice_of_the_protect_step_goes_away_with_the_next_submit() {
    let mut run = Run::at(
        protect(Some(ProtectNotice::NotSent(PasswordRefusal::Mismatch))),
        with_node(),
    );
    assert!(run.submit(
        Control::ProtectContinue,
        &[
            ("password", "long enough words"),
            ("password-repeat", "long enough words")
        ]
    ));
    assert_eq!(run.stage(), gate());
}
