// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome, and "I already have an account".

use super::{NODE, PROFILE_STARTS, flow, flow_with, moved, node_form, refused, with_node};
use crate::model::first_run::{
    Effect, Event, Existing, ExistingEvent, FirstRun, FolderPage, NodeEvent, NodeFor, NodeStep,
    Refusal, SeedGate, SeedGateEvent, Stage, Unlock, Welcome, WelcomeEvent, strings,
};
use crate::port::first_run::{ProfileStart, Tier};

/// Every state of the welcome that offers its two buttons.
const AT_REST: [Welcome; 3] = [Welcome::Idle, Welcome::TargetRefused, Welcome::Interrupted];

#[test]
fn the_flow_starts_at_the_welcome_with_an_empty_session() {
    let flow = crate::model::first_run::FirstRun::new();
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
    assert_eq!(flow.session(), &crate::model::first_run::Session::new());
    assert_eq!(flow, crate::model::first_run::FirstRun::default());
}

#[test]
fn create_asks_what_the_folder_holds() {
    for state in AT_REST {
        let mut flow = flow(Stage::Welcome(state));
        let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::CreatePressed));
        assert_eq!(effect, Effect::CheckStart);
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Starting));
    }
}

#[test]
fn existing_opens_the_two_ways_for_an_account_that_exists() {
    for state in AT_REST {
        let mut flow = flow(Stage::Welcome(state));
        let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::ExistingPressed));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &Stage::ExistingAccount(Existing::Choosing));
    }
}

#[test]
fn a_second_press_waits_while_the_folder_is_checked() {
    for press in [WelcomeEvent::CreatePressed, WelcomeEvent::ExistingPressed] {
        let mut flow = flow(Stage::Welcome(Welcome::Starting));
        assert_eq!(refused(&mut flow, Event::Welcome(press)), Refusal::Busy);
    }
}

#[test]
fn a_fresh_folder_leads_to_the_node_step_with_an_empty_field() {
    let mut flow = flow(Stage::Welcome(Welcome::Starting));
    let effect = moved(
        &mut flow,
        Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh)),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form("", None),
            purpose: NodeFor::NewAccount,
        })
    );
}

#[test]
fn the_node_step_starts_from_the_node_of_the_session() {
    let mut flow = flow_with(Stage::Welcome(Welcome::Starting), with_node());
    moved(
        &mut flow,
        Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh)),
    );
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form(NODE, None),
            purpose: NodeFor::NewAccount,
        })
    );
}

#[test]
fn a_system_that_makes_no_account_is_told_on_the_welcome() {
    for waiting in [Welcome::Opening, Welcome::Starting] {
        let mut flow = flow(Stage::Welcome(waiting));
        let answer = WelcomeEvent::StartChecked(ProfileStart::TargetRefused);
        assert_eq!(moved(&mut flow, Event::Welcome(answer)), Effect::None);
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::TargetRefused));
    }
}

/// Checks that "Create a new account" asks what the folder holds and that a
/// folder with the leftover of a stopped creation, which takes a new account,
/// goes on to the node.
#[track_caller]
fn assert_create_reads_the_folder_and_asks_no_password(flow: &mut FirstRun) {
    let press = Event::Welcome(WelcomeEvent::CreatePressed);
    assert_eq!(moved(flow, press), Effect::CheckStart);
    let fresh = Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh));
    assert_eq!(moved(flow, fresh), Effect::None);
    assert!(matches!(flow.stage(), Stage::Node(_)), "{:?}", flow.stage());
}

#[test]
fn what_a_stopped_creation_left_is_no_account_also_after_back_and_after_a_stopped_setup() {
    let mut flow = FirstRun::new();
    let launched = Event::Welcome(WelcomeEvent::Launched);
    assert_eq!(moved(&mut flow, launched), Effect::CheckStart);
    let fresh = Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh));
    moved(&mut flow, fresh);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
    assert_create_reads_the_folder_and_asks_no_password(&mut flow);
    moved(&mut flow, Event::Node(NodeEvent::BackPressed));
    assert_create_reads_the_folder_and_asks_no_password(&mut flow);

    let asked = SeedGate::CancelAsked { fault: None };
    let mut stopped = flow_with(Stage::SeedGate(asked), with_node());
    moved(&mut stopped, Event::SeedGate(SeedGateEvent::StopSetup));
    assert_create_reads_the_folder_and_asks_no_password(&mut stopped);
}

#[test]
fn a_new_account_after_an_account_that_was_not_there_reads_the_folder_too() {
    // The folder may hold more by now than the leftover that was named.
    let mut flow = flow(Stage::Welcome(Welcome::Interrupted));
    let press = Event::Welcome(WelcomeEvent::CreatePressed);
    assert_eq!(moved(&mut flow, press), Effect::CheckStart);
    let exists = ProfileStart::ProfileExists { tier: None };
    moved(
        &mut flow,
        Event::Welcome(WelcomeEvent::StartChecked(exists)),
    );
    assert_eq!(flow.stage(), &Stage::Unlock(Unlock::fresh(None)));
}

#[test]
fn an_answer_of_the_start_check_nobody_waits_for_is_refused() {
    for state in AT_REST {
        for start in PROFILE_STARTS {
            let mut flow = flow(Stage::Welcome(state));
            assert_eq!(
                refused(&mut flow, Event::Welcome(WelcomeEvent::StartChecked(start))),
                Refusal::Unexpected
            );
        }
    }
}

#[test]
fn the_launch_looks_at_the_folder_once_and_waits_for_the_answer() {
    let mut flow = flow(Stage::Welcome(Welcome::Idle));
    let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::Launched));
    assert_eq!(effect, Effect::CheckStart);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Opening));
    for press in [
        WelcomeEvent::Launched,
        WelcomeEvent::CreatePressed,
        WelcomeEvent::ExistingPressed,
    ] {
        assert_eq!(refused(&mut flow, Event::Welcome(press)), Refusal::Busy);
    }
}

#[test]
fn a_second_launch_is_refused_once_the_welcome_moved_on() {
    let states = [
        Welcome::Starting,
        Welcome::TargetRefused,
        Welcome::Interrupted,
        Welcome::Folder(FolderPage::NotRead),
    ];
    for state in states {
        let mut flow = flow(Stage::Welcome(state));
        assert_eq!(
            refused(&mut flow, Event::Welcome(WelcomeEvent::Launched)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn at_the_launch_a_fresh_folder_stays_on_the_welcome() {
    let mut flow = flow(Stage::Welcome(Welcome::Opening));
    let effect = moved(
        &mut flow,
        Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh)),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
}

#[test]
fn a_folder_that_holds_an_account_opens_on_its_unlock_gate_at_the_launch_and_on_create() {
    for tier in [None, Some(Tier::SystemLogin), Some(Tier::PasswordOnly)] {
        for waiting in [Welcome::Opening, Welcome::Starting] {
            let mut flow = flow(Stage::Welcome(waiting));
            let effect = moved(
                &mut flow,
                Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::ProfileExists {
                    tier,
                })),
            );
            assert_eq!(effect, Effect::None);
            assert_eq!(flow.stage(), &Stage::Unlock(Unlock::fresh(tier)));
        }
    }
}

#[test]
fn back_from_the_existing_account_is_the_welcome() {
    let mut flow = flow(Stage::ExistingAccount(Existing::Choosing));
    let effect = moved(&mut flow, Event::Existing(ExistingEvent::BackPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
}

#[test]
fn linking_a_device_is_not_built() {
    let mut flow = flow(Stage::ExistingAccount(Existing::Choosing));
    let refusal = refused(&mut flow, Event::Existing(ExistingEvent::LinkPressed));
    assert_eq!(refusal, Refusal::NotBuilt(strings::LINK_DEVICE));
}
