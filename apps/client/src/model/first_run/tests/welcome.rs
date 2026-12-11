// SPDX-License-Identifier: AGPL-3.0-only
//! The welcome, and "I already have an account".

use super::{NODE, PROFILE_STARTS, flow, flow_with, moved, refused, with_node};
use crate::model::first_run::{
    Effect, Event, ExistingEvent, NodeFor, NodeStep, Refusal, Stage, StartRefusal, Unlock, Welcome,
    WelcomeEvent, strings,
};
use crate::port::first_run::{NodeEntry, ProfileStart, Tier};

/// Every state of the welcome that offers its two buttons.
const AT_REST: [Welcome; 4] = [
    Welcome::Idle,
    Welcome::Refused(StartRefusal::TargetRefused),
    Welcome::Refused(StartRefusal::FolderMissing),
    Welcome::Refused(StartRefusal::Unclassified),
];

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
fn create_after_an_unfinished_setup_goes_on_to_the_node_without_another_look() {
    let mut flow = flow(Stage::Welcome(Welcome::Interrupted));
    let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::CreatePressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep::for_session(flow.session()))
    );
}

#[test]
fn existing_after_an_unfinished_setup_opens_the_two_ways() {
    let mut flow = flow(Stage::Welcome(Welcome::Interrupted));
    let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::ExistingPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::ExistingAccount);
}

#[test]
fn an_unfinished_setup_takes_no_launch_and_no_start_answer() {
    for event in [
        WelcomeEvent::Launched,
        WelcomeEvent::StartChecked(ProfileStart::Fresh),
    ] {
        let mut flow = flow(Stage::Welcome(Welcome::Interrupted));
        assert_eq!(
            refused(&mut flow, Event::Welcome(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn existing_opens_the_two_ways_for_an_account_that_exists() {
    for state in AT_REST {
        let mut flow = flow(Stage::Welcome(state));
        let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::ExistingPressed));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &Stage::ExistingAccount);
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
            entry: NodeEntry::typed(String::new()),
            problem: None,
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
            entry: NodeEntry::typed(NODE.to_owned()),
            problem: None,
            purpose: NodeFor::NewAccount,
        })
    );
}

#[test]
fn a_folder_that_cannot_take_an_account_is_a_typed_refusal_on_the_welcome() {
    let cases = [
        (ProfileStart::TargetRefused, StartRefusal::TargetRefused),
        (ProfileStart::FolderMissing, StartRefusal::FolderMissing),
        (ProfileStart::Unclassified, StartRefusal::Unclassified),
    ];
    for (start, refusal) in cases {
        let mut flow = flow(Stage::Welcome(Welcome::Starting));
        let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::StartChecked(start)));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Refused(refusal)));
    }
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
        Welcome::Refused(StartRefusal::TargetRefused),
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
fn at_the_launch_a_folder_that_cannot_be_used_is_a_typed_refusal_on_the_welcome() {
    let cases = [
        (ProfileStart::TargetRefused, StartRefusal::TargetRefused),
        (ProfileStart::FolderMissing, StartRefusal::FolderMissing),
        (ProfileStart::Unclassified, StartRefusal::Unclassified),
    ];
    for (start, refusal) in cases {
        let mut flow = flow(Stage::Welcome(Welcome::Opening));
        let effect = moved(&mut flow, Event::Welcome(WelcomeEvent::StartChecked(start)));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Refused(refusal)));
    }
}

#[test]
fn back_from_the_existing_account_is_the_welcome() {
    let mut flow = flow(Stage::ExistingAccount);
    let effect = moved(&mut flow, Event::Existing(ExistingEvent::BackPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
}

#[test]
fn linking_a_device_is_not_built_and_names_its_card() {
    let mut flow = flow(Stage::ExistingAccount);
    let refusal = refused(&mut flow, Event::Existing(ExistingEvent::LinkPressed));
    assert_eq!(refusal, Refusal::NotBuilt(strings::LINK_DEVICE.card));
    assert_eq!(strings::LINK_DEVICE.card.id(), "PS-053");
}

#[test]
fn restoring_from_a_seed_is_not_built_and_names_its_card() {
    let mut flow = flow(Stage::ExistingAccount);
    let refusal = refused(&mut flow, Event::Existing(ExistingEvent::RestorePressed));
    assert_eq!(refusal, Refusal::NotBuilt(strings::RESTORE_FROM_SEED.card));
    assert_eq!(strings::RESTORE_FROM_SEED.card.id(), "PS-1819");
}
