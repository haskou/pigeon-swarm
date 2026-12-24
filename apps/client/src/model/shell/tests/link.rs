// SPDX-License-Identifier: AGPL-3.0-only
//! The open of the account, its retry and the state of the link.

use super::{moved, op, refused, report};
use crate::model::shell::link::can_retry;
use crate::model::shell::{
    Link, Main, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{ChatEvent, LinkState, StartFault};

/// Every fault of the open that stays on screen: a removal locks the app.
const FAULTS: [StartFault; 6] = [
    StartFault::NotOpen,
    StartFault::Unreachable,
    StartFault::Refused,
    StartFault::RegistrationClosed,
    StartFault::Closed,
    StartFault::Unclassified,
];

/// Every state of an open link that stays on screen: a removal locks the app.
const STATES: [LinkState; 4] = [
    LinkState::Connected,
    LinkState::Partly,
    LinkState::Unreachable,
    LinkState::Closed,
];

pub(super) fn started(answer: Result<crate::port::chat::StartReport, StartFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Started(answer))
}

fn open() -> Shell {
    let mut shell = Shell::new();
    moved(&mut shell, started(Ok(report())));
    shell
}

#[test]
fn a_new_shell_is_opening_and_shows_nobody_and_nothing() {
    let shell = Shell::new();
    assert_eq!(shell.link, Link::Opening);
    assert_eq!(shell.me, None);
    assert_eq!(shell.contacts.rows, []);
    assert_eq!(shell.main, Main::Home);
    assert_eq!(shell.unnamed, []);
}

#[test]
fn an_open_account_shows_its_person_and_its_contacts() {
    let mut shell = Shell::new();
    let effect = moved(&mut shell, started(Ok(report())));
    // The message requests are read next.
    assert_eq!(effect, ShellEffect::LoadRequests { op: op(0) });
    assert_eq!(shell.link, Link::Open(LinkState::Connected));
    assert_eq!(shell.me, Some(report().me));
    assert_eq!(shell.contacts.rows, report().contacts.rows);
}

#[test]
fn an_open_that_failed_keeps_its_fault() {
    for fault in FAULTS {
        let mut shell = Shell::new();
        assert_eq!(moved(&mut shell, started(Err(fault))), ShellEffect::None);
        assert_eq!(shell.link, Link::OpenFailed(fault));
        assert_eq!(shell.me, None);
    }
}

#[test]
fn try_again_opens_once_more_when_a_new_open_can_mend_the_fault() {
    for fault in FAULTS {
        let mut shell = Shell::new();
        moved(&mut shell, started(Err(fault)));
        let event = ShellEvent::User(UserEvent::RetryStartPressed);
        if can_retry(fault) {
            assert_eq!(moved(&mut shell, event), ShellEffect::Start);
            assert_eq!(shell.link, Link::Opening);
        } else {
            assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
        }
    }
}

#[test]
fn only_a_fault_of_the_node_or_of_an_unknown_kind_can_be_tried_again() {
    let retried: Vec<StartFault> = FAULTS.into_iter().filter(|f| can_retry(*f)).collect();
    assert_eq!(
        retried,
        [
            StartFault::Unreachable,
            StartFault::Refused,
            StartFault::RegistrationClosed,
            StartFault::Unclassified
        ]
    );
}

#[test]
fn try_again_waits_while_the_account_opens_and_does_nothing_once_it_is_open() {
    let event = ShellEvent::User(UserEvent::RetryStartPressed);
    assert_eq!(refused(&mut Shell::new(), event.clone()), Refusal::Busy);
    assert_eq!(refused(&mut open(), event), Refusal::Unexpected);
}

#[test]
fn a_second_answer_of_the_open_is_refused() {
    let mut shell = open();
    assert_eq!(
        refused(&mut shell, started(Ok(report()))),
        Refusal::Unexpected
    );
    let mut failed = Shell::new();
    moved(&mut failed, started(Err(StartFault::Refused)));
    assert_eq!(
        refused(&mut failed, started(Ok(report()))),
        Refusal::Unexpected
    );
}

#[test]
fn the_inbox_loop_reports_the_link_of_an_open_account() {
    for state in STATES {
        let mut shell = open();
        let effect = moved(&mut shell, ShellEvent::Runtime(ChatEvent::Link(state)));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(shell.link, Link::Open(state));
    }
}

#[test]
fn a_link_report_before_the_open_answered_or_after_it_failed_is_refused() {
    for state in STATES {
        let event = ShellEvent::Runtime(ChatEvent::Link(state));
        assert_eq!(
            refused(&mut Shell::new(), event.clone()),
            Refusal::Unexpected
        );
        let mut failed = Shell::new();
        moved(&mut failed, started(Err(StartFault::Unreachable)));
        assert_eq!(refused(&mut failed, event), Refusal::Unexpected);
    }
}

#[test]
fn home_shows_the_home() {
    let mut shell = open();
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.main, Main::Home);
}
