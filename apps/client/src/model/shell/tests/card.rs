// SPDX-License-Identifier: AGPL-3.0-only
//! The own contact card: made once, copied, made again after a fault.

use super::conversation::listed;
use super::link::started;
use super::{moved, refused, report, user};
use crate::model::shell::{
    Link, OwnCard, Page, PortAnswer, Qr, Refusal, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{CardFault, CardText};
use crate::port::doubles::chat::request_list;
use crate::port::profile::ProfileFault;

fn card(text: &str) -> CardText {
    CardText::new(text.to_owned())
}

fn loading() -> Shell {
    Shell {
        card: OwnCard::Loading,
        ..Shell::new()
    }
}

fn loaded(answer: Result<CardText, CardFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::CardLoaded(answer))
}

#[test]
fn the_card_made_is_shown_not_copied() {
    let mut shell = loading();
    assert_eq!(
        moved(&mut shell, loaded(Ok(card("02ab")))),
        ShellEffect::None
    );
    assert_eq!(
        shell.card,
        OwnCard::Shown {
            text: card("02ab"),
            qr: Qr::of("02ab"),
            copied: false
        }
    );
}

#[test]
fn a_card_that_could_not_be_made_keeps_its_fault() {
    for fault in [
        CardFault::NotOpen,
        CardFault::Unreachable,
        CardFault::KeysNotConfirmed,
        CardFault::Refused,
        CardFault::Closed,
        CardFault::Unclassified,
    ] {
        let mut shell = loading();
        moved(&mut shell, loaded(Err(fault)));
        assert_eq!(shell.card, OwnCard::Failed(fault));
    }
}

#[test]
fn a_card_nobody_asked_for_is_refused() {
    let mut shell = Shell::new();
    assert_eq!(
        refused(&mut shell, loaded(Ok(card("02")))),
        Refusal::Unexpected
    );
}

#[test]
fn a_copy_of_the_card_says_it_was_copied() {
    let mut shell = loading();
    moved(&mut shell, loaded(Ok(card("02ab"))));
    let copied = ShellEvent::User(UserEvent::CardCopied);
    assert_eq!(moved(&mut shell, copied.clone()), ShellEffect::None);
    assert_eq!(
        shell.card,
        OwnCard::Shown {
            text: card("02ab"),
            qr: Qr::of("02ab"),
            copied: true
        }
    );
    let mut shell = loading();
    assert_eq!(refused(&mut shell, copied), Refusal::Unexpected);
}

#[test]
fn try_again_makes_the_card_once_more_after_a_fault_only() {
    let retry = ShellEvent::User(UserEvent::RetryCardPressed);
    let mut shell = loading();
    moved(&mut shell, loaded(Err(CardFault::Unreachable)));
    assert_eq!(moved(&mut shell, retry.clone()), ShellEffect::LoadCard);
    assert_eq!(shell.card, OwnCard::Loading);
    assert_eq!(refused(&mut shell, retry.clone()), Refusal::Busy);
    let mut shell = Shell::new();
    assert_eq!(refused(&mut shell, retry), Refusal::Unexpected);
}

/// The shell with the card at `card`, after the Account page of the settings was
/// opened and the profile, which it asks for first, was read; and what it asks
/// for next.
fn on_the_account_page(card: OwnCard) -> (Shell, ShellEffect) {
    let mut shell = Shell { card, ..listed() };
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    let ShellEffect::LoadProfile { op } = effect else {
        panic!("no read of the profile in {effect:?}");
    };
    let answer = Err(ProfileFault::Store);
    let next = moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ProfileLoaded { op, answer }),
    );
    (shell, next)
}

#[test]
fn the_account_page_makes_the_card_that_was_not_made_or_failed() {
    for card in [OwnCard::Idle, OwnCard::Failed(CardFault::Unreachable)] {
        let (shell, effect) = on_the_account_page(card);
        assert_eq!(effect, ShellEffect::LoadCard);
        assert_eq!(shell.card, OwnCard::Loading);
    }
}

#[test]
fn the_account_page_never_makes_the_card_twice() {
    for card in [OwnCard::Loading, shown(false)] {
        let (shell, effect) = on_the_account_page(card.clone());
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(shell.card, card);
    }
}

#[test]
fn a_card_that_fails_on_the_account_page_waits_for_try_again() {
    let (mut shell, _) = on_the_account_page(OwnCard::Idle);
    let failed = loaded(Err(CardFault::Unreachable));
    assert_eq!(moved(&mut shell, failed), ShellEffect::None);
    assert_eq!(shell.card, OwnCard::Failed(CardFault::Unreachable));
}

/// A card, `copied` or not.
fn shown(copied: bool) -> OwnCard {
    OwnCard::Shown {
        text: card("02ab"),
        qr: Qr::of("02ab"),
        copied,
    }
}

#[test]
fn the_account_page_opens_with_no_copy_said() {
    let (shell, effect) = on_the_account_page(shown(true));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.card, shown(false));
}

#[test]
fn the_add_flow_opens_with_no_copy_said() {
    let mut shell = Shell {
        card: shown(true),
        ..listed()
    };
    let effect = moved(&mut shell, user(UserEvent::AddPressed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.card, shown(false));
}

#[test]
fn the_account_page_waits_for_the_open_of_the_account_and_makes_the_card_once() {
    let mut shell = Shell::new();
    assert_eq!(shell.link, Link::Opening);
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let account = user(UserEvent::SettingsPagePressed(Page::Account));
    let ShellEffect::LoadProfile { op } = moved(&mut shell, account) else {
        panic!("no read of the profile");
    };
    let profile = ShellEvent::Port(PortAnswer::ProfileLoaded {
        op,
        answer: Err(ProfileFault::Closed),
    });
    assert_eq!(moved(&mut shell, profile), ShellEffect::None);
    assert_eq!(shell.card, OwnCard::Idle);

    // The open reads the requests first; the card is due after them.
    moved(&mut shell, started(Ok(report())));
    let op = shell.requests.loading.expect("the requests are read");
    let requests = ShellEvent::Port(PortAnswer::RequestsLoaded {
        op,
        answer: Ok(request_list(vec![])),
    });
    assert_eq!(moved(&mut shell, requests), ShellEffect::LoadCard);
    assert_eq!(shell.card, OwnCard::Loading);
    let made = loaded(Ok(card("02ab")));
    assert_eq!(moved(&mut shell, made), ShellEffect::None);
    assert_eq!(shell.card, shown(false));
}
