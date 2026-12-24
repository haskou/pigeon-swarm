// SPDX-License-Identifier: AGPL-3.0-only
//! The own contact card: made once, copied, made again after a fault.

use super::{moved, refused};
use crate::model::shell::{
    OwnCard, PortAnswer, Qr, Refusal, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{CardFault, CardText};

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
