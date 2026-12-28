// SPDX-License-Identifier: AGPL-3.0-only
//! The own contact card: the text the person copies and sends to someone,
//! who pastes it to add them, and the QR code of the same text.
//!
//! The client writes no card to the pasteboard: the Copy button of a node ID is
//! its only write there ([`crate::port::public_copy`]). The card is shown as
//! text the person selects and copies with the Edit menu; the page hears the
//! copy and says it was copied.

use super::{Qr, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{CardFault, CardText};

/// The own contact card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnCard {
    /// Not asked for yet.
    Idle,
    /// The account library makes it: it asks the node once.
    Loading,
    /// The card, its QR code, and whether the person copied it.
    Shown {
        /// The card as text.
        text: CardText,
        /// The QR code of `text`.
        qr: Qr,
        /// The person copied it.
        copied: bool,
    },
    /// It could not be made.
    Failed(CardFault),
}

/// The answer of `own_card`.
pub(super) fn loaded(shell: &Shell, answer: Result<CardText, CardFault>) -> Step {
    if shell.card != OwnCard::Loading {
        return Err(Refusal::Unexpected);
    }
    let card = match answer {
        Ok(text) => OwnCard::Shown {
            qr: Qr::of(text.as_text()),
            text,
            copied: false,
        },
        Err(fault) => OwnCard::Failed(fault),
    };
    Ok((
        Shell {
            card,
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// The page heard a copy of the card.
pub(super) fn copied(shell: &Shell) -> Step {
    let OwnCard::Shown { text, qr, .. } = &shell.card else {
        return Err(Refusal::Unexpected);
    };
    let card = OwnCard::Shown {
        text: text.clone(),
        qr: qr.clone(),
        copied: true,
    };
    Ok((
        Shell {
            card,
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// "Try again" after the card could not be made.
pub(super) fn retry(shell: &Shell) -> Step {
    match shell.card {
        OwnCard::Failed(_) => Ok((
            Shell {
                card: OwnCard::Loading,
                ..shell.clone()
            },
            ShellEffect::LoadCard,
        )),
        OwnCard::Loading => Err(Refusal::Busy),
        OwnCard::Idle | OwnCard::Shown { .. } => Err(Refusal::Unexpected),
    }
}
