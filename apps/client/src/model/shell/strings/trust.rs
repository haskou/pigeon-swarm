// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the trust in a contact, as keys: the card of a contact just
//! added ("Who is this, with the number"), the details of a contact, and the
//! comparison of the safety number.
//!
//! A contact can be anyone, so these texts name the contact or say "them"; none
//! uses a gendered pronoun.

use super::{CLOSED, Line, PersonNotice};
use crate::model::first_run::strings::Tone;
use crate::port::chat::{NumberFault, Trust};
use crate::text::shell::notice;
use crate::text::shell::trust as keys;
use crate::text::{Key, NoArgs};

/// The look of a trust chip: good, or to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipTone {
    /// The keys were compared.
    Ok,
    /// Not compared, or changed.
    Warn,
}

/// The chip of a trust in a header or on a card: what the account library
/// stores, word for word.
#[must_use]
pub const fn chip(trust: Trust) -> (ChipTone, Key<NoArgs>) {
    match trust {
        Trust::Verified => (ChipTone::Ok, keys::CHIP_VERIFIED),
        Trust::NotVerified => (ChipTone::Warn, keys::CHIP_NOT_VERIFIED),
        Trust::KeysChangedVerified | Trust::KeysChangedNotVerified => {
            (ChipTone::Warn, keys::CHIP_KEYS_CHANGED)
        }
    }
}

/// The verdict chip of the details. The design dates a verified contact; the
/// account library keeps no date, so it says "Verified by you" (not in the
/// design).
#[must_use]
pub const fn verdict(trust: Trust) -> (ChipTone, Key<NoArgs>) {
    match trust {
        Trust::Verified => (ChipTone::Ok, keys::VERDICT_VERIFIED),
        Trust::NotVerified => (ChipTone::Warn, keys::VERDICT_NOT_VERIFIED),
        Trust::KeysChangedVerified | Trust::KeysChangedNotVerified => {
            (ChipTone::Warn, keys::CHIP_KEYS_CHANGED)
        }
    }
}

/// The note of a contact whose keys changed: sending is paused for a
/// verified one, a warning for one that was not verified. `None` for keys
/// that did not change. Not in the design: no pronoun.
#[must_use]
pub const fn keys_changed(trust: Trust) -> Option<PersonNotice> {
    let title = Line::Named(keys::KEYS_CHANGED_TITLE);
    match trust {
        Trust::KeysChangedVerified => Some(PersonNotice::new(
            Tone::Danger,
            title,
            Line::Named(keys::KEYS_CHANGED_VERIFIED_TEXT),
        )),
        Trust::KeysChangedNotVerified => Some(PersonNotice::new(
            Tone::Warn,
            title,
            Line::Named(keys::KEYS_CHANGED_NOT_VERIFIED_TEXT),
        )),
        Trust::Verified | Trust::NotVerified => None,
    }
}

/// The hold bar of a paused conversation (`Chat / keys changed`): the
/// sentence of the design, without the step the details add. Not in the
/// design: no pronoun.
pub const HOLD_BAR: PersonNotice = PersonNotice::new(
    Tone::Danger,
    Line::Named(keys::KEYS_CHANGED_TITLE),
    Line::Named(keys::HOLD_BAR_TEXT),
);

/// The row of the details that compares the number: its title and the line
/// under it. The design dates a verified contact; no date is kept.
#[must_use]
pub const fn compare_row(trust: Trust) -> (Line, Option<Key<NoArgs>>) {
    match trust {
        Trust::NotVerified | Trust::KeysChangedNotVerified => (
            Line::Named(keys::COMPARE_ROW_VERIFY),
            Some(keys::COMPARE_ROW_VERIFY_LINE),
        ),
        Trust::Verified => (
            Line::Plain(keys::COMPARE_ROW_SAFETY_NUMBER),
            Some(keys::COMPARE_ROW_COMPARED_LINE),
        ),
        Trust::KeysChangedVerified => (Line::Plain(keys::COMPARE_ROW_AGAIN), None),
    }
}

/// The words of a refused comparison, or of a number that could not be
/// computed: the sheet "compare numbers", and two texts not in the design.
#[must_use]
pub const fn number_fault(fault: NumberFault) -> PersonNotice {
    match fault {
        NumberFault::Mismatch => PersonNotice::new(
            Tone::Danger,
            Line::Named(keys::MISMATCH_TITLE),
            Line::Named(keys::MISMATCH_TEXT),
        ),
        NumberFault::NotAContact => PersonNotice::new(
            Tone::Warn,
            Line::Named(keys::NOT_A_CONTACT_TITLE),
            // Not in the design: no pronoun.
            Line::Named(keys::NOT_A_CONTACT_TEXT),
        ),
        NumberFault::Retry => PersonNotice::new(
            Tone::Warn,
            Line::Plain(keys::RETRY_TITLE),
            Line::Plain(keys::RETRY_TEXT),
        ),
        NumberFault::NotChanged => PersonNotice::new(
            Tone::Info,
            Line::Plain(keys::NOT_CHANGED_TITLE),
            Line::Named(keys::NOT_CHANGED_TEXT),
        ),
        NumberFault::Closed => PersonNotice::plain(CLOSED),
        NumberFault::Unclassified => PersonNotice::new(
            Tone::Warn,
            Line::Plain(keys::NUMBER_UNCLASSIFIED_TITLE),
            Line::Plain(notice::TRY_AGAIN_TEXT),
        ),
    }
}
