// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the trust in a contact, as keys: the card of a contact just
//! added ("Who is this, with the number"), the details of a contact, and the
//! comparison of the safety number.
//!
//! A contact can be anyone, so these texts say "this person" and use no gendered
//! pronoun. No text here holds a name: a name can read as a sentence of the app.

use super::CLOSED;
use crate::model::first_run::strings::Notice;
use crate::port::chat::{NumberFault, Trust};
use crate::text::look::ChipTone;
use crate::text::shell::notice;
use crate::text::shell::trust as keys;
use crate::text::{Key, NoArgs};

/// The chip of a trust in a header or on a card: what the account library
/// stores, word for word.
#[must_use]
pub const fn chip(trust: Trust) -> (ChipTone, Key<NoArgs>) {
    match trust {
        Trust::Verified => (ChipTone::Good, keys::CHIP_VERIFIED),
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
        Trust::Verified => (ChipTone::Good, keys::VERDICT_VERIFIED),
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
pub const fn keys_changed(trust: Trust) -> Option<Notice> {
    let title = keys::KEYS_CHANGED_TITLE;
    match trust {
        Trust::KeysChangedVerified => Some(Notice::danger(title, keys::KEYS_CHANGED_VERIFIED_TEXT)),
        Trust::KeysChangedNotVerified => {
            Some(Notice::warn(title, keys::KEYS_CHANGED_NOT_VERIFIED_TEXT))
        }
        Trust::Verified | Trust::NotVerified => None,
    }
}

/// The note of [`keys_changed`] for a contact that was not verified, in a chat
/// with a message that says that a new one cannot wait here: it does not say that
/// the person can still write.
pub const KEYS_CHANGED_CANNOT_WAIT: Notice = Notice::warn(
    keys::KEYS_CHANGED_TITLE,
    keys::KEYS_CHANGED_CANNOT_WAIT_TEXT,
);

/// The hold bar of a paused conversation (`Chat / keys changed`): the
/// sentence of the design, without the step the details add. Not in the
/// design: no pronoun.
pub const HOLD_BAR: Notice = Notice::danger(keys::KEYS_CHANGED_TITLE, keys::HOLD_BAR_TEXT);

/// The row of the details that compares the number: its title and the line
/// under it. The design dates a verified contact; no date is kept.
#[must_use]
pub const fn compare_row(trust: Trust) -> (Key<NoArgs>, Option<Key<NoArgs>>) {
    match trust {
        Trust::NotVerified | Trust::KeysChangedNotVerified => (
            keys::COMPARE_ROW_VERIFY,
            Some(keys::COMPARE_ROW_VERIFY_LINE),
        ),
        Trust::Verified => (
            keys::COMPARE_ROW_SAFETY_NUMBER,
            Some(keys::COMPARE_ROW_COMPARED_LINE),
        ),
        Trust::KeysChangedVerified => (keys::COMPARE_ROW_AGAIN, None),
    }
}

/// The words of a refused comparison, or of a number that could not be
/// computed: the sheet "compare numbers", and two texts not in the design.
#[must_use]
pub const fn number_fault(fault: NumberFault) -> Notice {
    match fault {
        NumberFault::Mismatch => Notice::danger(keys::MISMATCH_TITLE, keys::MISMATCH_TEXT),
        NumberFault::NotAContact => {
            Notice::warn(keys::NOT_A_CONTACT_TITLE, keys::NOT_A_CONTACT_TEXT)
        }
        NumberFault::Retry => Notice::warn(keys::RETRY_TITLE, keys::RETRY_TEXT),
        NumberFault::NotChanged => Notice::info(keys::NOT_CHANGED_TITLE, keys::NOT_CHANGED_TEXT),
        NumberFault::Closed => CLOSED,
        NumberFault::Unclassified => {
            Notice::warn(keys::NUMBER_UNCLASSIFIED_TITLE, notice::TRY_AGAIN_TEXT)
        }
    }
}
