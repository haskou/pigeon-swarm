// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the change of the password that depend on a state.
//!
//! A refused try uses the sentences of the unlock and of the protect step. Only
//! a cause that none of them names gets the sentence that says nothing but that
//! this try changed nothing: it does not say which password opens the account,
//! because an earlier change may be in doubt.

use crate::model::first_run::ProtectNotice;
use crate::model::first_run::strings::protect::{self, Placed};
use crate::model::first_run::strings::{Notice, unlock};
use crate::model::shell::{ChangeState, NotDone, PasswordField};
use crate::port::first_run::{CharacterPlace, ProtectRefusal, UnlockFault};
use crate::text::arguments::Memory;
use crate::text::common::words as common;
use crate::text::first_run::unlock as unlock_key;
use crate::text::password::{busy, end, form};
use crate::text::shell::notice;
use crate::text::{Key, NoArgs};

/// The change is not confirmed: which password to try first. The one text of the
/// page, of the notice over the chats and of the unlock screen.
pub const UNSURE: Notice = Notice::warn(end::UNSURE_TITLE, end::UNSURE_TEXT);

/// The account is closed, over [`UNSURE`].
pub const CLOSED: Notice = Notice::danger(notice::CLOSED_TITLE, notice::START_AGAIN_TEXT);

/// Nothing was changed, for a cause with no words of its own.
const NOT_CHANGED: Notice = Notice::warn(end::NOT_CHANGED_TITLE, end::NOT_CHANGED_TEXT);

/// What the form says of a try that changed nothing, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// A sentence under this field.
    Under(PasswordField, Key<NoArgs>),
    /// The sentence under the new password that names the place of a character.
    Character(CharacterPlace),
    /// A notice over the fields.
    Notice(Notice),
    /// The notice of a short memory, with the two amounts.
    Memory(Memory),
}

/// The words of `why`.
#[must_use]
pub const fn not_done(why: NotDone) -> Said {
    match why {
        NotDone::Mismatch => placed(protect::notice(ProtectNotice::Mismatch)),
        NotDone::EdgeSpace => placed(protect::notice(ProtectNotice::EdgeSpace)),
        NotDone::Breaks(rule) => placed(protect::notice(ProtectNotice::Breaks(rule))),
        NotDone::Current(fault) => current(fault),
        NotDone::New(refusal) => new_password(refusal),
        NotDone::Other => Said::Notice(NOT_CHANGED),
    }
}

/// The words of the protect step at the fields of this form.
const fn placed(words: Placed) -> Said {
    match words {
        Placed::Note(notice) => Said::Notice(notice),
        Placed::PasswordHelp(help) => Said::Under(PasswordField::New, help),
        Placed::RepeatHelp(help) => Said::Under(PasswordField::Repeat, help),
        Placed::CharacterHelp(place) => Said::Character(place),
        Placed::MemoryShort(memory) => Said::Memory(memory),
    }
}

/// The words of the unlock for a current password that opened nothing.
const fn current(fault: UnlockFault) -> Said {
    let notice = match fault {
        UnlockFault::WrongPasswordOrFactor => {
            return Said::Under(PasswordField::Current, unlock_key::WRONG_PASSWORD);
        }
        UnlockFault::MemoryShort { needed, available } => {
            return Said::Memory(unlock::memory(needed, available));
        }
        UnlockFault::AllocFailed => unlock::ALLOC_FAILED,
        UnlockFault::KeyStoreTemporary => unlock::TEMPORARY,
        UnlockFault::AnotherKeyStore => unlock::ANOTHER_STORE,
        UnlockFault::KeyStoreAdapterFault => unlock::ADAPTER_FAULT,
        UnlockFault::KeyOfAnotherBuild => unlock::ANOTHER_BUILD,
        UnlockFault::KeyLost => unlock::LOST,
        // The unlock says these of a folder that it could not open. The account
        // is open here.
        UnlockFault::OpenElsewhere
        | UnlockFault::TargetRefused
        | UnlockFault::IncompleteCreation
        | UnlockFault::Damaged
        | UnlockFault::Stopped(_)
        | UnlockFault::Busy
        | UnlockFault::Unclassified => NOT_CHANGED,
    };
    Said::Notice(notice)
}

/// The words of the protect step for a new password that the library refused.
const fn new_password(refusal: ProtectRefusal) -> Said {
    match refusal {
        ProtectRefusal::PasswordTooShort
        | ProtectRefusal::PasswordCharacter(_)
        | ProtectRefusal::PasswordRefused => {
            placed(protect::notice(ProtectNotice::Refused(refusal)))
        }
        // Causes of a creation: no change of a password gives them.
        ProtectRefusal::ProfileExists
        | ProtectRefusal::ProfileOpenElsewhere
        | ProtectRefusal::TargetRefused
        | ProtectRefusal::KeyStoreTemporary
        | ProtectRefusal::KeyStoreLost
        | ProtectRefusal::MemoryShort { .. }
        | ProtectRefusal::AllocFailed
        | ProtectRefusal::Unclassified => Said::Notice(NOT_CHANGED),
    }
}

/// The word of the main button after a try that said `why`.
#[must_use]
pub fn again(why: Option<NotDone>) -> Key<NoArgs> {
    match why.map(|why| (why, not_done(why))) {
        Some((_, Said::Memory(_))) => unlock_key::RETRY,
        Some((NotDone::Current(_) | NotDone::New(_) | NotDone::Other, Said::Notice(_))) => {
            common::TRY_AGAIN
        }
        Some((_, Said::Notice(_) | Said::Under(..) | Said::Character(_))) | None => form::TITLE,
    }
}

/// What the card about the password says of a change nobody read the end of, or
/// that runs.
#[must_use]
pub const fn card(state: &ChangeState) -> Option<Key<NoArgs>> {
    match state {
        ChangeState::Form { last: None, .. } => None,
        ChangeState::Form { last: Some(_), .. } => Some(end::NOT_CHANGED_TITLE),
        ChangeState::Working { .. } => Some(busy::CARD),
        ChangeState::Done => Some(end::DONE_TITLE),
        ChangeState::Unsure { .. } => Some(end::UNSURE_TITLE),
    }
}
