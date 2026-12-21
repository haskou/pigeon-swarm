// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the language page: the line after a choice, and the notice of a
//! choice that was not kept.

use crate::model::first_run::strings::Notice;
use crate::text::shell::language;
use crate::text::{Key, Language, NoArgs};

/// The notice of a choice that could not be written: the app kept its language.
pub const NOT_CHANGED: Notice = Notice::danger(language::FAILED_TITLE, language::FAILED_TEXT);

/// The line that says `chosen` was saved. Each language is named in its own
/// language, so the line holds the name of the language that was chosen.
#[must_use]
pub fn saved(chosen: Language) -> Key<NoArgs> {
    if chosen == Language::SPANISH {
        language::SAVED_SPANISH
    } else {
        language::SAVED_ENGLISH
    }
}
