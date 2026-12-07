// SPDX-License-Identifier: AGPL-3.0-only
//! The card a part that is not built yet belongs to.
//!
//! The rule of the client: every control that is not built shows a
//! [`TodoMarker`](crate::components::marker::TodoMarker) with the id of the
//! card that builds it, and the code beside it has `// TODO(PS-NNNN): <what>`
//! with the same id. A control under a marker does nothing when used. A part
//! that protects the person is never a marker: it is built, or the flow that
//! needs it refuses.
//!
//! A [`CardRef`] is made only by [`todo_card!`](crate::todo_card), which checks
//! the text when the crate is compiled. This module is plain Rust, so a model
//! type can name a card in a refusal.

// TODO(PS-1812): a compile-fail case for `todo_card!("later")`; it needs the
// `trybuild` dev dependency, which the client does not have.

/// The id of a board card, `PS-` and digits, checked at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardRef {
    /// The id as written on the board.
    id: &'static str,
}

impl CardRef {
    /// The constructor behind [`todo_card!`](crate::todo_card). Call the macro,
    /// which runs this in a `const` block, so a wrong id stops the build.
    ///
    /// # Panics
    /// When `id` is not `PS-` followed by digits.
    #[doc(hidden)]
    #[must_use]
    pub const fn from_checked_literal(id: &'static str) -> Self {
        assert!(
            is_card_id(id),
            "a card id is `PS-` followed by digits, for example \"PS-123\""
        );
        Self { id }
    }

    /// The id, for example `PS-123`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        self.id
    }
}

/// `true` for `PS-` followed by one digit or more, and nothing else.
const fn is_card_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 4 || bytes[0] != b'P' || bytes[1] != b'S' || bytes[2] != b'-' {
        return false;
    }
    let mut index = 3;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            return false;
        }
        index += 1;
    }
    true
}

/// The [`CardRef`] of a card id written as a literal: `todo_card!("PS-123")`.
///
/// The id is checked in a `const` block: anything but `PS-` and digits does not
/// compile.
#[macro_export]
macro_rules! todo_card {
    ($id:literal) => {
        const { $crate::card::CardRef::from_checked_literal($id) }
    };
}

#[cfg(test)]
mod tests;
