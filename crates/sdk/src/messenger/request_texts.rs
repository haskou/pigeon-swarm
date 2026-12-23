// SPDX-License-Identifier: AGPL-3.0-only
//! The texts of one message request, as the user reads them before the decision (ADR 0021
//! section 2.7, ADR 0028 section 2.10): all of them in one bounded answer, oldest first, and
//! whether one was not kept. They come from an unconfirmed sender. The device that sent a text is
//! not part of the answer: nobody but the sender said which one it is.

use pigeon_store::message_requests::{RequestText, RequestTexts};
use zeroize::Zeroizing;

/// One text of a message request: the local time it was opened at and its bytes. The sender is
/// unconfirmed. No `Debug`, `Display`, `Clone` or `Serialize`: it holds message content.
pub struct MessageRequestText {
    time_ms: u64,
    text: Zeroizing<Vec<u8>>,
}

impl MessageRequestText {
    /// The local time the text was opened at, in milliseconds since 1970: the clock of this
    /// device, never the time the sender claims.
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The text: strict UTF-8, never empty, chosen by a stranger.
    #[must_use]
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// The text, wiped when the buffer drops.
    #[must_use]
    pub fn into_text(self) -> Zeroizing<Vec<u8>> {
        self.text
    }

    /// The text of a stored one, without the device that sent it.
    fn of(stored: RequestText) -> Self {
        Self {
            time_ms: stored.time_ms(),
            text: stored.into_text(),
        }
    }
}

/// The texts of one message request, oldest first: at most 61 texts and 64 KiB, so there are no
/// pages. No `Debug`, `Display`, `Clone` or `Serialize`: it holds message content.
pub struct MessageRequestTexts {
    texts: Vec<MessageRequestText>,
    not_kept: bool,
}

impl MessageRequestTexts {
    /// The texts, oldest first. Empty for a request whose first message had no text.
    #[must_use]
    pub fn texts(&self) -> &[MessageRequestText] {
        &self.texts
    }

    /// The texts, moved out, oldest first.
    #[must_use]
    pub fn into_texts(self) -> Vec<MessageRequestText> {
        self.texts
    }

    /// Whether a text of this request arrived when the request was full and was not kept. It is
    /// not in the list and its sender is never told that it was delivered.
    #[must_use]
    pub const fn text_not_kept(&self) -> bool {
        self.not_kept
    }

    /// The answer for the stored `texts`.
    pub(crate) fn of(texts: RequestTexts) -> Self {
        let not_kept = texts.not_kept();
        Self {
            texts: texts
                .into_texts()
                .into_iter()
                .map(MessageRequestText::of)
                .collect(),
            not_kept,
        }
    }
}
