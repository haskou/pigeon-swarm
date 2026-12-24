// SPDX-License-Identifier: AGPL-3.0-only
//! The messages of the requests: all of them for the request the person chose,
//! and the start of the first one for each row of the list.
//!
//! - The page reads one request at a time, and only while it is open. The
//!   chosen request comes first, then each row with nothing held.
//! - A first line is read once for each request while the page is open: a sender
//!   who writes again and again causes no second read of it. It is dropped when
//!   the page is left or the request leaves the list.
//! - A request whose messages were not read cannot be accepted: the account
//!   library refuses one whose messages it cannot read, and the person has not
//!   seen what the others are.

use super::{Op, RequestsPane, Shell, ShellEffect, Step, lost};
use crate::model::shell::Refusal;
use crate::port::chat::{AccountKey, MessageText, RequestKey, RequestTexts, TextsFault};
use crate::text::names::cut_line;

/// The messages of the chosen request, as the page holds them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Texts {
    /// They are being read, or are read next.
    #[default]
    Reading,
    /// They were read. They stay while they are read again.
    Held(RequestTexts),
    /// They could not be read.
    Failed(TextsFault),
}

/// The start of the first message of a request, for its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct First {
    /// The request.
    pub key: RequestKey,
    /// The start of the text, on one line; `None` when the text draws nothing,
    /// when the request holds none, or when its texts were not read. Its `Debug`
    /// prints no text.
    pub line: Option<MessageText>,
    /// Whether a text was read. The oldest text of a request never changes, so
    /// no later read can say more of this line.
    pub read: bool,
}

/// The first line of `texts`: the start of the oldest message, when it draws
/// something.
fn first_line(texts: &RequestTexts) -> Option<MessageText> {
    let first = texts.texts.first()?;
    cut_line(first.text.as_text()).map(MessageText::new)
}

impl RequestsPane {
    /// This page on no request, saying `said`. What was read for the rows
    /// stays.
    pub(super) fn without_choice(&self, said: Option<super::Said>) -> Self {
        Self {
            chosen: None,
            said,
            full: false,
            firsts: self.firsts.clone(),
            reading: self.reading,
        }
    }

    /// The first line of the request `key`, when it was read.
    #[must_use]
    pub fn first(&self, key: RequestKey) -> Option<&MessageText> {
        self.firsts
            .iter()
            .find(|first| first.key == key)
            .and_then(|first| first.line.as_ref())
    }

    /// Keeps `first`. What is held of a text that was read stays.
    fn keep_first(&mut self, first: First) {
        match self.firsts.iter_mut().find(|held| held.key == first.key) {
            Some(held) if held.read => {}
            Some(held) => *held = first,
            None => self.firsts.push(first),
        }
    }

    /// A message of `account` was kept with its request: the texts on the page
    /// are read again, and the first line when no text of the request was read.
    pub(super) fn wrote(&mut self, account: AccountKey) {
        self.firsts
            .retain(|first| first.key.account != account || first.read);
        if let Some(chosen) = &mut self.chosen
            && chosen.line.account == account
        {
            chosen.due = true;
        }
    }
}

impl Shell {
    /// The request whose texts are read next, while the page is open and none
    /// is being read.
    fn due_texts(&self) -> Option<RequestKey> {
        let pane = self.requests_pane()?;
        if pane.reading.is_some() {
            return None;
        }
        if let Some(chosen) = pane.chosen.as_ref().filter(|chosen| chosen.due) {
            return Some(chosen.line.key());
        }
        self.requests
            .rows()
            .iter()
            .map(super::RequestLine::key)
            .find(|key| !pane.firsts.iter().any(|first| first.key == *key))
    }

    /// This shell and `effect`, or the read of the texts that is due when
    /// nothing else is asked for.
    pub(in crate::model::shell) fn with_due_texts(
        mut self,
        effect: ShellEffect,
    ) -> (Self, ShellEffect) {
        if effect != ShellEffect::None {
            return (self, effect);
        }
        let Some(request) = self.due_texts() else {
            return (self, effect);
        };
        let op = self.take_op();
        self.change_pane(|pane| {
            pane.reading = Some((op, request));
            if let Some(chosen) = &mut pane.chosen
                && chosen.line.key() == request
            {
                chosen.due = false;
            }
        });
        (self, ShellEffect::LoadRequestTexts { op, request })
    }
}

/// The answer of `request_texts` of the operation `op`. Only the read that runs
/// takes it.
pub(in crate::model::shell) fn loaded(
    shell: &Shell,
    op: Op,
    answer: Result<RequestTexts, TextsFault>,
) -> Step {
    let request = shell
        .requests_pane()
        .and_then(|pane| pane.reading)
        .filter(|(asked, _)| *asked == op)
        .map(|(_, request)| request)
        .ok_or(Refusal::Unexpected)?;
    let first = First {
        key: request,
        line: answer.as_ref().ok().and_then(first_line),
        read: answer.as_ref().is_ok_and(|held| !held.texts.is_empty()),
    };
    let listed = shell.requests.rows().iter().any(|row| row.key() == request);
    let mut next = shell.clone();
    next.change_pane(|pane| {
        pane.reading = None;
        if listed {
            pane.keep_first(first);
        }
    });
    let chosen = next
        .chosen_request()
        .is_some_and(|chosen| chosen.line.key() == request);
    if !chosen {
        return Ok((next, ShellEffect::None));
    }
    let texts = match answer {
        Ok(texts) => Texts::Held(texts),
        // The dialog over the request says what became of it.
        Err(TextsFault::Gone) if next.request_ask.is_none() => return Ok(lost(&next)),
        Err(fault) => Texts::Failed(fault),
    };
    next.change_chosen(|chosen| chosen.texts = texts);
    Ok((next, ShellEffect::None))
}

/// "Try again" under the messages that could not be read.
pub(in crate::model::shell) fn retry(shell: &Shell) -> Step {
    let failed = shell
        .chosen_request()
        .is_some_and(|chosen| matches!(chosen.texts, Texts::Failed(_)));
    if !shell.uncovered() || !failed {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.change_chosen(|chosen| {
        chosen.texts = Texts::Reading;
        chosen.due = true;
    });
    Ok((next, ShellEffect::None))
}
