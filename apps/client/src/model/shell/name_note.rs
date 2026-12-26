// SPDX-License-Identifier: AGPL-3.0-only
//! What an open question about one account says of its name, and the press it
//! holds once.
//!
//! - The question says that another contact has the name, or one like it. A
//!   contact with such a name that comes while it is open changes the note at
//!   once, and the next press of the action does nothing but say so. A press
//!   within [`HELD_FOR`] after that does nothing either, so no double press
//!   goes past a text that nobody read.
//! - A question holds a press once, whatever changes after it: no loop of
//!   renames stops a deletion. What went wrong with a call does not change it.
//!   A name that goes away changes nothing.
//! - The names compared are those the question shows, and only a contact counts:
//!   a stranger holds no press. "Cancel" and the lock are never held.

use std::collections::BTreeSet;
use std::time::Duration;

use super::alike::{Names, Whose};
use super::{AddPhase, Erase, Op, Refusal, Removal, RequestAsk, Shell, ShellEffect, Step};
use crate::port::chat::{AccountKey, ContactName, NameTexts};

/// How long a press does nothing after one was held.
pub const HELD_FOR: Duration = Duration::from_secs(1);

/// Which question is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    /// Add the account that a search found.
    Add,
    /// Accept a message request.
    Accept,
    /// Delete a message request.
    DeleteRequest,
    /// Delete a contact.
    DeleteContact,
    /// Delete the history of a chat.
    DeleteHistory,
}

impl Asks {
    /// What its account is.
    const fn whose(self) -> Whose {
        match self {
            Self::Add => Whose::Found,
            Self::Accept | Self::DeleteRequest => Whose::Request,
            Self::DeleteContact | Self::DeleteHistory => Whose::Contact,
        }
    }
}

/// How far the note is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// No other contact has a name like it.
    Plain,
    /// One had when the question opened.
    Shared,
    /// One came since: the next press is held.
    Came,
    /// A press was held, and the wait of this operation runs.
    Held(Op),
    /// The wait is over: every press acts.
    Read,
}

/// What the note says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NoteSays {
    /// Names prove nothing.
    #[default]
    Plain,
    /// Another contact has this name or one like it.
    Shared,
    /// One just appeared, and a press was held.
    Late,
}

/// The note on the name of an open question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameNote {
    asks: Asks,
    account: AccountKey,
    /// The name the question shows; `None` for an account that chose none.
    name: Option<ContactName>,
    /// Its texts, once known, and the count of the numbers they were made with
    /// ([`Names::numbers`]).
    texts: Option<(u64, NameTexts)>,
    /// The contacts with a name like it when the question opened.
    first: BTreeSet<AccountKey>,
    reached: Reached,
}

impl NameNote {
    /// The note of a question that opens now.
    fn opened(asks: Asks, account: AccountKey, name: Option<ContactName>, names: &Names) -> Self {
        let mut note = Self {
            asks,
            account,
            name,
            texts: None,
            first: BTreeSet::new(),
            reached: Reached::Plain,
        };
        note.first = note.alike(names);
        if !note.first.is_empty() {
            note.reached = Reached::Shared;
        }
        note
    }

    /// The contacts with a name like this one now. An account that shows another
    /// name since is compared by the one the question shows, as long as the texts
    /// of that name can be: nobody makes them again. After that no contact is
    /// new, and the note stays as it is.
    fn alike(&mut self, names: &Names) -> BTreeSet<AccountKey> {
        let whose = self.asks.whose();
        let name = self.name.as_ref();
        let now = names.numbers();
        let texts = name.and_then(|name| names.texts(whose, self.account, name));
        if let Some((now, texts)) = now.zip(texts) {
            self.texts = Some((now, texts.clone()));
        }
        match &self.texts {
            Some((made, texts)) if Some(*made) == now => {
                names.contacts_like(whose, self.account, texts)
            }
            Some(_) | None => BTreeSet::new(),
        }
    }

    /// The names are `names` now.
    fn look(&mut self, names: &Names) {
        if !matches!(self.reached, Reached::Plain | Reached::Shared) {
            return;
        }
        if !self.alike(names).is_subset(&self.first) {
            self.reached = Reached::Came;
        }
    }

    const fn says(&self) -> NoteSays {
        match self.reached {
            Reached::Plain => NoteSays::Plain,
            Reached::Shared | Reached::Came => NoteSays::Shared,
            Reached::Held(_) | Reached::Read => NoteSays::Late,
        }
    }
}

impl Shell {
    /// The open question about one account, with the name it shows. An account
    /// of a card is not one: no name of it is shown.
    fn question(&self) -> Option<(Asks, AccountKey, Option<ContactName>)> {
        if let Some(AddPhase::Chosen { chosen, .. }) = self.add.as_ref().map(|flow| &flow.phase) {
            return Some((Asks::Add, chosen.account, Some(chosen.username.clone())));
        }
        if let Some(Removal::Asking { with, .. } | Removal::Deleting { with, .. }) = &self.removal {
            return Some((Asks::DeleteContact, with.account, Some(with.name.clone())));
        }
        if let Some(Erase::Asking { with, .. } | Erase::Deleting { with, .. }) = &self.erase {
            return Some((Asks::DeleteHistory, with.account, Some(with.name.clone())));
        }
        let (asks, line) = match self.request_ask.as_ref()? {
            RequestAsk::Accept { line, .. } | RequestAsk::Accepting { line, .. } => {
                (Asks::Accept, line)
            }
            RequestAsk::Delete { line, .. } | RequestAsk::Deleting { line, .. } => {
                (Asks::DeleteRequest, line)
            }
            RequestAsk::DeleteMany { .. } | RequestAsk::DeletingMany { .. } => return None,
        };
        Some((asks, line.account, line.name.clone()))
    }

    /// This shell with the note of the question that is open now: the one it
    /// had, with the names of now, or a new one.
    pub(super) fn with_name_note(mut self) -> Self {
        let held = self.name_note.take();
        self.name_note = self.question().map(|(asks, account, name)| {
            match held.filter(|note| (note.asks, note.account) == (asks, account)) {
                Some(mut note) => {
                    note.look(&self.names);
                    note
                }
                None => Box::new(NameNote::opened(asks, account, name, &self.names)),
            }
        });
        self
    }

    /// What the open question says of the name it shows.
    #[must_use]
    pub fn name_note_says(&self) -> NoteSays {
        self.name_note
            .as_deref()
            .map_or(NoteSays::Plain, NameNote::says)
    }

    /// The wait after a press that was held, which ends after [`HELD_FOR`].
    #[must_use]
    pub fn held_wait(&self) -> Option<Op> {
        match self.name_note.as_ref()?.reached {
            Reached::Held(op) => Some(op),
            Reached::Plain | Reached::Shared | Reached::Came | Reached::Read => None,
        }
    }
}

/// The press of the action of the open question, which comes to `acts`: that,
/// or the one press that is held. A press that is refused anyway stays refused.
pub(super) fn pressed(shell: &Shell, acts: Step) -> Step {
    let acts = acts?;
    match shell.name_note.as_ref().map(|note| note.reached) {
        Some(Reached::Came) => {
            let mut next = shell.clone();
            let op = next.take_op();
            if let Some(note) = &mut next.name_note {
                note.reached = Reached::Held(op);
            }
            Ok((next, ShellEffect::None))
        }
        Some(Reached::Held(_)) => Err(Refusal::Unexpected),
        Some(Reached::Plain | Reached::Shared | Reached::Read) | None => Ok(acts),
    }
}

/// The wait `op` is over: the note was on the screen long enough. The wait of a
/// question that is closed is refused.
pub(super) fn waited(shell: &Shell, op: Op) -> Step {
    let mut next = shell.clone();
    match &mut next.name_note {
        Some(note) if note.reached == Reached::Held(op) => note.reached = Reached::Read,
        Some(_) | None => return Err(Refusal::Unexpected),
    }
    Ok((next, ShellEffect::None))
}
