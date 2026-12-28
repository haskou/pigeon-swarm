// SPDX-License-Identifier: AGPL-3.0-only
//! How people see you: the display name and the username of the new account.
//!
//! One submit runs two calls in a row: the display name, then the username in
//! the chosen state. A fault of either brings the form back with what the
//! person typed. The account stays open: the last screen hands it to the app.

use super::{Effect, Next, Ready, ReadyFor, ReadyPhase, Refusal, Session, Stage, Step};
use crate::port::chat::Findable;
use crate::port::first_run::{DisplayName, NamesFault, Tier, UsernameText};
use crate::port::username::{NameRefused, OwnName, TypedName};

/// What the person typed and chose on the form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamesEntry {
    /// The display name.
    pub display_name: DisplayName,
    /// The username.
    pub username: UsernameText,
    /// Who can find the person by username in the public network.
    pub findable: Findable,
}

/// The names stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    /// What the screen shows.
    pub phase: NamesPhase,
    /// The display name the node holds already. A new submit with the same
    /// name does not publish it a second time.
    pub published_name: Option<DisplayName>,
}

impl Names {
    /// The stage as the person first sees it.
    pub(super) const fn editing() -> Self {
        Self {
            phase: NamesPhase::Editing {
                fault: None,
                last: None,
            },
            published_name: None,
        }
    }
}

/// What the names screen shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamesPhase {
    /// The person fills the form.
    Editing {
        /// Why the last submit did not finish, and which username the node
        /// refused.
        fault: Option<NameRefused<NamesFault>>,
        /// What the last submit held: the form starts from it again.
        last: Option<NamesEntry>,
    },
    /// The backend publishes.
    Publishing {
        /// Which of the two calls runs.
        progress: NamesProgress,
        /// What was submitted.
        entry: NamesEntry,
    },
}

/// Which call of a submit runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesProgress {
    /// The display name is published.
    DisplayName,
    /// The username is published.
    Username,
}

/// What can happen on the names stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamesEvent {
    /// "Done", with the form, or `None` when the submit named none of the
    /// choices of who can find the person.
    Submitted(Option<NamesEntry>),
    /// The backend published the display name, or could not.
    DisplayNamePublished(Result<(), NamesFault>),
    /// The backend published the username and says what is held, or could not.
    UsernamePublished(Result<Option<OwnName>, NameRefused<NamesFault>>),
}

/// The names events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: NamesEvent) -> Step {
    match stage {
        Stage::Names(names) => on(names, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Ready(_)
        | Stage::Restore(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(state: &Names, session: &Session, event: NamesEvent) -> Step {
    match &state.phase {
        NamesPhase::Editing { .. } => match event {
            NamesEvent::Submitted(Some(entry)) => Ok(on_submitted(state, entry, session)),
            // No choice is made for the person, and nothing is published.
            NamesEvent::Submitted(None)
            | NamesEvent::DisplayNamePublished(_)
            | NamesEvent::UsernamePublished(_) => Err(Refusal::Unexpected),
        },
        NamesPhase::Publishing { progress, entry } => {
            on_publishing(state, *progress, entry, session, event)
        }
    }
}

/// To the publishing state of `progress`.
fn publishing(
    published_name: Option<DisplayName>,
    progress: NamesProgress,
    entry: NamesEntry,
    session: &Session,
) -> Next {
    let names = Names {
        phase: NamesPhase::Publishing { progress, entry },
        published_name,
    };
    Next::to(Stage::Names(names), session)
}

/// The effect that publishes the username of `entry`.
fn publish_username(entry: &NamesEntry) -> Effect {
    Effect::PublishUsername(entry.username.clone(), entry.findable)
}

fn on_submitted(state: &Names, entry: NamesEntry, session: &Session) -> Next {
    let published = state.published_name.clone();
    if published.as_ref() == Some(&entry.display_name) {
        let effect = publish_username(&entry);
        return publishing(published, NamesProgress::Username, entry, session).then(effect);
    }
    let effect = Effect::PublishDisplayName(entry.display_name.clone());
    publishing(published, NamesProgress::DisplayName, entry, session).then(effect)
}

fn on_publishing(
    state: &Names,
    progress: NamesProgress,
    entry: &NamesEntry,
    session: &Session,
    event: NamesEvent,
) -> Step {
    let published = state.published_name.clone();
    match (progress, event) {
        (NamesProgress::DisplayName, NamesEvent::DisplayNamePublished(Ok(()))) => Ok(publishing(
            Some(entry.display_name.clone()),
            NamesProgress::Username,
            entry.clone(),
            session,
        )
        .then(publish_username(entry))),
        (NamesProgress::Username, NamesEvent::UsernamePublished(Ok(held))) => {
            ready(session, &entry.username, held)
        }
        (NamesProgress::DisplayName, NamesEvent::DisplayNamePublished(Err(fault))) => {
            Ok(failed(published, fault.into(), entry, session))
        }
        (NamesProgress::Username, NamesEvent::UsernamePublished(Err(refused))) => {
            Ok(failed(published, refused, entry, session))
        }
        (NamesProgress::DisplayName | NamesProgress::Username, NamesEvent::Submitted(_)) => {
            Err(Refusal::Busy)
        }
        (NamesProgress::DisplayName, NamesEvent::UsernamePublished(_))
        | (NamesProgress::Username, NamesEvent::DisplayNamePublished(_)) => {
            Err(Refusal::Unexpected)
        }
    }
}

/// Back to the form, with the fault and what the person typed.
fn failed(
    published_name: Option<DisplayName>,
    fault: NameRefused<NamesFault>,
    entry: &NamesEntry,
    session: &Session,
) -> Next {
    let names = Names {
        phase: NamesPhase::Editing {
            fault: Some(fault),
            last: Some(entry.clone()),
        },
        published_name,
    };
    Next::to(Stage::Names(names), session)
}

/// To the last screen of a new account. It shows the node and the account
/// number of the session; a session without them cannot be reached through the
/// flow, and no value is made up for one. The session keeps the username
/// `typed`, also one that nobody can find: the page that publishes it offers
/// it.
fn ready(session: &Session, typed: &UsernameText, held: Option<OwnName>) -> Step {
    let (Some(node), Some(account_number)) = (session.node(), session.account_number()) else {
        return Err(Refusal::Unexpected);
    };
    let ready = Ready {
        node: node.clone(),
        tier: session.tier().unwrap_or(Tier::Unrecognised),
        account_number: account_number.clone(),
        username: held,
        account: ReadyFor::NewAccount,
        phase: ReadyPhase::Shown,
    };
    let session = session.with_typed_username(TypedName::new(typed.text().to_owned()));
    Ok(Next::to(Stage::Ready(ready), &session))
}
