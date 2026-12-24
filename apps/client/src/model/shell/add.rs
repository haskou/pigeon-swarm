// SPDX-License-Identifier: AGPL-3.0-only
//! The add flow: find someone by username or full username, or read the
//! contact card they sent, see who it is, and only then add.
//!
//! Nothing is stored before "Add": a search and a pasted card are read, and
//! choosing a result or reading a card shows who it is. "Add" is the one
//! press that stores a contact; its answer brings the safety number, which
//! the same card shows next ("Who is this, with the number").

use super::verify::Check;
use super::{Op, OwnCard, Refusal, Shell, ShellEffect, Step, requests};
use crate::port::chat::{
    AccountKey, AddAnswer, AddFault, Added, CardFound, ContactLine, FindFault, Found, PasteFault,
    PastedCard, SearchText, Trust,
};

/// The way the add flow takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// By username, or by full username, in the one search field.
    Username,
    /// By the contact card the other person sent.
    Card,
}

/// The add flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddFlow {
    /// The segment that is on.
    pub way: Way,
    /// Where the flow is.
    pub phase: AddPhase,
}

/// Where the add flow is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddPhase {
    /// The empty form.
    Idle,
    /// The search of the operation `op` runs.
    Searching(SearchText, Op),
    /// The accounts the search found, never one preselected.
    Results {
        /// The text searched, as typed.
        typed: SearchText,
        /// The accounts.
        found: Vec<Found>,
    },
    /// Nobody published the name.
    NotFound(SearchText),
    /// The search was refused.
    FindRefused {
        /// The text searched, as typed.
        typed: SearchText,
        /// Why.
        fault: FindFault,
    },
    /// A result was chosen: who is this. Nothing is stored before "Add".
    Chosen {
        /// The text searched, as typed.
        typed: SearchText,
        /// The accounts of the search, for "Back".
        found: Vec<Found>,
        /// The account chosen.
        chosen: Found,
        /// Where the add of it is.
        step: AddStep,
    },
    /// The pasted card is read by the operation `op`.
    Reading(Op),
    /// The pasted text was not read as a card.
    PasteRefused(PasteFault),
    /// The card was read: who it is for. Nothing is stored before "Add".
    CardRead {
        /// The account the card names.
        card: CardFound,
        /// Where the add of it is.
        step: AddStep,
    },
    /// The contact was added: who is this, with the number.
    Added {
        /// The contact, its number, and the trust the account library stores.
        added: Added,
        /// The comparison of the number.
        check: Check,
    },
}

/// Where the add of a chosen account is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddStep {
    /// Shown, not added.
    Preview,
    /// The add of the operation `op` runs.
    Adding(Op),
    /// The add was refused; "Add" can be pressed again.
    Refused(AddFault),
}

impl AddPhase {
    /// `true` while a call of the flow runs.
    #[must_use]
    pub const fn is_busy(&self) -> bool {
        match self {
            Self::Searching(..)
            | Self::Reading(_)
            | Self::Added {
                check: Check::Checking(_),
                ..
            } => true,
            Self::Chosen { .. } | Self::CardRead { .. } => self.is_adding(),
            Self::Idle
            | Self::Results { .. }
            | Self::NotFound(_)
            | Self::FindRefused { .. }
            | Self::PasteRefused(_)
            | Self::Added { .. } => false,
        }
    }

    /// `true` while the contact is being added, found by username or read from
    /// a card.
    #[must_use]
    pub const fn is_adding(&self) -> bool {
        matches!(
            self,
            Self::Chosen {
                step: AddStep::Adding(_),
                ..
            } | Self::CardRead {
                step: AddStep::Adding(_),
                ..
            }
        )
    }
}

/// This shell with the flow `flow`.
fn with_flow(shell: &Shell, flow: AddFlow) -> Shell {
    Shell {
        add: Some(flow),
        ..shell.clone()
    }
}

/// The flow that is open, or why the event is refused.
fn open_flow(shell: &Shell) -> Result<&AddFlow, Refusal> {
    shell.add.as_ref().ok_or(Refusal::Unexpected)
}

/// "Add a contact" or "New message". The own card is made at the same time,
/// for the column that shares it, unless it is made or being made already.
pub(super) fn open(shell: &Shell) -> Step {
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    let mut next = with_flow(
        shell,
        AddFlow {
            way: Way::Username,
            phase: AddPhase::Idle,
        },
    );
    let effect = match shell.card {
        OwnCard::Idle | OwnCard::Failed(_) => {
            next.card = OwnCard::Loading;
            ShellEffect::LoadCard
        }
        OwnCard::Loading | OwnCard::Shown { .. } => ShellEffect::None,
    };
    Ok((next, effect))
}

/// A segment: the other way, from an empty form.
pub(super) fn way(shell: &Shell, way: Way) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase.is_busy() {
        return Err(Refusal::Busy);
    }
    if matches!(flow.phase, AddPhase::Added { .. }) {
        return Err(Refusal::Unexpected);
    }
    let next = with_flow(
        shell,
        AddFlow {
            way,
            phase: AddPhase::Idle,
        },
    );
    Ok((next, ShellEffect::None))
}

/// The search form.
pub(super) fn search(shell: &Shell, typed: &SearchText) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase.is_busy() {
        return Err(Refusal::Busy);
    }
    let shows_form = matches!(
        flow.phase,
        AddPhase::Idle
            | AddPhase::Results { .. }
            | AddPhase::NotFound(_)
            | AddPhase::FindRefused { .. }
    );
    if flow.way != Way::Username || !shows_form {
        return Err(Refusal::Unexpected);
    }
    // A blank search looks for nobody; any other text goes on as it was typed,
    // for the library to read.
    if typed.as_text().trim().is_empty() {
        return Err(Refusal::Empty);
    }
    let typed = typed.clone();
    let mut next = shell.clone();
    let op = next.take_op();
    let next = with_flow(
        &next,
        AddFlow {
            way: Way::Username,
            phase: AddPhase::Searching(typed.clone(), op),
        },
    );
    Ok((next, ShellEffect::Search { op, typed }))
}

/// The answer of `search`.
pub(super) fn searched(shell: &Shell, op: Op, answer: Result<Vec<Found>, FindFault>) -> Step {
    let flow = open_flow(shell)?;
    let AddPhase::Searching(typed, asked) = &flow.phase else {
        return Err(Refusal::Unexpected);
    };
    if *asked != op {
        return Err(Refusal::Unexpected);
    }
    let typed = typed.clone();
    let phase = match answer {
        Ok(found) if found.is_empty() => AddPhase::NotFound(typed),
        Ok(found) => AddPhase::Results { typed, found },
        Err(fault) => AddPhase::FindRefused { typed, fault },
    };
    Ok((
        with_flow(
            shell,
            AddFlow {
                phase,
                ..flow.clone()
            },
        ),
        ShellEffect::None,
    ))
}

/// A result: who is this, with nothing stored.
pub(super) fn choose(shell: &Shell, account: AccountKey) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase.is_busy() {
        return Err(Refusal::Busy);
    }
    let AddPhase::Results { typed, found } = &flow.phase else {
        return Err(Refusal::Unexpected);
    };
    let chosen = found
        .iter()
        .find(|entry| entry.account == account)
        .cloned()
        .ok_or(Refusal::Unexpected)?;
    let phase = AddPhase::Chosen {
        typed: typed.clone(),
        found: found.clone(),
        chosen,
        step: AddStep::Preview,
    };
    Ok((
        with_flow(
            shell,
            AddFlow {
                phase,
                ..flow.clone()
            },
        ),
        ShellEffect::None,
    ))
}

/// "Back": from who is this to the results, from a card to the empty form,
/// and from the added contact out of the flow (the contact stays added).
pub(super) fn back(shell: &Shell) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase.is_busy() {
        return Err(Refusal::Busy);
    }
    let phase = match &flow.phase {
        AddPhase::Chosen { typed, found, .. } => AddPhase::Results {
            typed: typed.clone(),
            found: found.clone(),
        },
        AddPhase::CardRead { .. } => AddPhase::Idle,
        AddPhase::Added { .. } => {
            return Ok((
                Shell {
                    add: None,
                    ..shell.clone()
                },
                ShellEffect::None,
            ));
        }
        AddPhase::Idle
        | AddPhase::Searching(..)
        | AddPhase::Results { .. }
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::Reading(_)
        | AddPhase::PasteRefused(_) => return Err(Refusal::Unexpected),
    };
    Ok((
        with_flow(
            shell,
            AddFlow {
                phase,
                ..flow.clone()
            },
        ),
        ShellEffect::None,
    ))
}

/// "Add …": the one press that stores the contact.
pub(super) fn confirm(shell: &Shell) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase.is_busy() {
        return Err(Refusal::Busy);
    }
    let mut next = shell.clone();
    let op = next.take_op();
    let (phase, effect) = match &flow.phase {
        AddPhase::Chosen {
            typed,
            found,
            chosen,
            step: AddStep::Preview | AddStep::Refused(_),
        } => (
            AddPhase::Chosen {
                typed: typed.clone(),
                found: found.clone(),
                chosen: chosen.clone(),
                step: AddStep::Adding(op),
            },
            ShellEffect::AddFound {
                op,
                account: chosen.account,
            },
        ),
        AddPhase::CardRead {
            card,
            step: AddStep::Preview | AddStep::Refused(_),
        } => (
            AddPhase::CardRead {
                card: card.clone(),
                step: AddStep::Adding(op),
            },
            ShellEffect::AddCard {
                op,
                account: card.account,
            },
        ),
        AddPhase::Idle
        | AddPhase::Searching(..)
        | AddPhase::Results { .. }
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::Chosen { .. }
        | AddPhase::Reading(_)
        | AddPhase::PasteRefused(_)
        | AddPhase::CardRead { .. }
        | AddPhase::Added { .. } => return Err(Refusal::Unexpected),
    };
    Ok((
        with_flow(
            &next,
            AddFlow {
                phase,
                ..flow.clone()
            },
        ),
        effect,
    ))
}

/// The paste form.
pub(super) fn paste(shell: &Shell, pasted: &PastedCard) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase.is_busy() {
        return Err(Refusal::Busy);
    }
    let shows_form = matches!(
        flow.phase,
        AddPhase::Idle
            | AddPhase::PasteRefused(_)
            | AddPhase::CardRead {
                step: AddStep::Preview | AddStep::Refused(_),
                ..
            }
    );
    if flow.way != Way::Card || !shows_form {
        return Err(Refusal::Unexpected);
    }
    // A blank paste is no card; any other text goes on as it was pasted, for the library to read.
    if pasted.as_text().trim().is_empty() {
        return Err(Refusal::Empty);
    }
    let pasted = PastedCard::new(pasted.as_text().to_owned());
    let mut next = shell.clone();
    let op = next.take_op();
    let next = with_flow(
        &next,
        AddFlow {
            way: Way::Card,
            phase: AddPhase::Reading(op),
        },
    );
    Ok((next, ShellEffect::ReadCard { op, pasted }))
}

/// The answer of `read_card`.
pub(super) fn card_read(shell: &Shell, op: Op, answer: Result<CardFound, PasteFault>) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase != AddPhase::Reading(op) {
        return Err(Refusal::Unexpected);
    }
    let phase = match answer {
        Ok(card) => AddPhase::CardRead {
            card,
            step: AddStep::Preview,
        },
        Err(fault) => AddPhase::PasteRefused(fault),
    };
    Ok((
        with_flow(
            shell,
            AddFlow {
                phase,
                ..flow.clone()
            },
        ),
        ShellEffect::None,
    ))
}

/// The answer of `add_found` or `add_card`. An add the flow does not wait for
/// (another operation waits) still landed: the list is read again, or queued
/// to be read again when a read runs, so the new contact always shows.
pub(super) fn added(shell: &Shell, op: Op, answer: Result<AddAnswer, AddFault>) -> Step {
    let waiting = shell.add.as_ref().filter(|flow| {
        matches!(
            flow.phase,
            AddPhase::Chosen {
                step: AddStep::Adding(asked),
                ..
            } | AddPhase::CardRead {
                step: AddStep::Adding(asked),
                ..
            } if asked == op
        )
    });
    let Some(flow) = waiting else {
        let account = match answer {
            Ok(AddAnswer::Added(added)) => added.contact.account,
            Ok(AddAnswer::Kept(contact)) => contact.account,
            Err(_) => return Err(Refusal::Unexpected),
        };
        return Ok(shell.clone().without_request(account).reloading());
    };
    match answer {
        Ok(AddAnswer::Kept(contact)) => Ok(kept(shell, contact)),
        Ok(AddAnswer::Added(added)) => {
            let next = with_flow(
                &shell.clone().without_request(added.contact.account),
                AddFlow {
                    phase: AddPhase::Added {
                        added,
                        check: Check::Idle,
                    },
                    ..flow.clone()
                },
            );
            Ok(next.reloading())
        }
        Err(fault) => {
            let refused = asked_for(&flow.phase).filter(|_| fault == AddFault::KeysChanged);
            let phase = match &flow.phase {
                AddPhase::Chosen {
                    typed,
                    found,
                    chosen,
                    ..
                } => AddPhase::Chosen {
                    typed: typed.clone(),
                    found: found.clone(),
                    chosen: chosen.clone(),
                    step: AddStep::Refused(fault),
                },
                AddPhase::CardRead { card, .. } => AddPhase::CardRead {
                    card: card.clone(),
                    step: AddStep::Refused(fault),
                },
                AddPhase::Idle
                | AddPhase::Searching(..)
                | AddPhase::Results { .. }
                | AddPhase::NotFound(_)
                | AddPhase::FindRefused { .. }
                | AddPhase::Reading(_)
                | AddPhase::PasteRefused(_)
                | AddPhase::Added { .. } => return Err(Refusal::Unexpected),
            };
            let next = with_flow(
                shell,
                AddFlow {
                    phase,
                    ..flow.clone()
                },
            );
            Ok(match refused {
                // The library says that the keys changed: the request of this
                // person, if one waits, says so too.
                Some(account) => requests::with_trust(next, account, Trust::KeysChangedNotVerified)
                    .reading_requests(),
                None => (next, ShellEffect::None),
            })
        }
    }
}

/// The chat of `contact`, which the library stored before it failed: the number
/// to compare is not known here, so the flow ends as after "Send a message". A
/// read of the list that runs may have started before the add.
fn kept(shell: &Shell, contact: ContactLine) -> (Shell, ShellEffect) {
    let account = contact.account;
    let mut next = Shell {
        add: None,
        ..shell.clone().without_request(account)
    };
    next.contacts.again |= next.contacts.loading;
    let place = next
        .contacts
        .rows
        .iter()
        .position(|row| row.account == account);
    let mut next = next.with_lines(std::slice::from_ref(&contact));
    match place.and_then(|place| next.contacts.rows.get_mut(place)) {
        Some(row) => *row = contact,
        None => next.contacts.rows.push(contact),
    }
    next.opening(account)
}

/// The account that `phase` can add.
const fn asked_for(phase: &AddPhase) -> Option<AccountKey> {
    match phase {
        AddPhase::Chosen { chosen, .. } => Some(chosen.account),
        AddPhase::CardRead { card, .. } => Some(card.account),
        AddPhase::Idle
        | AddPhase::Searching(..)
        | AddPhase::Results { .. }
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::Reading(_)
        | AddPhase::PasteRefused(_)
        | AddPhase::Added { .. } => None,
    }
}

impl Shell {
    /// The account whose number is compared before it can be added: its add was
    /// refused for changed keys, and its message request waits. The number is
    /// compared there, for the runtime knows a person who is no contact by
    /// their request.
    #[must_use]
    pub fn add_compares(&self) -> Option<AccountKey> {
        let phase = &self.add.as_ref()?.phase;
        let refused = matches!(
            phase,
            AddPhase::Chosen {
                step: AddStep::Refused(AddFault::KeysChanged),
                ..
            } | AddPhase::CardRead {
                step: AddStep::Refused(AddFault::KeysChanged),
                ..
            }
        );
        asked_for(phase).filter(|account| refused && self.requests.row(*account).is_some())
    }
}

/// The contact just added shows the name that `rows`, the list read again, give
/// it: the add answers before the profile of the contact is asked for, so its
/// answer can name a new contact by its account alone.
pub(super) fn renamed(shell: &mut Shell, rows: &[ContactLine]) {
    if let Some(AddFlow {
        phase: AddPhase::Added { added, .. },
        ..
    }) = shell.add.as_mut()
        && let Some(row) = rows.iter().find(|row| row.account == added.contact.account)
    {
        added.contact.name.clone_from(&row.name);
        added.contact.chosen.clone_from(&row.chosen);
    }
}

/// The close button, the backdrop or Escape. An add that runs cannot be
/// closed, as an accept of a request cannot: its answer says how many messages
/// the add deleted, and only this flow shows it. A search or a read of a card
/// still ends; its answer finds no flow, or one that waits for another
/// operation, and is refused.
pub(super) fn close(shell: &Shell) -> Step {
    let flow = open_flow(shell)?;
    if flow.phase.is_adding() {
        return Err(Refusal::Busy);
    }
    Ok((
        Shell {
            add: None,
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}
