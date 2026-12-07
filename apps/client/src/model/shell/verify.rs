// SPDX-License-Identifier: AGPL-3.0-only
//! The comparison of a safety number: the person types the number the
//! contact reads to them, and the account library compares it.
//!
//! The comparison lives in two places: on the card of a contact just added
//! ("Who is this, with the number"), and in the details of a contact. The
//! add flow is drawn over the details, so a press goes to it first.
//!
//! The trust a screen shows comes only from the answer of the port, which
//! reads it back from the account library after the comparison: the model
//! never sets a contact to verified on its own.

use super::add::{AddFlow, AddPhase};
use super::details::{Details, Number};
use super::{Main, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{AccountKey, NumberFault, Trust, TypedNumber};

/// Where the comparison is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Not open.
    Idle,
    /// The form is open.
    Typing,
    /// The account library compares.
    Checking,
    /// The number was refused, or could not be compared.
    Refused(NumberFault),
    /// The comparison ended; the trust is the one the answer read back.
    Done,
}

/// Where a comparison is open: on the card of an added contact, or in the
/// details of a contact.
enum Place<'a> {
    /// The card of the contact just added: its account and its comparison.
    Added(AccountKey, Check),
    /// The details in the main pane.
    Details(&'a Details),
}

/// The comparison a press goes to: the add flow when it shows an added
/// contact, else the details.
fn place(shell: &Shell) -> Option<Place<'_>> {
    if let Some(flow) = &shell.add {
        return match &flow.phase {
            AddPhase::Added { added, check } => Some(Place::Added(added.contact.account, *check)),
            AddPhase::Idle
            | AddPhase::Searching(_)
            | AddPhase::Results { .. }
            | AddPhase::NotFound(_)
            | AddPhase::FindRefused { .. }
            | AddPhase::Chosen { .. }
            | AddPhase::Reading
            | AddPhase::PasteRefused(_)
            | AddPhase::CardRead { .. } => None,
        };
    }
    match &shell.main {
        Main::Contact(details) => Some(Place::Details(details)),
        Main::Home | Main::Conversation(_) => None,
    }
}

/// The comparison of `place` and its contact.
const fn state(place: &Place<'_>) -> (Check, AccountKey) {
    match place {
        Place::Added(account, check) => (*check, *account),
        Place::Details(details) => (details.check, details.account),
    }
}

/// This shell with the comparison `check` at `place`, and, for the details,
/// the number `number`.
fn with_check(shell: &Shell, check: Check, number: Option<Number>) -> Shell {
    let mut next = shell.clone();
    if let Some(AddFlow {
        phase: AddPhase::Added { check: at, .. },
        ..
    }) = next.add.as_mut()
    {
        *at = check;
        return next;
    }
    if let Main::Contact(details) = &mut next.main {
        details.check = check;
        if let Some(number) = number {
            details.number = number;
        }
    }
    next
}

/// "Type …’s number" or "Verify …". The details compute the number first,
/// unless they hold it. "Compare number" over a paused conversation opens
/// the details of its contact with the comparison.
pub(super) fn open(shell: &Shell) -> Step {
    if shell.add.is_none()
        && let Main::Conversation(chat) = &shell.main
    {
        let (details, _) = super::details::open(shell, chat.with)?;
        return open(&details);
    }
    let place = place(shell).ok_or(Refusal::Unexpected)?;
    let (check, account) = state(&place);
    match check {
        Check::Checking => return Err(Refusal::Busy),
        Check::Typing | Check::Refused(_) => return Err(Refusal::Unexpected),
        Check::Idle | Check::Done => {}
    }
    match place {
        Place::Added(..) => Ok((with_check(shell, Check::Typing, None), ShellEffect::None)),
        Place::Details(details) => match details.number {
            Number::Hidden | Number::Failed(_) => Ok((
                with_check(shell, Check::Typing, Some(Number::Loading)),
                ShellEffect::LoadNumber(account),
            )),
            Number::Loading | Number::Shown(_) => {
                Ok((with_check(shell, Check::Typing, None), ShellEffect::None))
            }
        },
    }
}

/// The comparison form.
pub(super) fn submit(shell: &Shell, typed: &TypedNumber) -> Step {
    let place = place(shell).ok_or(Refusal::Unexpected)?;
    let (check, account) = state(&place);
    match check {
        Check::Checking => return Err(Refusal::Busy),
        Check::Idle | Check::Done => return Err(Refusal::Unexpected),
        Check::Typing | Check::Refused(_) => {}
    }
    let text = typed.as_text().trim();
    if text.is_empty() {
        return Err(Refusal::Empty);
    }
    let typed = TypedNumber::new(text.to_owned());
    Ok((
        with_check(shell, Check::Checking, None),
        ShellEffect::Verify(account, typed),
    ))
}

/// "Not now".
pub(super) fn cancel(shell: &Shell) -> Step {
    let place = place(shell).ok_or(Refusal::Unexpected)?;
    match state(&place).0 {
        Check::Checking => Err(Refusal::Busy),
        Check::Typing | Check::Refused(_) => {
            Ok((with_check(shell, Check::Idle, None), ShellEffect::None))
        }
        Check::Idle | Check::Done => Err(Refusal::Unexpected),
    }
}

/// This shell with `trust` for the contact `account`: in the rows, and on the
/// card of the added contact.
fn with_trust(mut shell: Shell, account: AccountKey, trust: Trust) -> Shell {
    for row in &mut shell.contacts.rows {
        if row.account == account {
            row.trust = trust;
        }
    }
    if let Some(AddFlow {
        phase: AddPhase::Added { added, .. },
        ..
    }) = shell.add.as_mut()
        && added.contact.account == account
    {
        added.contact.trust = trust;
    }
    shell
}

/// The answer of `verify` for `account`: the trust read back. A comparison
/// that ended reads the list again, so every row shows what the account
/// library stores. An answer nobody waits for any more still brings a trust
/// that changed: the list is read again.
pub(super) fn answered(
    shell: &Shell,
    account: AccountKey,
    answer: Result<Trust, NumberFault>,
) -> Step {
    let waiting = place(shell).is_some_and(|place| state(&place) == (Check::Checking, account));
    if !waiting {
        return match answer {
            Ok(trust) => Ok(with_trust(shell.clone(), account, trust).reloading()),
            Err(_) => Err(Refusal::Unexpected),
        };
    }
    match answer {
        Ok(trust) => {
            let next = with_trust(with_check(shell, Check::Done, None), account, trust);
            Ok(next.reloading())
        }
        Err(fault) => Ok((
            with_check(shell, Check::Refused(fault), None),
            ShellEffect::None,
        )),
    }
}
