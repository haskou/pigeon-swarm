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
use super::{Main, Op, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{AccountKey, NumberFault, Trust, TypedNumber};

/// Where the comparison is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Not open.
    Idle,
    /// The form is open.
    Typing,
    /// The account library compares, for the operation `op`.
    Checking(Op),
    /// The number was refused, or could not be compared.
    Refused(NumberFault),
    /// The comparison ended; the trust is the one the answer read back.
    Done,
}

/// Where a comparison is open: on the card of an added contact, or in the
/// details of a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Site {
    /// The card of the contact just added.
    Added,
    /// The details in the main pane.
    Details,
}

/// A comparison that is open: where, for which contact, and how far.
struct Place<'a> {
    /// Where it is.
    site: Site,
    /// The contact.
    account: AccountKey,
    /// How far it is.
    check: Check,
    /// The details, at the details.
    details: Option<&'a Details>,
}

/// The comparison on the card of the contact just added.
fn added_place(shell: &Shell) -> Option<Place<'_>> {
    let flow = shell.add.as_ref()?;
    match &flow.phase {
        AddPhase::Added { added, check } => Some(Place {
            site: Site::Added,
            account: added.contact.account,
            check: *check,
            details: None,
        }),
        AddPhase::Idle
        | AddPhase::Searching(..)
        | AddPhase::Results { .. }
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::Chosen { .. }
        | AddPhase::Reading(_)
        | AddPhase::PasteRefused(_)
        | AddPhase::CardRead { .. } => None,
    }
}

/// The comparison in the details of the main pane.
fn details_place(shell: &Shell) -> Option<Place<'_>> {
    match &shell.main {
        Main::Contact(details) => Some(Place {
            site: Site::Details,
            account: details.account,
            check: details.check,
            details: Some(details),
        }),
        Main::Home | Main::Conversation(_) => None,
    }
}

/// The comparison a press goes to: the add flow when it shows an added
/// contact, else the details. The add flow is drawn over the details, so a
/// press goes to it first, and to nothing when it shows another phase.
fn place(shell: &Shell) -> Option<Place<'_>> {
    if shell.add.is_some() {
        added_place(shell)
    } else {
        details_place(shell)
    }
}

/// The comparison that waits for the answer of the operation `op`, wherever
/// it is: the add flow drawn over the details does not hide it.
fn waiting(shell: &Shell, op: Op) -> Option<Place<'_>> {
    added_place(shell)
        .into_iter()
        .chain(details_place(shell))
        .find(|place| place.check == Check::Checking(op))
}

/// This shell with the comparison `check` at `site`, and, for the details,
/// the number `number`.
fn with_check(shell: &Shell, site: Site, check: Check, number: Option<Number>) -> Shell {
    let mut next = shell.clone();
    match site {
        Site::Added => {
            if let Some(AddFlow {
                phase: AddPhase::Added { check: at, .. },
                ..
            }) = next.add.as_mut()
            {
                *at = check;
            }
        }
        Site::Details => {
            if let Main::Contact(details) = &mut next.main {
                details.check = check;
                if let Some(number) = number {
                    details.number = number;
                }
            }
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
        let (details, _) = super::details::open_unread(shell, chat.with)?;
        return open(&details);
    }
    let place = place(shell).ok_or(Refusal::Unexpected)?;
    match place.check {
        Check::Checking(_) => return Err(Refusal::Busy),
        Check::Typing | Check::Refused(_) => return Err(Refusal::Unexpected),
        Check::Idle | Check::Done => {}
    }
    let typing = |shell: &Shell, number| with_check(shell, place.site, Check::Typing, number);
    let Some(details) = place.details else {
        return Ok((typing(shell, None), ShellEffect::None));
    };
    match details.number {
        Number::Hidden | Number::Failed(_) => {
            let mut next = shell.clone();
            let op = next.take_op();
            Ok((
                typing(&next, Some(Number::Loading(op))),
                ShellEffect::LoadNumber {
                    op,
                    account: place.account,
                },
            ))
        }
        Number::Loading(_) | Number::Shown(_) => Ok((typing(shell, None), ShellEffect::None)),
    }
}

/// The comparison form.
pub(super) fn submit(shell: &Shell, typed: &TypedNumber) -> Step {
    let place = place(shell).ok_or(Refusal::Unexpected)?;
    match place.check {
        Check::Checking(_) => return Err(Refusal::Busy),
        Check::Idle | Check::Done => return Err(Refusal::Unexpected),
        Check::Typing | Check::Refused(_) => {}
    }
    let text = typed.as_text().trim();
    if text.is_empty() {
        return Err(Refusal::Empty);
    }
    let typed = TypedNumber::new(text.to_owned());
    let mut next = shell.clone();
    let op = next.take_op();
    Ok((
        with_check(&next, place.site, Check::Checking(op), None),
        ShellEffect::Verify {
            op,
            account: place.account,
            typed,
        },
    ))
}

/// "Not now".
pub(super) fn cancel(shell: &Shell) -> Step {
    let place = place(shell).ok_or(Refusal::Unexpected)?;
    match place.check {
        Check::Checking(_) => Err(Refusal::Busy),
        Check::Typing | Check::Refused(_) => Ok((
            with_check(shell, place.site, Check::Idle, None),
            ShellEffect::None,
        )),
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

/// The answer of `verify` of the operation `op` for `account`: the trust read
/// back. The comparison that asked takes it, wherever it is: on the card of
/// the contact just added or in the details under the add dialog. A
/// comparison that ended reads the list again, so every row shows what the
/// account library stores. An answer nobody waits for any more still brings a
/// trust that changed: the list is read again.
pub(super) fn answered(
    shell: &Shell,
    op: Op,
    account: AccountKey,
    answer: Result<Trust, NumberFault>,
) -> Step {
    let Some(place) = waiting(shell, op).filter(|place| place.account == account) else {
        return match answer {
            Ok(trust) => Ok(with_trust(shell.clone(), account, trust).reloading()),
            Err(_) => Err(Refusal::Unexpected),
        };
    };
    match answer {
        Ok(trust) => {
            let next = with_trust(
                with_check(shell, place.site, Check::Done, None),
                account,
                trust,
            );
            Ok(next.reloading())
        }
        Err(fault) => Ok((
            with_check(shell, place.site, Check::Refused(fault), None),
            ShellEffect::None,
        )),
    }
}
