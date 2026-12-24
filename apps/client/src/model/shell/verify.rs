// SPDX-License-Identifier: AGPL-3.0-only
//! The comparison of a safety number: the person types the number the
//! contact reads to them, and the account library compares it.
//!
//! The comparison lives in four places: on the card of a contact just added
//! ("Who is this, with the number"), on the card of an account whose add was
//! refused because its keys changed, in the details of a contact, and on a
//! message request whose keys changed. The add flow is drawn over the last two,
//! so a press goes to it first.
//!
//! The trust a screen shows comes only from the answer of the port, which
//! reads it back from the account library after the comparison: the model
//! never sets a contact to verified on its own.

use super::add::{self, AddFlow, AddPhase};
use super::details::Number;
use super::{Main, Op, Refusal, Shell, ShellEffect, Step, requests};
use crate::port::chat::{AccountKey, NumberFault, RequestTrust, Trust, TypedNumber};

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

/// Where a comparison is open: on the card of an added contact or of a refused
/// add, in the details of a contact, or on a message request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Site {
    /// The card of the contact just added.
    Added,
    /// The card of an account whose add was refused: a match adds nobody.
    Refused,
    /// The details in the main pane.
    Details,
    /// The message request in the main pane.
    Request,
}

/// A comparison that is open: where, for which contact, and how far.
struct Place<'a> {
    /// Where it is.
    site: Site,
    /// The contact.
    account: AccountKey,
    /// How far it is.
    check: Check,
    /// The number, where it is computed only when the person asks for it: not
    /// on the card of an added contact, which holds it.
    number: Option<&'a Number>,
}

/// The comparison on the card of the add flow: of the contact just added, or of
/// the account whose add was refused.
fn card_place(shell: &Shell) -> Option<Place<'_>> {
    if let Some((account, check, number)) = add::to_compare(shell) {
        return Some(Place {
            site: Site::Refused,
            account,
            check,
            number: Some(number),
        });
    }
    let flow = shell.add.as_ref()?;
    match &flow.phase {
        AddPhase::Added { added, check } => Some(Place {
            site: Site::Added,
            account: added.contact.account,
            check: *check,
            number: None,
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

/// The comparison on the message request of the main pane.
fn request_place(shell: &Shell) -> Option<Place<'_>> {
    shell.chosen_request().map(|chosen| Place {
        site: Site::Request,
        account: chosen.line.account,
        check: chosen.check,
        number: Some(&chosen.number),
    })
}

/// The comparison in the main pane: in the details of a contact, or on a
/// message request.
fn main_place(shell: &Shell) -> Option<Place<'_>> {
    match &shell.main {
        Main::Contact(details) => Some(Place {
            site: Site::Details,
            account: details.account,
            check: details.check,
            number: Some(&details.number),
        }),
        Main::Requests(_) => request_place(shell),
        Main::Home | Main::Conversation(_) => None,
    }
}

/// The comparison a press goes to: the add flow when its card has one, else the
/// main pane. The add flow is drawn over the main pane, so a press goes to it
/// first, and to nothing when it shows another phase. A dialog of a message
/// request covers the main pane too.
fn place(shell: &Shell) -> Option<Place<'_>> {
    if shell.add.is_some() {
        card_place(shell)
    } else {
        main_place(shell).filter(|_| shell.request_ask.is_none())
    }
}

/// The comparison that waits for the answer of the operation `op`, wherever
/// it is: a dialog drawn over the main pane does not hide it.
fn waiting(shell: &Shell, op: Op) -> Option<Place<'_>> {
    card_place(shell)
        .into_iter()
        .chain(main_place(shell))
        .find(|place| place.check == Check::Checking(op))
}

/// This shell with the comparison `check` at `site`, and, in the main pane, the
/// number `number`.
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
        Site::Refused => add::comparing(&mut next, check, number),
        Site::Details => {
            if let Main::Contact(details) = &mut next.main {
                details.check = check;
                if let Some(number) = number {
                    details.number = number;
                }
            }
        }
        Site::Request => next.change_chosen(|chosen| {
            chosen.check = check;
            if let Some(number) = number {
                chosen.number = number;
            }
        }),
    }
    next
}

/// Whether the request on the page asks for a comparison: its keys are marked
/// as changed.
fn asks_to_compare(shell: &Shell) -> bool {
    shell
        .chosen_request()
        .is_some_and(|chosen| chosen.line.trust == RequestTrust::KeysChanged)
}

/// "Type …’s number" or "Verify …". The main pane computes the number first,
/// unless it holds it. "Compare number" over a paused conversation opens
/// the details of its contact with the comparison. After an add that was refused
/// for changed keys it opens on the message request of that person.
pub(super) fn open(shell: &Shell) -> Step {
    if let Some(account) = shell.add_compares() {
        return requests::compare_first(shell, account);
    }
    if shell.add.is_none()
        && let Main::Conversation(chat) = &shell.main
    {
        let (details, _) = super::details::open_unread(shell, chat.with)?;
        return open(&details);
    }
    let place = place(shell).ok_or(Refusal::Unexpected)?;
    if place.site == Site::Request && !asks_to_compare(shell) {
        return Err(Refusal::Unexpected);
    }
    match place.check {
        Check::Checking(_) => return Err(Refusal::Busy),
        Check::Typing | Check::Refused(_) => return Err(Refusal::Unexpected),
        Check::Idle | Check::Done => {}
    }
    let typing = |shell: &Shell, number| with_check(shell, place.site, Check::Typing, number);
    let Some(number) = place.number else {
        return Ok((typing(shell, None), ShellEffect::None));
    };
    match number {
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

/// This shell with `trust` for `account`: in the rows of the contacts and of
/// the requests, and on the card of the added contact.
fn with_trust(mut shell: Shell, account: AccountKey, trust: Trust) -> Shell {
    for row in shell.rows_of(account) {
        row.trust = trust;
    }
    if let Some(AddFlow {
        phase: AddPhase::Added { added, .. },
        ..
    }) = shell.add.as_mut()
        && added.contact.account == account
    {
        added.contact.trust = trust;
    }
    requests::with_trust(shell, account, trust)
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
            Ok(trust) => Ok(requests::after_compare(
                with_trust(shell.clone(), account, trust),
                account,
            )),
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
            Ok(requests::after_compare(next, account))
        }
        Err(fault) if place.site == Site::Request => Ok(requests::compare_refused(shell, fault)),
        Err(fault) if place.site == Site::Refused => {
            Ok(add::compare_refused(shell, account, fault))
        }
        Err(fault) => Ok((
            with_check(shell, place.site, Check::Refused(fault), None),
            ShellEffect::None,
        )),
    }
}
