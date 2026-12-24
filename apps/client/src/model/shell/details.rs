// SPDX-License-Identifier: AGPL-3.0-only
//! The details of one contact: who it is, how far its keys are checked, and
//! the comparison of the safety number.
//!
//! The row of the side column is the one source of the name and the trust:
//! the details hold the account only, and draw what the list says now.

use super::alias::Unalias;
use super::verify::Check;
use super::{Main, Op, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{AccountKey, NumberFault, SafetyNumber};
use crate::port::profile::{ProfileFault, ProfileView};

/// The details of the contact `account`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    /// The contact.
    pub account: AccountKey,
    /// The safety number, computed only when the person asks to compare it.
    pub number: Number,
    /// The comparison of the number.
    pub check: Check,
    /// The profile of the contact.
    pub profile: ContactProfile,
    /// The history of this chat was deleted from this page, and the person
    /// pressed nothing since.
    pub erased: bool,
}

/// The profile of the contact of the details. It is shown only as the account
/// library verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactProfile {
    /// Not asked for.
    NotAsked,
    /// The account library reads it, for the operation `op`.
    Loading(Op),
    /// The profile the library holds for the contact.
    Held(ProfileView),
    /// The library holds none.
    None,
    /// It could not be read.
    Failed(ProfileFault),
}

/// The safety number of the details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Number {
    /// Not asked for.
    Hidden,
    /// The account library computes it, for the operation `op`.
    Loading(Op),
    /// The number.
    Shown(SafetyNumber),
    /// It could not be computed.
    Failed(NumberFault),
}

impl Details {
    /// The details of `account`, with nothing computed.
    #[must_use]
    pub const fn of(account: AccountKey) -> Self {
        Self {
            account,
            number: Number::Hidden,
            check: Check::Idle,
            profile: ContactProfile::NotAsked,
            erased: false,
        }
    }
}

/// The row of a contact: its details, and the read of its profile. A row the
/// list does not hold is refused.
pub(super) fn open(shell: &Shell, account: AccountKey) -> Step {
    let (next, effect) = open_unread(shell, account)?;
    if next.main == shell.main {
        return Ok((next, effect));
    }
    Ok(show(&next, account))
}

/// The details of a contact as [`open`] opens them, with no read of the
/// profile: the caller asks for something else at the same time.
pub(super) fn open_unread(shell: &Shell, account: AccountKey) -> Step {
    if !shell.holds(account) {
        return Err(Refusal::Unexpected);
    }
    if let Main::Contact(details) = &shell.main
        && details.account == account
    {
        return Ok((shell.clone(), ShellEffect::None));
    }
    Ok((
        Shell {
            main: Main::Contact(Details::of(account)),
            unalias: match shell.unalias {
                running @ Unalias::Running { .. } => running,
                Unalias::Idle | Unalias::Refused { .. } => Unalias::Idle,
            },
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// The details of `account` over `shell`, and the read of its profile.
pub(super) fn show(shell: &Shell, account: AccountKey) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let op = next.take_op();
    next.main = Main::Contact(Details {
        profile: ContactProfile::Loading(op),
        ..Details::of(account)
    });
    (next, ShellEffect::LoadContactProfile { op, account })
}

/// The answer of `contact_profile`, of the operation `op`, for the contact
/// `account`.
pub(super) fn profile_loaded(
    shell: &Shell,
    op: Op,
    account: AccountKey,
    answer: Result<Option<ProfileView>, ProfileFault>,
) -> Step {
    let Main::Contact(details) = &shell.main else {
        return Err(Refusal::Unexpected);
    };
    if details.account != account || details.profile != ContactProfile::Loading(op) {
        return Err(Refusal::Unexpected);
    }
    let profile = match answer {
        Ok(Some(view)) => ContactProfile::Held(view),
        Ok(None) => ContactProfile::None,
        Err(fault) => ContactProfile::Failed(fault),
    };
    Ok((
        Shell {
            main: Main::Contact(Details {
                profile,
                ..details.clone()
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// The answer of `safety_number`.
pub(super) fn number_loaded(
    shell: &Shell,
    op: Op,
    account: AccountKey,
    answer: Result<SafetyNumber, NumberFault>,
) -> Step {
    if let Some(step) = super::add::number_loaded(shell, op, account, &answer) {
        return Ok(step);
    }
    let Main::Contact(details) = &shell.main else {
        return super::requests::number_loaded(shell, op, account, answer);
    };
    if details.account != account || details.number != Number::Loading(op) {
        return Err(Refusal::Unexpected);
    }
    let number = match answer {
        Ok(number) => Number::Shown(number),
        Err(fault) => Number::Failed(fault),
    };
    Ok((
        Shell {
            main: Main::Contact(Details {
                number,
                ..details.clone()
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}
