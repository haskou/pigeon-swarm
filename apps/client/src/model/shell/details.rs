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

/// The details of the contact `account`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    /// The contact.
    pub account: AccountKey,
    /// The safety number, computed only when the person asks to compare it.
    pub number: Number,
    /// The comparison of the number.
    pub check: Check,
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
        }
    }
}

/// The row of a contact: its details. A row the list does not hold is
/// refused.
pub(super) fn open(shell: &Shell, account: AccountKey) -> Step {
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

/// The answer of `safety_number`.
pub(super) fn number_loaded(
    shell: &Shell,
    op: Op,
    account: AccountKey,
    answer: Result<SafetyNumber, NumberFault>,
) -> Step {
    let Main::Contact(details) = &shell.main else {
        return Err(Refusal::Unexpected);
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
