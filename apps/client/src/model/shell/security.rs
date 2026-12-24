// SPDX-License-Identifier: AGPL-3.0-only
//! The Security and recovery page of the settings: which of its pages is open,
//! and the check of the paper copy of the recovery seed. The change of the
//! password has a model of its own ([`password`](super::password)).
//!
//! The typed seed is never here: the model says that it was sent, and the text
//! travels beside the effect ([`crate::shell_secret`]). Every submit empties the
//! field, whatever the answer: the form of each state has a key of its own
//! ([`SecurityPage::form_key`]).
//!
//! A check that the person left goes on in the account library and changes
//! nothing there. Its answer finds no operation that waits, so it is refused,
//! and the page opens at its overview: no result is kept.

use super::{ChangeState, Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::port::paper::{PaperCopy, PaperFault};

/// What the Security and recovery page shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityPage {
    /// The page itself: the protection, the seed and the account number.
    Overview,
    /// The form that takes the seed from the paper.
    Typing {
        /// The typed text is shown.
        revealed: bool,
        /// The check that ended last and what it said; `None` before the first.
        last: Option<(Op, NotRight)>,
    },
    /// The seed is being checked, for the operation `op`.
    Checking(Op),
    /// The typed seed is the one of this account.
    Right,
    /// The change of the password. Where it is stands in [`Shell::password`],
    /// because it does not end with this page.
    Password,
    /// When a new password does not help, and how to make a new account.
    Compromised(Opener),
}

/// The page that led to the one for an account that may be compromised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opener {
    /// The Security and recovery page.
    Overview,
    /// The form that changes the password.
    Password,
}

/// What the form says of the last check, when it was no match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRight {
    /// The typed seed is the one of another account.
    OtherSeed,
    /// The check letter of these groups does not fit; nothing was compared.
    Groups(Vec<u8>),
    /// The typed text is no seed; nothing was compared.
    NoSeed,
    /// The check did not run.
    NotChecked,
    /// The account is closed: nothing was checked.
    Closed,
}

impl SecurityPage {
    /// What tells one drawing of the form from the next: a submit and its
    /// answer each give a new form, so the typed text stays in none of them.
    /// Show and Hide keep the form, and with it what was typed. `None` where
    /// there is no form.
    #[must_use]
    pub fn form_key(&self) -> Option<String> {
        match self {
            Self::Typing { last: None, .. } => Some("first".to_owned()),
            Self::Typing {
                last: Some((op, _)),
                ..
            } => Some(format!("after-{op:?}")),
            Self::Checking(op) => Some(format!("checking-{op:?}")),
            Self::Overview | Self::Right | Self::Password | Self::Compromised(_) => None,
        }
    }
}

impl Shell {
    /// The Security and recovery page goes back to its overview, and what it
    /// knew is dropped, but for a change of the password that did not end or
    /// whose end nobody read.
    pub(super) fn leave_security(&mut self) {
        self.password.left(&self.security);
        self.security = SecurityPage::Overview;
    }
}

/// The form with an empty, masked field, after the check `last`.
const fn form(last: Option<(Op, NotRight)>) -> SecurityPage {
    SecurityPage::Typing {
        revealed: false,
        last,
    }
}

/// `shell` with the page at `security`.
fn at(shell: &Shell, security: SecurityPage) -> Shell {
    Shell {
        security,
        ..shell.clone()
    }
}

/// "Check my paper copy": the form opens.
pub(super) fn open(shell: &Shell) -> Step {
    require_page(shell)?;
    if shell.security != SecurityPage::Overview {
        return Err(Refusal::Unexpected);
    }
    Ok((at(shell, form(None)), ShellEffect::None))
}

/// "Back" on the form and "Done" after a match: the overview shows.
pub(super) fn leave(shell: &Shell) -> Step {
    require_page(shell)?;
    match shell.security {
        SecurityPage::Typing { .. } | SecurityPage::Checking(_) | SecurityPage::Right => {}
        SecurityPage::Overview | SecurityPage::Password | SecurityPage::Compromised(_) => {
            return Err(Refusal::Unexpected);
        }
    }
    Ok((at(shell, SecurityPage::Overview), ShellEffect::None))
}

/// "I think my account was compromised", on the page or under the form that
/// changes the password. A change that runs, and its end, stay as they are.
pub(super) fn open_compromised(shell: &Shell) -> Step {
    require_page(shell)?;
    let opener = match shell.security {
        SecurityPage::Overview => Opener::Overview,
        SecurityPage::Password if matches!(shell.password.state, ChangeState::Form { .. }) => {
            Opener::Password
        }
        SecurityPage::Password
        | SecurityPage::Typing { .. }
        | SecurityPage::Checking(_)
        | SecurityPage::Right
        | SecurityPage::Compromised(_) => return Err(Refusal::Unexpected),
    };
    let mut next = at(shell, SecurityPage::Compromised(opener));
    if opener == Opener::Password {
        next.password.cover();
    }
    Ok((next, ShellEffect::None))
}

/// "Back" on the page for an account that may be compromised.
pub(super) fn leave_compromised(shell: &Shell) -> Step {
    require_page(shell)?;
    let SecurityPage::Compromised(opener) = shell.security else {
        return Err(Refusal::Unexpected);
    };
    let back = match opener {
        Opener::Overview => SecurityPage::Overview,
        Opener::Password => SecurityPage::Password,
    };
    Ok((at(shell, back), ShellEffect::None))
}

/// Show or Hide on the field.
pub(super) fn reveal(shell: &Shell) -> Step {
    require_page(shell)?;
    let SecurityPage::Typing { revealed, last } = shell.security.clone() else {
        return Err(Refusal::Unexpected);
    };
    let revealed = !revealed;
    let next = at(shell, SecurityPage::Typing { revealed, last });
    Ok((next, ShellEffect::None))
}

/// "Check": the typed seed is on its way beside the effect. On a refusal the
/// handler drops it.
pub(super) fn submit(shell: &Shell) -> Step {
    require_page(shell)?;
    match shell.security {
        SecurityPage::Typing { .. } => {}
        SecurityPage::Checking(_) => return Err(Refusal::Busy),
        SecurityPage::Overview
        | SecurityPage::Right
        | SecurityPage::Password
        | SecurityPage::Compromised(_) => return Err(Refusal::Unexpected),
    }
    let mut next = shell.clone();
    let op = next.take_op();
    next.security = SecurityPage::Checking(op);
    Ok((next, ShellEffect::CheckPaperCopy { op }))
}

/// The answer of `check_paper_copy` of the operation `op`.
pub(super) fn checked(shell: &Shell, op: Op, answer: Result<PaperCopy, PaperFault>) -> Step {
    require_page(shell)?;
    if shell.security != SecurityPage::Checking(op) {
        return Err(Refusal::Unexpected);
    }
    let not_right = match answer {
        Ok(PaperCopy::Match) => return Ok((at(shell, SecurityPage::Right), ShellEffect::None)),
        Ok(PaperCopy::NoMatch) => NotRight::OtherSeed,
        Ok(PaperCopy::Groups(groups)) => NotRight::Groups(groups),
        Ok(PaperCopy::NotASeed) => NotRight::NoSeed,
        Err(PaperFault::NotChecked) => NotRight::NotChecked,
        Err(PaperFault::Closed) => NotRight::Closed,
    };
    let next = at(shell, form(Some((op, not_right))));
    Ok((next, ShellEffect::None))
}

/// Whether the Security and recovery page is the page of the settings that is
/// open.
pub(super) fn require_page(shell: &Shell) -> Result<(), Refusal> {
    match &shell.settings {
        Some(settings) if settings.page == Page::Security => Ok(()),
        Some(_) | None => Err(Refusal::Unexpected),
    }
}
