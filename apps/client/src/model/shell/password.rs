// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the password of this device.
//!
//! The typed passwords are never here: the model learns how the two new ones
//! look, and the texts travel beside the effect ([`crate::shell_secret`]).
//! A submit that starts a change empties the three fields. A new password that
//! is refused before anything is sent stays in them, to be corrected; at the
//! first space at an end the repeated one is emptied.
//!
//! The change does not belong to its page. It goes on when the person leaves,
//! and its end waits until it was read. Beside it stands the doubt: while it is
//! not known which password opens the account, the unlock screen says which one
//! to try first. Only a confirmed change ends the doubt; "Done" does not, and a
//! refused try puts back what was known before it.

use super::security::Opener;
use super::settings::require_page;
use super::{Op, Page, Refusal, SecurityPage, Shell, ShellEffect, Step};
use crate::model::first_run::PasswordDoubt;
use crate::port::first_run::{ProtectRefusal, UnlockFault};
use crate::port::password::{BrokenRule, ChangeFault, PasswordChanged};
use crate::secret::PasswordVerdict;

/// The change of the password, and what is known of the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPage {
    /// Where the change is.
    pub state: ChangeState,
    /// Which password opens the account.
    pub doubt: PasswordDoubt,
    /// The page said that a new password has a space at an end. The next one
    /// that has it is taken as typed. It is also the key of the repeat field,
    /// which is a new, empty one from then on.
    pub space_told: bool,
}

/// Where a change of the password is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeState {
    /// The form.
    Form {
        /// The fields whose text is shown.
        revealed: Revealed,
        /// The change whose end gave this form its new, empty fields; `None`
        /// for the fields of the first form.
        since: Option<Op>,
        /// The submit that ended last and why nothing was changed; `None`
        /// before the first.
        last: Option<(Op, NotDone)>,
    },
    /// The change runs, for the operation `op`.
    Working {
        /// The operation.
        op: Op,
        /// What was known of the password before it.
        before: PasswordDoubt,
    },
    /// The password was changed, and the person did not read it yet.
    Done,
    /// The change is not confirmed, and the person did not read it yet.
    Unsure {
        /// The account is closed, so there is no way on but a new start.
        closed: bool,
    },
}

/// A field of the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordField {
    /// The password that opens the account now.
    Current,
    /// The new password.
    New,
    /// The new password again.
    Repeat,
}

/// The fields whose text is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Revealed {
    /// The current password.
    pub current: bool,
    /// The new password.
    pub new: bool,
    /// The new password again.
    pub repeat: bool,
}

/// Why a submit changed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotDone {
    /// The two new passwords are different. Nothing was sent.
    Mismatch,
    /// The new password has a space at an end. Nothing was sent.
    EdgeSpace,
    /// The new password breaks this rule. Nothing was sent.
    Breaks(BrokenRule),
    /// The current password did not open the key file, or nothing could.
    Current(UnlockFault),
    /// The library refused the new password when it was handed on.
    New(ProtectRefusal),
    /// A cause with no words of its own.
    Other,
}

impl NotDone {
    /// The field to correct, for a submit that sent nothing: what was typed
    /// stays in the fields, and this one takes the focus. `None` after an answer
    /// of the port: the three fields are empty then.
    #[must_use]
    pub const fn to_correct(self) -> Option<PasswordField> {
        match self {
            Self::Mismatch => Some(PasswordField::Repeat),
            Self::EdgeSpace | Self::Breaks(_) => Some(PasswordField::New),
            Self::Current(_) | Self::New(_) | Self::Other => None,
        }
    }
}

impl ChangeState {
    /// The form with the fields it has since the change `since`, masked, after
    /// the submit `last`.
    const fn form(since: Option<Op>, last: Option<(Op, NotDone)>) -> Self {
        Self::Form {
            revealed: Revealed {
                current: false,
                new: false,
                repeat: false,
            },
            since,
            last,
        }
    }

    /// The first form, with nothing typed and nothing said.
    const fn first() -> Self {
        Self::form(None, None)
    }

    /// What tells one drawing of the form from the next: a change that ended
    /// gives a new form, so what was typed for it stays in none of them. Show
    /// and Hide keep the form, and so does a submit that sent nothing. `None`
    /// where there is no form.
    #[must_use]
    pub fn form_key(&self) -> Option<String> {
        match self {
            Self::Form { since: None, .. } => Some("first".to_owned()),
            Self::Form {
                since: Some(op), ..
            } => Some(format!("after-{op:?}")),
            Self::Working { .. } | Self::Done | Self::Unsure { .. } => None,
        }
    }
}

impl PasswordPage {
    /// No change was asked for, and the password is known.
    pub(super) const fn new() -> Self {
        Self {
            state: ChangeState::first(),
            doubt: PasswordDoubt::Settled,
            space_told: false,
        }
    }

    /// What a lock keeps: which password opens the account.
    pub(super) const fn after_lock(&self) -> Self {
        Self {
            doubt: self.doubt,
            ..Self::new()
        }
    }

    /// The page that `open` drew is left. A form ends with it, and with the form
    /// what it said; a change that runs, and an end nobody read, stay. A refusal
    /// that came while another page was open was not read there.
    pub(super) const fn left(&mut self, open: &SecurityPage) {
        let form = matches!(self.state, ChangeState::Form { .. });
        if form
            && matches!(
                open,
                SecurityPage::Password | SecurityPage::Compromised(Opener::Password)
            )
        {
            self.state = ChangeState::first();
            self.space_told = false;
        }
    }

    /// The form shows no text any more: another page covers it, and its fields
    /// are gone. What it said of a text that stayed in them goes too: the fields
    /// are empty when the page comes back.
    pub(super) const fn cover(&mut self) {
        if let ChangeState::Form { since, last, .. } = self.state {
            let last = match last {
                Some((_, why)) if why.to_correct().is_some() => None,
                emptied => emptied,
            };
            self.state = ChangeState::form(since, last);
        }
    }
}

impl Shell {
    /// Whether a change of the password ended not confirmed and its page is not
    /// open, so the person has to be told over another one.
    #[must_use]
    pub fn unsure_unseen(&self) -> bool {
        matches!(self.password.state, ChangeState::Unsure { .. })
            && self.security != SecurityPage::Password
    }
}

/// `shell` with the change at `state`.
fn at(shell: &Shell, state: ChangeState) -> Shell {
    let mut next = shell.clone();
    next.password.state = state;
    next
}

/// Whether the page of the password is open.
fn require_open(shell: &Shell) -> Result<(), Refusal> {
    require_page(shell, Page::Security)?;
    if shell.security == SecurityPage::Password {
        Ok(())
    } else {
        Err(Refusal::Unexpected)
    }
}

/// "Change password" on the Security and recovery page.
pub(super) fn open(shell: &Shell) -> Step {
    require_page(shell, Page::Security)?;
    if shell.security != SecurityPage::Overview {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.security = SecurityPage::Password;
    Ok((next, ShellEffect::None))
}

/// "Back" on the form and while the change runs.
pub(super) fn leave(shell: &Shell) -> Step {
    require_open(shell)?;
    let mut next = shell.clone();
    next.leave_security();
    Ok((next, ShellEffect::None))
}

/// Show or Hide on `field`.
pub(super) fn reveal(shell: &Shell, field: PasswordField) -> Step {
    require_open(shell)?;
    let mut next = shell.clone();
    let ChangeState::Form { revealed, .. } = &mut next.password.state else {
        return Err(Refusal::Unexpected);
    };
    let shown = match field {
        PasswordField::Current => &mut revealed.current,
        PasswordField::New => &mut revealed.new,
        PasswordField::Repeat => &mut revealed.repeat,
    };
    *shown = !*shown;
    Ok((next, ShellEffect::None))
}

/// "Change password" on the form. Two different new passwords, one that breaks
/// a rule and the first one with a space at an end are told and not sent, and
/// the form stays. Otherwise the passwords are on their way beside the effect,
/// and from now on nobody knows which one opens the account.
pub(super) fn submit(shell: &Shell, verdict: PasswordVerdict) -> Step {
    require_open(shell)?;
    let since = match shell.password.state {
        ChangeState::Form { since, .. } => since,
        ChangeState::Working { .. } => return Err(Refusal::Busy),
        ChangeState::Done | ChangeState::Unsure { .. } => return Err(Refusal::Unexpected),
    };
    let mut next = shell.clone();
    let op = next.take_op();
    let not_sent = match verdict {
        PasswordVerdict::Mismatch => Some(NotDone::Mismatch),
        PasswordVerdict::Breaks(rule) => Some(NotDone::Breaks(rule)),
        PasswordVerdict::EdgeSpace if !shell.password.space_told => Some(NotDone::EdgeSpace),
        PasswordVerdict::EdgeSpace | PasswordVerdict::Ready => None,
    };
    if let Some(why) = not_sent {
        next.password.space_told |= why == NotDone::EdgeSpace;
        next.password.state = ChangeState::form(since, Some((op, why)));
        return Ok((next, ShellEffect::None));
    }
    next.password.state = ChangeState::Working {
        op,
        before: shell.password.doubt,
    };
    next.password.doubt = PasswordDoubt::MayHaveChanged;
    Ok((next, ShellEffect::ChangePassword { op }))
}

/// The answer of `change_password` of the operation `op`, whatever page is
/// open.
pub(super) fn answered(
    shell: &Shell,
    op: Op,
    answer: Result<PasswordChanged, ChangeFault>,
) -> Step {
    let before = match shell.password.state {
        ChangeState::Working { op: runs, before } if runs == op => before,
        ChangeState::Working { .. }
        | ChangeState::Form { .. }
        | ChangeState::Done
        | ChangeState::Unsure { .. } => return Err(Refusal::Unexpected),
    };
    let refused = |why| (ChangeState::form(Some(op), Some((op, why))), before);
    let unsure = |closed| {
        (
            ChangeState::Unsure { closed },
            PasswordDoubt::MayHaveChanged,
        )
    };
    let (state, doubt) = match answer {
        Ok(PasswordChanged::Confirmed) => (ChangeState::Done, PasswordDoubt::Settled),
        Ok(PasswordChanged::NotConfirmed) => unsure(false),
        Err(ChangeFault::Closed) => unsure(true),
        Err(ChangeFault::Current(fault)) => refused(NotDone::Current(fault)),
        Err(ChangeFault::New(refusal)) => refused(NotDone::New(refusal)),
        Err(ChangeFault::NotChanged) => refused(NotDone::Other),
    };
    let mut next = at(shell, state);
    next.password.doubt = doubt;
    Ok((next, ShellEffect::None))
}

/// "Done": the end was read, on its page or on the notice over another one. The
/// doubt stays. The end of a closed account has no "Done".
pub(super) fn end_read(shell: &Shell) -> Step {
    match shell.password.state {
        ChangeState::Done => require_open(shell)?,
        ChangeState::Unsure { closed: false } => {}
        ChangeState::Unsure { closed: true }
        | ChangeState::Form { .. }
        | ChangeState::Working { .. } => return Err(Refusal::Unexpected),
    }
    let mut next = at(shell, ChangeState::first());
    next.password.space_told = false;
    if next.security == SecurityPage::Password {
        next.security = SecurityPage::Overview;
    }
    Ok((next, ShellEffect::None))
}
