// SPDX-License-Identifier: AGPL-3.0-only
//! The alias of a contact: the dialog, the call, and what shows after it.
//!
//! The alias is for this device only: the account library keeps it in the
//! profile file and never publishes or sends it, so the contact is told
//! nothing and keeps the name it chose. Nothing is saved before "Save".
//! A text with nothing in it is refused in the dialog, with no call; the
//! library refuses a text that is too long or holds a control character. After
//! a save the list of contacts is read again, so every place shows the alias
//! the library stores.

use super::{Main, Op, Refusal, Shell, ShellEffect, Step, Subject};
use crate::port::chat::{AccountKey, AliasFault, LocalNameText};

/// The dialog of the alias of a contact, over the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alias {
    /// The dialog for the contact `with`, with the alias as it stands. `fault`
    /// says why the last save failed; the alias is as it was then, and the
    /// same button tries again.
    Asking {
        /// The contact that is aliased.
        with: Subject,
        /// Why the last save failed.
        fault: Option<AliasFault>,
    },
    /// The save of the alias of `with` runs, for the operation `op`.
    Saving {
        /// The contact that is aliased.
        with: Subject,
        /// The operation that asked.
        op: Op,
    },
}

/// Where the removal of the alias of the contact of the details is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unalias {
    /// Nothing runs and nothing was refused.
    Idle,
    /// The removal for the contact `with` runs, for the operation `op`.
    Running {
        /// The contact.
        with: AccountKey,
        /// The operation that asked.
        op: Op,
    },
    /// The last removal for the contact `with` failed; the alias is as it was,
    /// and the same row tries again.
    Refused {
        /// The contact.
        with: AccountKey,
        /// Why.
        fault: AliasFault,
    },
}

/// "Set alias" in the details: the dialog for the contact of the details.
pub(super) fn ask(shell: &Shell) -> Step {
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    let Main::Contact(details) = &shell.main else {
        return Err(Refusal::Unexpected);
    };
    let row = shell.row(details.account).ok_or(Refusal::Unexpected)?;
    Ok((
        Shell {
            alias: Some(Alias::Asking {
                with: Subject::of(row),
                fault: None,
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// "Cancel", the cross or the backdrop: nothing is saved. A save that runs
/// cannot be cancelled.
pub(super) fn cancel(shell: &Shell) -> Step {
    match shell.alias {
        Some(Alias::Asking { .. }) => Ok((
            Shell {
                alias: None,
                ..shell.clone()
            },
            ShellEffect::None,
        )),
        Some(Alias::Saving { .. }) => Err(Refusal::Busy),
        None => Err(Refusal::Unexpected),
    }
}

/// The name in the text `typed`, or `None` when nothing is in it: the spaces
/// around a name are not part of it. The one rule of a typed local name before
/// the account library checks it, for a contact and for an own device.
pub(super) fn trimmed(typed: &LocalNameText) -> Option<LocalNameText> {
    let name = typed.as_text().trim();
    (!name.is_empty()).then(|| LocalNameText::new(name.to_owned()))
}

/// "Save", with the text as typed.
pub(super) fn submit(shell: &Shell, typed: &LocalNameText) -> Step {
    let Some(Alias::Asking { with, .. }) = &shell.alias else {
        return Err(if matches!(shell.alias, Some(Alias::Saving { .. })) {
            Refusal::Busy
        } else {
            Refusal::Unexpected
        });
    };
    let mut next = shell.clone();
    let Some(name) = trimmed(typed) else {
        next.alias = Some(Alias::Asking {
            with: with.clone(),
            fault: Some(AliasFault::Empty),
        });
        return Ok((next, ShellEffect::None));
    };
    let op = next.take_op();
    next.alias = Some(Alias::Saving {
        with: with.clone(),
        op,
    });
    Ok((
        next,
        ShellEffect::SetAlias {
            op,
            with: with.account,
            name,
        },
    ))
}

/// The answer of `set_alias` of the operation `op`. Only the save that
/// waits takes it. A failure leaves the dialog open with the reason; a
/// success closes it and reads the list again. A contact the list no longer
/// holds has nobody to alias, so its dialog closes.
pub(super) fn aliased(
    shell: &Shell,
    op: Op,
    with: AccountKey,
    answer: Result<(), AliasFault>,
) -> Step {
    let subject = match &shell.alias {
        Some(Alias::Saving {
            with: held,
            op: runs,
        }) if (held.account, *runs) == (with, op) => held.clone(),
        Some(Alias::Asking { .. } | Alias::Saving { .. }) | None => {
            return Err(Refusal::Unexpected);
        }
    };
    let mut next = shell.clone();
    match answer {
        Err(fault) if shell.holds(with) => {
            next.alias = Some(Alias::Asking {
                with: subject,
                fault: Some(fault),
            });
            Ok((next, ShellEffect::None))
        }
        Ok(()) | Err(_) => {
            next.alias = None;
            Ok(next.reloading())
        }
    }
}

/// "Remove alias" in the details: the alias goes at once, with no question. A
/// contact with no alias has nothing to remove.
pub(super) fn unalias(shell: &Shell) -> Step {
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    let Main::Contact(details) = &shell.main else {
        return Err(Refusal::Unexpected);
    };
    let with = details.account;
    if shell.row(with).is_none_or(|row| row.chosen.is_none()) {
        return Err(Refusal::Unexpected);
    }
    if matches!(shell.unalias, Unalias::Running { .. }) {
        return Err(Refusal::Busy);
    }
    let mut next = shell.clone();
    let op = next.take_op();
    next.unalias = Unalias::Running { with, op };
    Ok((next, ShellEffect::ClearAlias { op, with }))
}

/// The answer of `clear_alias` of the operation `op`. Only the removal
/// that waits takes it. A failure keeps the alias and says why; a success reads
/// the list again, and the row shows the name the contact chose.
pub(super) fn removed(
    shell: &Shell,
    op: Op,
    with: AccountKey,
    answer: Result<(), AliasFault>,
) -> Step {
    if shell.unalias != (Unalias::Running { with, op }) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    match answer {
        Err(fault) if shell.holds(with) => {
            next.unalias = Unalias::Refused { with, fault };
            Ok((next, ShellEffect::None))
        }
        Ok(()) | Err(_) => {
            next.unalias = Unalias::Idle;
            Ok(next.reloading())
        }
    }
}
