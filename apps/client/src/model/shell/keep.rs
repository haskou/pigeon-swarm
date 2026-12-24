// SPDX-License-Identifier: AGPL-3.0-only
//! The settings page and its message history card: how full the history of
//! this device is, and how many of the newest messages each chat keeps.
//!
//! The retention is a count of messages, never a time: the account library
//! keeps the newest `N` messages of each chat, `N` from 100 to 100,000, or
//! deletes nothing on its own (the default). Turning it on or lowering the
//! count deletes older messages at once, so those two ask first; raising it or
//! turning it off deletes nothing and does not. The confirmation names the
//! number the person typed and never a count of messages that will go: the
//! library gives the size of the history in bytes only.
//!
//! The page reads the space once when it first opens, again after a save, and
//! when it is opened again after a read that failed.
//! The choice and the number are read from the form when Save is pressed; a
//! number that is no whole number in the range is refused on the page and
//! nothing is asked of the port.

use super::{
    EditState, LanguageNote, NodesPage, Op, Page, Refusal, Shell, ShellEffect, Step, UsernamePage,
};
use crate::port::space::{KeepFault, KeepNewest, Space, SpaceFault};

/// The number the field starts with when the retention is off.
pub const SUGGESTED_KEEP: u32 = 1_000;

/// The settings page, over the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepPage {
    /// What the card reads from the library.
    pub read: Read,
    /// What the person sent with Save last; with `None` the form shows what
    /// the library holds. Dropped when the page is left after a Cancel or a
    /// refused number; a save that failed keeps it, beside its notice.
    pub form: Option<Form>,
    /// Where the saving is.
    pub save: Save,
    /// The page of the settings that is open.
    pub page: Page,
    /// What the language page says of the last choice.
    pub language: LanguageNote,
}

/// The space and the retention, as the library gave them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// The privacy page was not opened yet, so nothing was asked.
    NotAsked,
    /// They are being read, for the operation `op`.
    Loading(Op),
    /// They were read.
    Loaded(Space),
    /// They could not be read.
    Failed(SpaceFault),
}

/// The two choices of the card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Keep every message: nothing is deleted on its own.
    All,
    /// Keep only the newest messages of each chat.
    Newest,
}

/// What Save sent: the choice, the number as typed, and whether the number was
/// refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// The choice.
    pub choice: Choice,
    /// The number as typed, shown back in the field.
    pub typed: String,
    /// The number is no whole number from 100 to 100,000.
    pub invalid: bool,
}

/// Where the saving of the retention is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Save {
    /// Nothing is being saved.
    Idle,
    /// The person is asked to confirm the retention `keep`, which deletes.
    Confirming(KeepNewest),
    /// The setting `keep` is being saved, for the operation `op`.
    Saving {
        /// The operation that asked.
        op: Op,
        /// What is saved: `None` keeps every message.
        keep: Option<KeepNewest>,
    },
    /// The setting `keep` was saved.
    Saved(Option<KeepNewest>),
    /// The setting was not saved; nothing changed.
    Failed(KeepFault),
}

impl KeepPage {
    /// The settings as they open at `page`, with the space not asked for.
    pub(super) const fn unread(page: Page) -> Self {
        Self {
            read: Read::NotAsked,
            form: None,
            save: Save::Idle,
            page,
            language: LanguageNote::None,
        }
    }

    /// `true` while a dialog is open over the settings: the confirmation of a
    /// retention, the question about a new node on the Nodes page, or a dialog
    /// of the page of the own username. The one list of the dialogs of the
    /// settings, for the shell and for the page.
    #[must_use]
    pub const fn dialog_open(&self, nodes: &NodesPage, username: &UsernamePage) -> bool {
        matches!(self.save, Save::Confirming(_))
            || (matches!(self.page, Page::Nodes) && nodes.dialog.is_some())
            || (matches!(self.page, Page::Account) && username.dialog_open())
    }

    /// What the form shows now: what Save sent last, else what the library
    /// holds. `None` while neither is known: a form drawn then would show a
    /// choice that may not be the setting, and lose the one made on it.
    #[must_use]
    pub fn shown_form(&self) -> Option<Form> {
        if self.form.is_some() {
            return self.form.clone();
        }
        let Read::Loaded(space) = self.read else {
            return None;
        };
        Some(match space.keep {
            Some(keep) => Form {
                choice: Choice::Newest,
                typed: keep.rows().to_string(),
                invalid: false,
            },
            None => Form {
                choice: Choice::All,
                typed: SUGGESTED_KEEP.to_string(),
                invalid: false,
            },
        })
    }
}

/// Whether setting the retention to `new` deletes messages now: only when it
/// was off, or when `new` is lower than what it was. The one rule of the
/// confirmation.
#[must_use]
pub fn deletes_now(current: Option<KeepNewest>, new: KeepNewest) -> bool {
    current.is_none_or(|current| new.rows() < current.rows())
}

/// The whole number in `typed`: digits only, or digits in groups of three
/// split by one comma, point, space or no-break space, as a language writes
/// 1,000 and 1.000. `None` for anything else, a number past `u32` included.
#[must_use]
pub fn parse_count(typed: &str) -> Option<u32> {
    const SEPARATORS: [char; 5] = [',', '.', ' ', '\u{a0}', '\u{202f}'];
    let typed = typed.trim();
    let separator = typed
        .chars()
        .find(|character| SEPARATORS.contains(character));
    let digits = match separator {
        None => typed.to_owned(),
        Some(separator) => {
            let mut groups = typed.split(separator);
            let first = groups.next()?;
            let rest: Vec<&str> = groups.collect();
            if first.is_empty() || first.len() > 3 || rest.iter().any(|group| group.len() != 3) {
                return None;
            }
            std::iter::once(first).chain(rest).collect()
        }
    };
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// "User settings" in the user menu: the page opens and reads the space.
pub(super) fn open(shell: &Shell) -> Step {
    if shell.settings.is_some() {
        return Ok((shell.clone(), ShellEffect::None));
    }
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    Ok(privacy(shell, KeepPage::unread(Page::Privacy)))
}

/// `shell` with the settings `settings`, whose space is read now, and after it
/// the setting that refuses strangers.
pub(super) fn privacy(shell: &Shell, settings: KeepPage) -> (Shell, ShellEffect) {
    let mut next = shell.clone().reading_strangers();
    let op = next.take_op();
    next.settings = Some(KeepPage {
        read: Read::Loading(op),
        ..settings
    });
    (next, ShellEffect::LoadSpace { op })
}

/// "Back to chats": the page closes. What was being saved is saved still.
pub(super) fn close(shell: &Shell) -> Step {
    if shell.settings.is_none() {
        return Err(Refusal::Unexpected);
    }
    let mut next = Shell {
        settings: None,
        ..shell.clone()
    };
    if !matches!(next.profile.edit, EditState::Publishing { .. }) {
        next.profile.edit = EditState::Closed;
    }
    next.username.leave();
    next.leave_security();
    Ok((next, ShellEffect::None))
}

/// The answer of `history_space` of the operation `op`.
pub(super) fn space_loaded(shell: &Shell, op: Op, answer: Result<Space, SpaceFault>) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    if settings.read != Read::Loading(op) {
        return Err(Refusal::Unexpected);
    }
    let read = match answer {
        Ok(space) => Read::Loaded(space),
        Err(fault) => Read::Failed(fault),
    };
    Ok((
        Shell {
            settings: Some(KeepPage {
                read,
                ..settings.clone()
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// Save: the choice and the number as typed. A number that is no whole number
/// from 100 to 100,000 stays on the page with its error. A retention that
/// deletes asks first; any other is saved.
pub(super) fn submit(shell: &Shell, choice: Choice, typed: &str) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    let Read::Loaded(space) = settings.read else {
        return Err(Refusal::Busy);
    };
    if matches!(settings.save, Save::Saving { .. } | Save::Confirming(_)) {
        return Err(Refusal::Busy);
    }
    let mut next = shell.clone();
    let mut form = Form {
        choice,
        typed: typed.to_owned(),
        invalid: false,
    };
    let keep = match choice {
        Choice::All => None,
        Choice::Newest => {
            let Some(keep) = parse_count(typed).and_then(|rows| KeepNewest::new(rows).ok()) else {
                form.invalid = true;
                next.settings = Some(KeepPage {
                    form: Some(form),
                    save: Save::Idle,
                    ..settings.clone()
                });
                return Ok((next, ShellEffect::None));
            };
            Some(keep)
        }
    };
    let mut page = KeepPage {
        form: Some(form),
        ..settings.clone()
    };
    let asks = keep.filter(|keep| deletes_now(space.keep, *keep));
    let effect = if let Some(keep) = asks {
        page.save = Save::Confirming(keep);
        ShellEffect::None
    } else {
        let op = next.take_op();
        page.save = Save::Saving { op, keep };
        ShellEffect::SetKeep { op, keep }
    };
    next.settings = Some(page);
    Ok((next, effect))
}

/// "Delete older messages": the confirmed retention is saved.
pub(super) fn confirm(shell: &Shell) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    let Save::Confirming(keep) = settings.save else {
        return Err(Refusal::Unexpected);
    };
    let mut next = shell.clone();
    let op = next.take_op();
    next.settings = Some(KeepPage {
        save: Save::Saving {
            op,
            keep: Some(keep),
        },
        ..settings.clone()
    });
    Ok((
        next,
        ShellEffect::SetKeep {
            op,
            keep: Some(keep),
        },
    ))
}

/// "Cancel" in the confirmation: nothing is saved.
pub(super) fn cancel(shell: &Shell) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    if !matches!(settings.save, Save::Confirming(_)) {
        return Err(Refusal::Unexpected);
    }
    Ok((
        Shell {
            settings: Some(KeepPage {
                save: Save::Idle,
                ..settings.clone()
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// The answer of `set_keep` of the operation `op`, which set `keep`. A
/// success makes room, so the notices of a full history are lifted, and the
/// space is read again; a failure leaves everything as it was. The notice of a
/// received message that was not stored goes only when messages were deleted.
pub(super) fn saved(
    shell: &Shell,
    op: Op,
    keep: Option<KeepNewest>,
    answer: Result<(), KeepFault>,
) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    if settings.save != (Save::Saving { op, keep }) {
        return Err(Refusal::Unexpected);
    }
    let Err(fault) = answer else {
        let mut next = shell.clone().with_room_made(None);
        let was = match settings.read {
            Read::Loaded(space) => space.keep,
            Read::NotAsked | Read::Loading(_) | Read::Failed(_) => None,
        };
        if keep.is_some_and(|new| deletes_now(was, new)) {
            next.unsaved.fewer_kept();
        }
        let reading = next.take_op();
        next.settings = Some(KeepPage {
            read: Read::Loading(reading),
            save: Save::Saved(keep),
            ..settings.clone()
        });
        return Ok((next, ShellEffect::LoadSpace { op: reading }));
    };
    Ok((
        Shell {
            settings: Some(KeepPage {
                save: Save::Failed(fault),
                ..settings.clone()
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}
