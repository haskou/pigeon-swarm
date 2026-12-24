// SPDX-License-Identifier: AGPL-3.0-only
//! The message history card of the privacy page: how full the history of this
//! device is, and how many of the newest messages each chat keeps.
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
//!
//! A save goes on when the settings close ([`Retention`]). Its answer is taken
//! without the page, and the page that opens again shows the save while it runs
//! and the failure that nobody saw.
//!
//! The choice and the number are read from the form when Save is pressed; a
//! number that is no whole number in the range is refused on the page and
//! nothing is asked of the port.

use super::{KeepPage, Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::port::space::{KeepFault, KeepNewest, Space, SpaceFault};

/// The number the field starts with when the retention is off.
pub const SUGGESTED_KEEP: u32 = 1_000;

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

/// What the shell knows of the retention without its page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retention {
    /// What the library held when the last save was asked: whether that save
    /// deleted messages. The page may have read the new setting by its end.
    was: Option<KeepNewest>,
    /// A save that the closed settings left: it runs, or it failed and nobody
    /// saw that.
    left: Option<LeftSave>,
}

/// A save without its page.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LeftSave {
    /// Where it is.
    save: Save,
    /// What the person sent.
    form: Option<Form>,
}

impl Retention {
    /// No save was asked.
    pub(super) const fn new() -> Self {
        Self {
            was: None,
            left: None,
        }
    }

    /// The settings `settings` close: a save that runs goes on, and one that
    /// failed while another page was open is said when its own page opens.
    pub(super) fn leave(&mut self, settings: KeepPage) {
        let goes_on = match settings.save {
            Save::Saving { .. } => true,
            Save::Failed(_) => settings.page != Page::Privacy,
            Save::Idle | Save::Confirming(_) | Save::Saved(_) => false,
        };
        if goes_on {
            self.left = Some(LeftSave {
                save: settings.save,
                form: settings.form,
            });
        }
    }
}

impl KeepPage {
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

/// `shell` with the settings `settings` at the privacy page, whose space is read
/// now, and after it the setting that refuses strangers. A save that closed
/// settings left is on the page again.
pub(super) fn privacy(shell: &Shell, settings: KeepPage) -> (Shell, ShellEffect) {
    let mut next = shell.clone().reading_strangers();
    let op = next.take_op();
    let mut settings = settings;
    settings.read = Read::Loading(op);
    if let Some(left) = next.retention.left.take() {
        settings.save = left.save;
        settings.form = left.form;
    }
    next.settings = Some(settings);
    (next, ShellEffect::LoadSpace { op })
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
    if let Some(keep) = asks {
        page.save = Save::Confirming(keep);
        next.settings = Some(page);
        return Ok((next, ShellEffect::None));
    }
    next.settings = Some(page);
    Ok(send(next, keep))
}

/// `next` with the retention `keep` being saved from its open page.
fn send(mut next: Shell, keep: Option<KeepNewest>) -> (Shell, ShellEffect) {
    let op = next.take_op();
    if let Some(settings) = next.settings.as_mut() {
        next.retention.was = match settings.read {
            Read::Loaded(space) => space.keep,
            Read::NotAsked | Read::Loading(_) | Read::Failed(_) => None,
        };
        settings.save = Save::Saving { op, keep };
    }
    (next, ShellEffect::SetKeep { op, keep })
}

/// "Delete older messages": the confirmed retention is saved.
pub(super) fn confirm(shell: &Shell) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    let Save::Confirming(keep) = settings.save else {
        return Err(Refusal::Unexpected);
    };
    Ok(send(shell.clone(), Some(keep)))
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

/// The answer of `set_keep` of the operation `op`, which set `keep`, with or
/// without its page. A success makes room, so the notices of a full history are
/// lifted, and an open page reads the space again; a failure leaves everything
/// as it was. The notice of a received message that was not stored goes only
/// when messages were deleted.
pub(super) fn saved(
    shell: &Shell,
    op: Op,
    keep: Option<KeepNewest>,
    answer: Result<(), KeepFault>,
) -> Step {
    let saving = Save::Saving { op, keep };
    let mut next = shell.clone();
    let open = next
        .settings
        .as_mut()
        .filter(|settings| settings.save == saving);
    let on_page = open.is_some();
    let left = next
        .retention
        .left
        .as_mut()
        .filter(|left| left.save == saving);
    let save = match (open, left) {
        (Some(settings), _) => &mut settings.save,
        (None, Some(left)) => &mut left.save,
        (None, None) => return Err(Refusal::Unexpected),
    };
    if let Err(fault) = answer {
        *save = Save::Failed(fault);
        return Ok((next, ShellEffect::None));
    }
    if keep.is_some_and(|new| deletes_now(shell.retention.was, new)) {
        next.unsaved.fewer_kept();
    }
    let mut next = next.with_room_made(None);
    if !on_page {
        next.retention.left = None;
        return Ok((next, ShellEffect::None));
    }
    let reading = next.take_op();
    if let Some(settings) = next.settings.as_mut() {
        settings.read = Read::Loading(reading);
        settings.save = Save::Saved(keep);
    }
    Ok((next, ShellEffect::LoadSpace { op: reading }))
}
