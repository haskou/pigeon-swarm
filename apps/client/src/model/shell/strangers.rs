// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of people the person has not
//! added.
//!
//! The value shown is always the last answer of the account library, never the
//! one the person asked for: it is read again after every set, also after one
//! that failed. While a call runs the control is off and keeps the old value.
//! A value that cannot be read is shown as none, for the library refuses
//! strangers then, whatever was chosen before.

use super::{Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::StrangersFault;

/// The setting as the shell holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Strangers {
    /// What the last read answered.
    pub read: Setting,
    /// The call that runs: a read or a set.
    pub running: Option<Op>,
    /// The last choice was not saved.
    pub not_saved: bool,
    /// The value is read as soon as nothing else is asked for.
    pub due: bool,
}

/// What is known of the setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// It was not read yet.
    NotRead,
    /// The value the account library gave.
    Known(bool),
    /// It could not be read: messages of strangers may be dropped.
    Failed(StrangersFault),
}

impl Strangers {
    /// The setting before this device was asked for it.
    #[must_use]
    pub const fn unread() -> Self {
        Self {
            read: Setting::NotRead,
            running: None,
            not_saved: false,
            due: false,
        }
    }

    /// Whether the control is off: a call runs, or a read is due.
    #[must_use]
    pub const fn busy(&self) -> bool {
        self.running.is_some() || self.due
    }

    /// Whether the account library said that it refuses strangers.
    #[must_use]
    pub const fn refuses(&self) -> bool {
        matches!(self.read, Setting::Known(true))
    }
}

impl Shell {
    /// This shell with the setting read as soon as nothing else is asked for.
    pub(super) const fn reading_strangers(mut self) -> Self {
        self.strangers.due = true;
        self
    }

    /// Whether the privacy page is open.
    fn on_privacy(&self) -> bool {
        self.settings
            .as_ref()
            .is_some_and(|settings| settings.page == Page::Privacy)
    }

    /// This shell and `effect`, or the read of the setting when it is due, a page
    /// that speaks of it is open and nothing else is asked for.
    pub(super) fn with_due_strangers(mut self, effect: ShellEffect) -> (Self, ShellEffect) {
        let shown = self.on_privacy() || self.requests_pane().is_some();
        let wanted = shown && self.strangers.due && self.strangers.running.is_none();
        if effect != ShellEffect::None || !wanted {
            return (self, effect);
        }
        let op = self.take_op();
        self.strangers.due = false;
        self.strangers.running = Some(op);
        (self, ShellEffect::ReadStrangers { op })
    }
}

/// This shell with the setting set to `on`.
fn setting(shell: &Shell, on: bool) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let op = next.take_op();
    next.strangers.running = Some(op);
    (next, ShellEffect::SetStrangers { op, on })
}

/// Whether a press on the setting is taken: its page is open and no call runs.
fn takes_a_press(shell: &Shell) -> Result<(), Refusal> {
    if !shell.on_privacy() {
        return Err(Refusal::Unexpected);
    }
    if shell.strangers.busy() {
        return Err(Refusal::Busy);
    }
    Ok(())
}

/// The switch: the other value than the one that is shown.
pub(super) fn switch(shell: &Shell) -> Step {
    takes_a_press(shell)?;
    match shell.strangers.read {
        Setting::Known(on) => Ok(setting(shell, !on)),
        Setting::NotRead | Setting::Failed(_) => Err(Refusal::Unexpected),
    }
}

/// One of the two buttons that are there while the value cannot be read.
pub(super) fn choose(shell: &Shell, on: bool) -> Step {
    takes_a_press(shell)?;
    match shell.strangers.read {
        Setting::Failed(_) => Ok(setting(shell, on)),
        Setting::NotRead | Setting::Known(_) => Err(Refusal::Unexpected),
    }
}

/// The answer of `refuses_strangers` of the operation `op`.
pub(super) fn read(shell: &Shell, op: Op, answer: Result<bool, StrangersFault>) -> Step {
    if shell.strangers.running != Some(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.strangers.running = None;
    next.strangers.read = match answer {
        Ok(on) => Setting::Known(on),
        Err(fault) => Setting::Failed(fault),
    };
    Ok((next, ShellEffect::None))
}

/// The answer of `set_refuse_strangers` of the operation `op`: the value is
/// read again, whatever it was.
pub(super) fn set(shell: &Shell, op: Op, answer: Result<(), StrangersFault>) -> Step {
    if shell.strangers.running != Some(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    let reading = next.take_op();
    next.strangers.not_saved = answer.is_err();
    next.strangers.running = Some(reading);
    Ok((next, ShellEffect::ReadStrangers { op: reading }))
}
