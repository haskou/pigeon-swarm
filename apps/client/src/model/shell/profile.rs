// SPDX-License-Identifier: AGPL-3.0-only
//! The own profile of the Account page: the display name and the bio the
//! account signed last, and the form that edits them.
//!
//! The page reads the profile each time it is opened from another page, and
//! when a refused save is cancelled: the account library may hold another
//! version by then, its own unsent one or a newer one of another device. A save
//! publishes the whole next version: what was typed is handed to the account
//! library as typed, which checks it and refuses what its rules refuse; the
//! model checks nothing and keeps what was typed when the save is refused. A
//! profile read or saved is shown only as the account library gave it back, and
//! a picture is only a state, never bytes. An answer that is not the one the
//! page waits for is refused.

use super::{Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};

/// What the Account page knows of the own profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileRead {
    /// The page was not opened since the shell started: it waits for nothing.
    Idle,
    /// The profile is read, for the operation `op`.
    Loading(Op),
    /// The profile the account signed last, or none before the first one.
    Loaded(Option<ProfileView>),
    /// The profile could not be read.
    Failed(ProfileFault),
}

/// The form that edits the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditState {
    /// The form is closed.
    Closed,
    /// The person edits. `typed` is what the last save sent, shown back after
    /// a refusal; until then the form shows the profile that is held.
    Editing {
        /// What the last save sent.
        typed: Option<ProfileEntry>,
        /// Why the last save did not finish.
        problem: Option<ProfileFault>,
    },
    /// The next version is signed and published, for the operation `op`.
    Publishing {
        /// The operation that asked.
        op: Op,
        /// What was sent.
        entry: ProfileEntry,
    },
}

/// The own profile of the Account page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePage {
    /// The profile that is held.
    pub read: ProfileRead,
    /// The form that edits it.
    pub edit: EditState,
}

impl ProfilePage {
    /// The page while it is not open: it shows nothing and waits for nothing.
    #[must_use]
    pub const fn closed() -> Self {
        Self {
            read: ProfileRead::Idle,
            edit: EditState::Closed,
        }
    }
}

/// Whether the Account page is the page of the settings that is open.
fn require_page(shell: &Shell) -> Result<(), Refusal> {
    match &shell.settings {
        Some(page) if page.page == Page::Account => Ok(()),
        Some(_) | None => Err(Refusal::Unexpected),
    }
}

/// The profile is read and the form closes: the Account page opens from the
/// menu, or asks again. A save that is still running keeps running.
pub(super) fn open(shell: &Shell) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let op = next.take_op();
    next.profile.read = ProfileRead::Loading(op);
    if !matches!(next.profile.edit, EditState::Publishing { .. }) {
        next.profile.edit = EditState::Closed;
    }
    (next, ShellEffect::LoadProfile { op })
}

/// "Try again" after a read that failed: the profile is read again, for a new
/// operation. Refused in any other state of the page.
pub(super) fn retry(shell: &Shell) -> Step {
    require_page(shell)?;
    if !matches!(shell.profile.read, ProfileRead::Failed(_)) {
        return Err(Refusal::Unexpected);
    }
    Ok(open(shell))
}

/// The answer of `own_profile` of the operation `op`. The user bar shows the
/// name of the profile that was read.
pub(super) fn loaded(
    shell: &Shell,
    op: Op,
    answer: Result<Option<ProfileView>, ProfileFault>,
) -> Step {
    if shell.profile.read != ProfileRead::Loading(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.profile.read = match answer {
        Ok(profile) => {
            name_user_bar(&mut next, profile.as_ref());
            ProfileRead::Loaded(profile)
        }
        Err(fault) => ProfileRead::Failed(fault),
    };
    Ok((next, ShellEffect::None))
}

/// The user bar shows the name of the own profile `held`, or none.
fn name_user_bar(shell: &mut Shell, held: Option<&ProfileView>) {
    if let Some(me) = shell.me.as_mut() {
        me.name = held.and_then(ProfileView::own_name);
    }
}

/// "Edit profile": the form opens over the profile that is held. Refused while
/// the profile is not read, and while the form is open.
pub(super) fn edit(shell: &Shell) -> Step {
    require_page(shell)?;
    if !matches!(shell.profile.read, ProfileRead::Loaded(_)) {
        return Err(Refusal::Busy);
    }
    if shell.profile.edit != EditState::Closed {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.profile.edit = EditState::Editing {
        typed: None,
        problem: None,
    };
    Ok((next, ShellEffect::None))
}

/// "Cancel": the form closes and what was typed goes. After a refused save the
/// profile is read again, so that the page and the next edit start from the
/// version the account library holds now. Refused while a save runs.
pub(super) fn cancel(shell: &Shell) -> Step {
    match shell.profile.edit {
        EditState::Editing {
            problem: Some(_), ..
        } => Ok(open(shell)),
        EditState::Editing { problem: None, .. } => {
            let mut next = shell.clone();
            next.profile.edit = EditState::Closed;
            Ok((next, ShellEffect::None))
        }
        EditState::Publishing { .. } => Err(Refusal::Busy),
        EditState::Closed => Err(Refusal::Unexpected),
    }
}

/// "Save": what was typed is published as the next version, as typed.
pub(super) fn submit(shell: &Shell, entry: &ProfileEntry) -> Step {
    match shell.profile.edit {
        EditState::Editing { .. } => {
            let mut next = shell.clone();
            let op = next.take_op();
            next.profile.edit = EditState::Publishing {
                op,
                entry: entry.clone(),
            };
            Ok((
                next,
                ShellEffect::PublishProfile {
                    op,
                    entry: entry.clone(),
                },
            ))
        }
        EditState::Publishing { .. } => Err(Refusal::Busy),
        EditState::Closed => Err(Refusal::Unexpected),
    }
}

/// The answer of `publish_profile` of the operation `op`. The profile the
/// library gives back is the one that is shown from now on, and the user bar
/// shows its name.
pub(super) fn published(shell: &Shell, op: Op, answer: Result<ProfileView, ProfileFault>) -> Step {
    let EditState::Publishing { op: waiting, entry } = &shell.profile.edit else {
        return Err(Refusal::Unexpected);
    };
    if *waiting != op {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    match answer {
        Ok(view) => {
            name_user_bar(&mut next, Some(&view));
            next.profile.read = ProfileRead::Loaded(Some(view));
            next.profile.edit = EditState::Closed;
        }
        Err(fault) => {
            next.profile.edit = EditState::Editing {
                typed: Some(entry.clone()),
                problem: Some(fault),
            };
        }
    }
    Ok((next, ShellEffect::None))
}
