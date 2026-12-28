// SPDX-License-Identifier: AGPL-3.0-only
//! The settings over the shell: which page is open, and the way in, from page
//! to page and out.
//!
//! What a page shows is the state of its own file. A call that runs while its
//! page closes goes on: the profile, the username, the password and the
//! retention each keep their own.

use super::{
    DeviceNaming, EditState, Form, LanguageNote, NodesPage, Read, Refusal, Save, Shell,
    ShellEffect, Step, UsernamePage, devices, keep, nodes, profile,
};

/// The page of the settings that is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// The account page: the own profile and the own username, which can be
    /// changed from it, and the account number.
    Account,
    /// The devices of the account.
    Devices,
    /// The security and recovery page: the protection of this device and the
    /// paper copy of the recovery seed.
    Security,
    /// The privacy page, with the message history.
    Privacy,
    /// The language page.
    Language,
    /// The accessibility page: where a chat names the sender.
    Accessibility,
    /// The nodes of the account, and the way to use another.
    Nodes,
}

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
    /// retention, a question of the Nodes page, the name of an own device, or a
    /// dialog of the page of the own username. The one list of the dialogs of the
    /// settings, for the shell and for the page.
    #[must_use]
    pub fn dialog_open(
        &self,
        nodes: &NodesPage,
        naming: DeviceNaming,
        username: &UsernamePage,
    ) -> bool {
        matches!(self.save, Save::Confirming(_))
            || (matches!(self.page, Page::Nodes) && nodes.question_open())
            || (matches!(self.page, Page::Devices) && naming.dialog().is_some())
            || (matches!(self.page, Page::Account) && username.dialog_open())
    }
}

impl Shell {
    /// The open page of the settings is left, for another one or with the
    /// settings: what it says of the last press is dropped. A call that runs, and
    /// each choice, stay.
    fn leave_page(&mut self) {
        self.username.leave();
        self.device_naming = self.device_naming.left();
        self.leave_security();
        self.previews = self.previews.left();
        self.senders = self.senders.left();
    }
}

/// Whether `page` is the page of the settings that is open.
pub(super) fn require_page(shell: &Shell, page: Page) -> Result<(), Refusal> {
    match &shell.settings {
        Some(settings) if settings.page == page => Ok(()),
        Some(_) | None => Err(Refusal::Unexpected),
    }
}

/// "User settings" in the user menu: the page opens and reads the space.
pub(super) fn open(shell: &Shell) -> Step {
    if shell.settings.is_some() {
        return Ok((shell.clone(), ShellEffect::None));
    }
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    Ok(keep::privacy(shell, KeepPage::unread(Page::Privacy)))
}

/// A menu item of the settings: its page opens.
pub(super) fn show(shell: &Shell, page: Page) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    let username_open = shell.username.open;
    next.leave_page();
    if let Some(open) = next.settings.as_mut() {
        open.page = page;
        // What a Cancel or a refused number left is dropped with the page; a
        // save that failed keeps its form, beside its notice.
        if page != Page::Privacy && open.save == Save::Idle {
            open.form = None;
        }
        if page == Page::Language && settings.page != Page::Language {
            open.language = LanguageNote::None;
        }
    }
    // The devices, the nodes and the profile are read each time their page
    // is opened from another page, and a press on the page that is open
    // changes nothing. The page of the own username lies over the Account
    // page, so "My account" leads back from it.
    if page == Page::Devices && settings.page != Page::Devices {
        return Ok(devices::open(&next));
    }
    if page == Page::Nodes && settings.page != Page::Nodes {
        return Ok(nodes::open(&next));
    }
    if page == Page::Account && (settings.page != Page::Account || username_open) {
        next.card = next.card.at_open();
        return Ok(profile::open(&next));
    }
    // The settings may have opened at another page: the space is read when the
    // privacy page is first opened, and again after a read that failed.
    // The setting that refuses strangers is read each time.
    if page == Page::Privacy && settings.page != Page::Privacy {
        if let Some(open) = next.settings.clone()
            && matches!(open.read, Read::NotAsked | Read::Failed(_))
        {
            return Ok(keep::privacy(&next, open));
        }
        return Ok((next.reading_strangers(), ShellEffect::None));
    }
    Ok((next, ShellEffect::None))
}

/// "Back to chats": the page closes. What was being saved is saved still.
pub(super) fn close(shell: &Shell) -> Step {
    let mut next = shell.clone();
    let settings = next.settings.take().ok_or(Refusal::Unexpected)?;
    next.retention.leave(settings);
    if !matches!(next.profile.edit, EditState::Publishing { .. }) {
        next.profile.edit = EditState::Closed;
    }
    next.leave_page();
    Ok((next, ShellEffect::None))
}
