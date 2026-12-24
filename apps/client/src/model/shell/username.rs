// SPDX-License-Identifier: AGPL-3.0-only
//! The page of the own username, over the Account page of the settings: the
//! username that is held, the form that changes it, and how a change ended.
//!
//! What the page and the user bar show is always what the account library
//! holds, read after the open of the page, after every change, and when the
//! daily renewal had something to send. The outcome of a call alone never says
//! that a name is published: a call can succeed by sending an older change
//! first. So a change is shown as done only when the username that was read
//! after it says so and the node confirmed it.
//!
//! The typed text goes to the library as it was typed. A change that takes a
//! name away asks first. One change runs at a time: its answer is taken only
//! for the operation that waits, and an answer that comes after the person left
//! the page changes what is held and opens no dialog.

use super::{EditState, KeepPage, Op, Page, Refusal, Shell, ShellEffect, Step, profile};
use crate::port::chat::Findable;
use crate::port::username::{
    HeldNow, KeptStep, NameRefused, NodeFault, OwnName, Standing, TypedName, UsernameFault,
    UsernameWrite, Written,
};

/// What the page knows of the own username.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameRead {
    /// The page was not opened since the shell started.
    Idle,
    /// It is read for the first time since the page opened.
    Loading,
    /// The username that is held, or none.
    Loaded(Option<OwnName>),
    /// It could not be read.
    Failed(UsernameFault),
}

/// What the form sent: the name as typed, and who can find the person by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameForm {
    /// The name as typed.
    pub typed: TypedName,
    /// Who can find the person by it.
    pub findable: Findable,
}

/// What a change does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Publishes a name while none is published, or publishes the same name
    /// for other people.
    Publish,
    /// Replaces the published name by another one.
    Rename,
    /// Stops publishing the name.
    Withdraw,
}

/// How a change ended that the node confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The name is published, and found this way.
    Published(Findable),
    /// The new name is published in the place of the old one.
    Renamed,
    /// The name is no longer published.
    Withdrawn,
}

/// Why the node did not take all of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped {
    /// It refused a part of it.
    Node(NodeFault),
    /// It refused a step that an earlier change left behind, which goes first
    /// and is about another name than the one of the form.
    Earlier(NodeFault),
    /// It does not allow the published name now, and did not take it back
    /// either: people may still find it.
    NotTakenBack,
    /// The old name is withdrawn, and the node did not take all of the new one.
    Halfway {
        /// The old name, and who could find the person by it.
        old: NameForm,
        /// The account library lets the person publish the old name again now.
        take_back: bool,
    },
}

impl Stopped {
    /// Whether the dialog of this refusal offers `way`. The same change is sent
    /// again at once only when that can help: a full name stays full, and an
    /// account with no room gets it only after weeks. A way that treats the name
    /// of the form as the refused one is offered only when it is.
    #[must_use]
    pub const fn offers(&self, way: WayOn) -> bool {
        match way {
            WayOn::Again => matches!(
                self,
                Self::Node(
                    NodeFault::NewerHeld
                        | NodeFault::TimeRefused
                        | NodeFault::NotAdmitted
                        | NodeFault::NotAccepted
                        | NodeFault::NodeLimit
                        | NodeFault::NetworkFull
                ) | Self::Earlier(
                    NodeFault::NewerHeld
                        | NodeFault::TimeRefused
                        | NodeFault::NotAdmitted
                        | NodeFault::NotAccepted
                        | NodeFault::NodeLimit
                        | NodeFault::NetworkFull
                ) | Self::NotTakenBack
            ),
            WayOn::FullOnly => matches!(self, Self::Node(NodeFault::KeyFull)),
            WayOn::OtherName => {
                matches!(
                    self,
                    Self::Node(NodeFault::KeyFull | NodeFault::NameKept) | Self::Halfway { .. }
                )
            }
            WayOn::TakeBack => matches!(
                self,
                Self::Halfway {
                    take_back: true,
                    ..
                }
            ),
        }
    }
}

/// The form of the page, and the dialog over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameEdit {
    /// The person fills the form in. `form` is what the last submit sent,
    /// shown back after a refusal; until then the form shows what is held.
    Typing {
        /// What the last submit sent.
        form: Option<NameForm>,
        /// Why the last change did not finish.
        problem: Option<UsernameFault>,
    },
    /// The person is asked whether to take the name `held` away.
    Asking {
        /// What the submit sent.
        form: NameForm,
        /// [`Change::Rename`] or [`Change::Withdraw`].
        change: Change,
        /// The name that is published now.
        held: String,
    },
    /// The change is sent, for the operation `op`.
    Sending {
        /// The operation that asked.
        op: Op,
        /// What it does.
        change: Change,
        /// What the submit sent.
        form: NameForm,
        /// What was held before it.
        before: Option<OwnName>,
    },
    /// The change ended.
    Ended(Ended),
    /// The node did not take all of the change.
    Refused {
        /// What the submit sent.
        form: NameForm,
        /// The name the node answered about.
        named: String,
        /// Why.
        why: Stopped,
    },
}

/// The page of the own username.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernamePage {
    /// The page is open over the Account page.
    pub open: bool,
    /// The username that is held.
    pub read: NameRead,
    /// The form and its dialog.
    pub edit: NameEdit,
    /// The operation whose read is waited for.
    pub asked: Option<Op>,
    /// The username typed when the account was made, until a change of the
    /// username went well. In memory only: it goes with the shell when the app
    /// locks or closes.
    pub offered: Option<TypedName>,
}

impl UsernamePage {
    /// The page while it is not open.
    #[must_use]
    pub const fn closed() -> Self {
        Self {
            open: false,
            read: NameRead::Idle,
            edit: NameEdit::EMPTY,
            asked: None,
            offered: None,
        }
    }

    /// Whether a dialog is open over the page.
    #[must_use]
    pub const fn dialog_open(&self) -> bool {
        self.open
            && matches!(
                self.edit,
                NameEdit::Asking { .. } | NameEdit::Ended(_) | NameEdit::Refused { .. }
            )
    }

    /// The username that is held, when it was read.
    #[must_use]
    pub const fn held(&self) -> Option<&OwnName> {
        match &self.read {
            NameRead::Loaded(Some(held)) => Some(held),
            NameRead::Loaded(None) | NameRead::Idle | NameRead::Loading | NameRead::Failed(_) => {
                None
            }
        }
    }

    /// The username the form starts with: the one that is published, else the
    /// one typed when the account was made, which replaced any other, else the
    /// one that is held.
    #[must_use]
    pub fn first_name(&self) -> Option<&str> {
        let published = self.held().filter(|held| held.is_published());
        published
            .map(|held| held.name.as_str())
            .or_else(|| self.offered.as_ref().map(TypedName::text))
            .or_else(|| self.held().map(|held| held.name.as_str()))
    }

    /// Why the last change did not finish, for the line or the notice that
    /// says it.
    #[must_use]
    pub const fn problem(&self) -> Option<UsernameFault> {
        match self.edit {
            NameEdit::Typing { problem, .. } => problem,
            NameEdit::Asking { .. }
            | NameEdit::Sending { .. }
            | NameEdit::Ended(_)
            | NameEdit::Refused { .. } => None,
        }
    }

    /// Whether the state of publication that is held is known to be the true
    /// one: after a fault that says that it is not known, no state is shown.
    #[must_use]
    pub const fn state_known(&self) -> bool {
        !matches!(
            self.problem(),
            Some(UsernameFault::Store | UsernameFault::Unclassified)
        )
    }

    /// The page is left. A change that runs goes on, and its answer opens no
    /// dialog.
    pub(super) fn leave(&mut self) {
        self.open = false;
        if !matches!(self.edit, NameEdit::Sending { .. }) {
            self.edit = NameEdit::EMPTY;
        }
    }
}

impl NameEdit {
    /// The form with nothing sent yet.
    const EMPTY: Self = Self::Typing {
        form: None,
        problem: None,
    };

    /// The form with what was sent, shown back.
    const fn back(form: NameForm) -> Self {
        Self::Typing {
            form: Some(form),
            problem: None,
        }
    }
}

/// The change that leads from what is held to `form`, and its call; `None`
/// when nothing is published and nothing is to be published. Another name goes
/// with the choice of the form: while the held one is being withdrawn, the
/// library has no choice left to keep for it.
fn change_to(held: Option<&OwnName>, form: &NameForm) -> Option<(Change, UsernameWrite)> {
    let publish = || UsernameWrite::Publish {
        typed: form.typed.clone(),
        findable: form.findable,
    };
    let published = held.filter(|held| held.is_published());
    match (published, form.findable) {
        (None, Findable::NotPublished) => None,
        (Some(_), Findable::NotPublished) => Some((Change::Withdraw, UsernameWrite::Withdraw)),
        (None, _) => Some((Change::Publish, publish())),
        (Some(held), _) if held.is_named_by(&form.typed) => Some((Change::Publish, publish())),
        (Some(_), _) => Some((Change::Rename, publish())),
    }
}

/// Whether the page of the username is open.
const fn require_open(shell: &Shell) -> Result<(), Refusal> {
    if shell.username.open {
        Ok(())
    } else {
        Err(Refusal::Unexpected)
    }
}

/// `next` with the username read again.
fn reading(mut next: Shell) -> (Shell, ShellEffect) {
    let op = next.take_op();
    next.username.asked = Some(op);
    (next, ShellEffect::LoadUsername { op })
}

/// `next` with what the library holds of the username: the page, the home and
/// the user bar show the same.
fn hold(next: &mut Shell, held: Option<OwnName>) {
    if let Some(me) = next.me.as_mut() {
        me.username.clone_from(&held);
    }
    next.username.read = NameRead::Loaded(held);
}

/// The way to the page, from the Account page, the form that edits the profile
/// or the home: it opens and the username is read. A change that is still sent
/// goes on.
pub(super) fn open(shell: &Shell) -> Step {
    shell.no_dialog()?;
    let mut next = shell.clone();
    match &shell.settings {
        None => next.settings = Some(KeepPage::unread(Page::Account)),
        Some(settings) if settings.page == Page::Account => {}
        Some(_) => return Err(Refusal::Unexpected),
    }
    if !matches!(next.profile.edit, EditState::Publishing { .. }) {
        next.profile.edit = EditState::Closed;
    }
    next.username.open = true;
    if matches!(next.username.edit, NameEdit::Sending { .. }) {
        return Ok((next, ShellEffect::None));
    }
    next.username.edit = NameEdit::EMPTY;
    next.username.read = NameRead::Loading;
    Ok(reading(next))
}

/// "Cancel": back to the Account page, which reads the profile again.
pub(super) fn leave(shell: &Shell) -> Step {
    require_open(shell)?;
    shell.no_dialog()?;
    let mut next = shell.clone();
    next.username.leave();
    Ok(profile::open(&next))
}

/// "Try again" after a read that failed.
pub(super) fn retry(shell: &Shell) -> Step {
    require_open(shell)?;
    if !matches!(shell.username.read, NameRead::Failed(_)) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.username.read = NameRead::Loading;
    Ok(reading(next))
}

/// The daily renewal had something to send: the username is read again, with
/// the page as it is. While a change runs, its own answer brings what is held.
pub(super) fn changed(shell: &Shell) -> (Shell, ShellEffect) {
    if matches!(shell.username.edit, NameEdit::Sending { .. }) {
        return (shell.clone(), ShellEffect::None);
    }
    reading(shell.clone())
}

/// The answer of `own_username` of the operation `op`. A read that failed
/// leaves what the page shows, unless it waited for its first read.
pub(super) fn loaded(
    shell: &Shell,
    op: Op,
    answer: Result<Option<OwnName>, UsernameFault>,
) -> Step {
    if shell.username.asked != Some(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.username.asked = None;
    match answer {
        Ok(held) => hold(&mut next, held),
        Err(fault) if shell.username.read == NameRead::Loading => {
            next.username.read = NameRead::Failed(fault);
        }
        Err(_) => {}
    }
    Ok((next, ShellEffect::None))
}

/// The form: the name as typed and the choice, or `None` when no choice was
/// made. A change that takes the published name away asks first.
pub(super) fn submit(shell: &Shell, typed: TypedName, findable: Option<Findable>) -> Step {
    require_open(shell)?;
    match shell.username.edit {
        NameEdit::Typing { .. } => {}
        NameEdit::Sending { .. } => return Err(Refusal::Busy),
        NameEdit::Asking { .. } | NameEdit::Ended(_) | NameEdit::Refused { .. } => {
            return Err(Refusal::Unexpected);
        }
    }
    if !matches!(shell.username.read, NameRead::Loaded(_)) {
        return Err(Refusal::Busy);
    }
    let findable = findable.ok_or(Refusal::Empty)?;
    if findable != Findable::NotPublished && typed.text().trim().is_empty() {
        return Err(Refusal::Empty);
    }
    let form = NameForm { typed, findable };
    let held = shell.username.held();
    let (change, _) = change_to(held, &form).ok_or(Refusal::Unexpected)?;
    if let (Change::Rename | Change::Withdraw, Some(held)) = (change, held) {
        let edit = NameEdit::Asking {
            form,
            change,
            held: held.name.clone(),
        };
        return Ok(with_edit(shell, edit));
    }
    Ok(send(shell, form))
}

/// `shell` with the form or the dialog `edit`.
fn with_edit(shell: &Shell, edit: NameEdit) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    next.username.edit = edit;
    (next, ShellEffect::None)
}

/// `form` is sent, as the change that leads to it from what is held now. When
/// nothing is left to change, the form is shown again.
fn send(shell: &Shell, form: NameForm) -> (Shell, ShellEffect) {
    let before = shell.username.held().cloned();
    let Some((change, write)) = change_to(before.as_ref(), &form) else {
        return with_edit(shell, NameEdit::EMPTY);
    };
    let mut next = shell.clone();
    let op = next.take_op();
    // A read that was asked before the change says nothing of it.
    next.username.asked = None;
    next.username.edit = NameEdit::Sending {
        op,
        change,
        form,
        before,
    };
    (next, ShellEffect::WriteUsername { op, write })
}

/// "Stop publishing" or "Change username": the one press that sends it.
pub(super) fn confirm(shell: &Shell) -> Step {
    require_open(shell)?;
    match &shell.username.edit {
        NameEdit::Asking { form, .. } => Ok(send(shell, form.clone())),
        NameEdit::Typing { .. }
        | NameEdit::Sending { .. }
        | NameEdit::Ended(_)
        | NameEdit::Refused { .. } => Err(Refusal::Unexpected),
    }
}

/// The safe answer of a dialog: its cross, its backdrop, Escape, "Cancel",
/// "Keep it published", "Close" and "Done". What was typed is shown back, but
/// after a change that ended the form shows what is held.
pub(super) fn dismiss(shell: &Shell) -> Step {
    require_open(shell)?;
    let edit = match &shell.username.edit {
        NameEdit::Asking { form, .. } | NameEdit::Refused { form, .. } => {
            NameEdit::back(form.clone())
        }
        NameEdit::Ended(_) => NameEdit::EMPTY,
        NameEdit::Typing { .. } | NameEdit::Sending { .. } => return Err(Refusal::Unexpected),
    };
    Ok(with_edit(shell, edit))
}

/// A way on from a change that the node refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WayOn {
    /// "Try again": the same change is sent again.
    Again,
    /// "Only with my full username", when the node has no room for the name.
    FullOnly,
    /// "Choose another name": the form with an empty name.
    OtherName,
    /// "Take … back": the old name is published again.
    TakeBack,
}

/// The press of `way` in the dialog of a refused change. A way that the dialog
/// does not offer is refused.
pub(super) fn way_on(shell: &Shell, way: WayOn) -> Step {
    require_open(shell)?;
    let NameEdit::Refused { form, why, .. } = &shell.username.edit else {
        return Err(Refusal::Unexpected);
    };
    if !why.offers(way) {
        return Err(Refusal::Unexpected);
    }
    match way {
        WayOn::Again => Ok(send(shell, form.clone())),
        WayOn::FullOnly => Ok(full_only(shell, form.typed.clone())),
        WayOn::OtherName => Ok(with_edit(
            shell,
            NameEdit::back(NameForm {
                typed: TypedName::new(String::new()),
                findable: form.findable,
            }),
        )),
        WayOn::TakeBack => match why {
            Stopped::Halfway { old, .. } => Ok(send(shell, old.clone())),
            Stopped::Node(_) | Stopped::Earlier(_) | Stopped::NotTakenBack => {
                Err(Refusal::Unexpected)
            }
        },
    }
}

/// "Only with my full username" for the name `typed`. The node may have taken
/// the full username before it had no room for the name: then this choice holds
/// already, nothing is sent, and the page says so.
fn full_only(shell: &Shell, typed: TypedName) -> (Shell, ShellEffect) {
    let form = NameForm {
        typed,
        findable: Findable::FullUsernameOnly,
    };
    let holds = shell.username.held().is_some_and(|held| {
        held.standing == Standing::Confirmed
            && held.findable == form.findable
            && held.is_named_by(&form.typed)
    });
    if holds {
        return with_edit(shell, NameEdit::Ended(Ended::Published(form.findable)));
    }
    send(shell, form)
}

/// The answer of `write_username` of the operation `op`. What is held is taken
/// from the read after the change, and never from its outcome.
pub(super) fn written(shell: &Shell, op: Op, answer: Written) -> Step {
    let NameEdit::Sending {
        op: waiting,
        change,
        form,
        before,
    } = &shell.username.edit
    else {
        return Err(Refusal::Unexpected);
    };
    if *waiting != op {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    let Written { outcome, held } = answer;
    if let HeldNow::Read(held) = &held {
        hold(&mut next, held.clone());
    }
    // A name used after the first run counts from now on.
    if outcome.is_ok() {
        next.username.offered = None;
    }
    next.username.edit = if !next.username.open {
        NameEdit::EMPTY
    } else if let Err(refused) = outcome {
        after_fault(refused, *change, form, before.as_ref(), &held)
    } else if let HeldNow::Read(now) = &held {
        ended(*change, form, before.as_ref(), now.as_ref()).map_or(NameEdit::EMPTY, NameEdit::Ended)
    } else {
        NameEdit::EMPTY
    };
    Ok((next, ShellEffect::None))
}

/// How a change without a fault ended, from what was held `before` it and what
/// is held `now`; `None` while the node has not confirmed it, when the page
/// says what it waits for. The typed text decides nothing here: the account
/// library alone knows which username it names.
fn ended(
    change: Change,
    form: &NameForm,
    before: Option<&OwnName>,
    now: Option<&OwnName>,
) -> Option<Ended> {
    if now.is_some_and(|now| now.standing != Standing::Confirmed) {
        return None;
    }
    let published = now.filter(|now| now.is_published());
    match change {
        Change::Withdraw => published.is_none().then_some(Ended::Withdrawn),
        Change::Publish | Change::Rename => {
            let now = published.filter(|now| now.findable == form.findable)?;
            let replaced = before.is_some_and(|old| old.is_published() && old.name != now.name);
            Some(if replaced {
                Ended::Renamed
            } else {
                Ended::Published(now.findable)
            })
        }
    }
}

/// Whether the step that the node refused for its name is the withdrawal of the
/// name held `before`: that one stays kept, and a refused publication does not.
/// When what is held was not read, a name that was published counts as one.
fn not_taken_back(before: &OwnName, now: &HeldNow) -> bool {
    match now {
        HeldNow::Read(now) => now
            .as_ref()
            .is_some_and(|now| now.kept == Some(KeptStep::Change)),
        HeldNow::NotRead => before.is_published(),
    }
}

/// Whether the name `named`, which a node refused, is the one of `form`. The
/// account library says which typed texts name the username it holds, `now`; of
/// any other username only the same text is known to name it.
fn is_the_name_of(form: &NameForm, named: &str, now: &HeldNow) -> bool {
    match now {
        HeldNow::Read(Some(now)) if now.name == named => now.is_named_by(&form.typed),
        HeldNow::Read(_) | HeldNow::NotRead => form.typed.text() == named,
    }
}

/// The form or the dialog after the change was `refused`. `before` is
/// what was held before it and `now` what is held after it.
///
/// The library sends a change that an earlier call left behind first, so an
/// answer that comes then can be about that one, and it never says that this
/// change stopped halfway. A refused step comes with its name. A rename that
/// stopped has none: the library then holds the name whose publication was
/// refused, and where what is held was not read, the answer names the name of
/// before. A name that is published after another one was withdrawn is a rename
/// for the library, but it takes no name away: its answer is told as the one of a
/// publication.
fn after_fault(
    refused: NameRefused<UsernameFault>,
    change: Change,
    form: &NameForm,
    before: Option<&OwnName>,
    now: &HeldNow,
) -> NameEdit {
    let NameRefused { fault, name } = refused;
    let (UsernameFault::Node(refusal) | UsernameFault::RenameStopped(refusal)) = fault else {
        return NameEdit::Typing {
            form: Some(form.clone()),
            problem: Some(fault),
        };
    };
    let refused_name = fault == UsernameFault::Node(NodeFault::NameKept);
    if let Some(old) = before.filter(|old| refused_name && not_taken_back(old, now)) {
        return NameEdit::Refused {
            form: form.clone(),
            named: name.map_or_else(|| old.name.clone(), |name| name.text().to_owned()),
            why: Stopped::NotTakenBack,
        };
    }
    let earlier = before.filter(|before| before.kept.is_some());
    let rename_stopped = matches!(fault, UsernameFault::RenameStopped(_));
    let halfway = rename_stopped && change == Change::Rename && earlier.is_none();
    let why = before
        .filter(|_| halfway)
        .map_or(Stopped::Node(refusal), |old| Stopped::Halfway {
            old: NameForm {
                typed: TypedName::new(old.name.clone()),
                findable: old.findable,
            },
            take_back: matches!(now, HeldNow::Read(Some(now))
                if now.name == old.name || now.rename_allowed),
        });
    let named = match (name, now) {
        (Some(name), _) => name.text().to_owned(),
        (None, HeldNow::Read(Some(now))) if rename_stopped => now.name.clone(),
        (None, HeldNow::Read(_) | HeldNow::NotRead) => {
            earlier.filter(|_| rename_stopped).map_or_else(
                || form.typed.text().to_owned(),
                |earlier| earlier.name.clone(),
            )
        }
    };
    let why = if why == Stopped::Node(refusal) && !is_the_name_of(form, &named, now) {
        Stopped::Earlier(refusal)
    } else {
        why
    };
    NameEdit::Refused {
        form: form.clone(),
        named,
        why,
    }
}
