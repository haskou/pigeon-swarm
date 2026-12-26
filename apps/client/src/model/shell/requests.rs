// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests: the list, the request the person chose, and the
//! comparison of its number. The accept and the deletion are in [`ask`], the
//! messages of the requests in [`texts`].
//!
//! The list is what the account library holds. One read runs at a time; one
//! asked for meanwhile runs after it ([`Overtaken`]). The answer of an older
//! read never replaces that of a newer one.
//! The chosen request is known by its account and the time it was first seen,
//! so a request that left the list is never replaced by another one.

pub mod ask;
pub mod texts;

pub use ask::RequestAsk;
pub(super) use ask::{
    accepted, ask_accept, ask_delete, ask_delete_all, ask_delete_unreadable, cancel, confirm,
    deleted, many_deleted,
};
pub use texts::{First, Texts};

use super::details::Number;
use super::verify::Check;
use super::{Cuts, Full, Main, Op, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, ListFault, MessageText, NumberFault, RequestKey,
    RequestLine, RequestList, RequestSet, RequestTrust, RequestsDeleted, SafetyNumber, Trust,
    UnreadableKey,
};

/// What overtook a read that runs. The list is read once more in both cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overtaken {
    /// The runtime said that the requests may have changed. The answer is an
    /// older state of the store, and it is shown: people from outside cause
    /// this event, and a dropped answer would let them keep the list away.
    ByEvent,
    /// This app accepted, deleted, added or compared. The answer is dropped,
    /// so no row that went comes back.
    ByAct,
}

/// The list of message requests as the shell holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requests {
    /// The list read last; `None` before the first read ended well.
    pub list: Option<RequestList>,
    /// The read that runs.
    pub loading: Option<Op>,
    /// The list is read once more: after the read that runs, or after the
    /// contacts when they are read first.
    pub again: Option<Overtaken>,
    /// A request became a contact: the contacts are read after this list.
    pub contacts_due: bool,
    /// Why the last read failed; the list of the read before stays.
    pub fault: Option<ListFault>,
}

impl Requests {
    /// The list before this device was asked for it.
    #[must_use]
    pub const fn unread() -> Self {
        Self {
            list: None,
            loading: None,
            again: None,
            contacts_due: false,
            fault: None,
        }
    }

    /// The requests that can be shown.
    #[must_use]
    pub fn rows(&self) -> &[RequestLine] {
        self.list.as_ref().map_or(&[], |list| &list.rows)
    }

    /// How many requests this device cannot read.
    #[must_use]
    pub fn unreadable(&self) -> usize {
        self.list.as_ref().map_or(0, |list| list.unreadable)
    }

    /// Those of them that a deletion can be asked for.
    #[must_use]
    pub fn deletable(&self) -> &[UnreadableKey] {
        self.list.as_ref().map_or(&[], |list| &list.deletable)
    }

    /// The first list, as the store gave it.
    pub(super) fn first(answer: Result<RequestList, ListFault>) -> Self {
        let (list, fault) = match answer {
            Ok(list) => (Some(list), None),
            Err(fault) => (None, Some(fault)),
        };
        Self {
            list,
            fault,
            ..Self::unread()
        }
    }

    /// Whether `answer` is the list that is shown, with no fault.
    pub(super) fn shows(&self, answer: &Result<RequestList, ListFault>) -> bool {
        self.fault.is_none() && answer.as_ref().ok() == self.list.as_ref()
    }

    /// How many requests wait, for the entry in the side column. `None` while
    /// that is not known: before the first read, after a read that failed, and
    /// when the only requests are ones this device cannot read.
    #[must_use]
    pub fn waiting(&self) -> Option<usize> {
        let list = self.list.as_ref().filter(|_| self.fault.is_none())?;
        if list.rows.is_empty() && list.unreadable > 0 {
            return None;
        }
        Some(list.rows.len())
    }

    /// Whether the page has something to show: a list, a read that runs, or
    /// why one failed. Before the store was read it has not.
    #[must_use]
    pub const fn known(&self) -> bool {
        self.list.is_some() || self.fault.is_some() || self.loading.is_some()
    }

    /// Whether the number of a request of the list was compared.
    #[must_use]
    pub fn any_compared(&self) -> bool {
        self.rows()
            .iter()
            .any(|row| row.trust == RequestTrust::Compared)
    }

    /// Whether one of `requests` can still be on the list. A key of a request
    /// that cannot be read says nothing about a later list, so then it is
    /// whether the list has any that can be deleted.
    fn may_hold(&self, requests: &RequestSet) -> bool {
        match requests {
            RequestSet::Listed(keys) => self.rows().iter().any(|row| keys.contains(&row.key())),
            RequestSet::Unreadable(_) => !self.deletable().is_empty(),
        }
    }

    /// Drops `requests` after their deletion came to `done`. A row that is none
    /// of them stays.
    fn forget_many(&mut self, requests: &RequestSet, done: RequestsDeleted) {
        let Some(list) = &mut self.list else {
            return;
        };
        match requests {
            RequestSet::Listed(keys) => list.rows.retain(|row| !keys.contains(&row.key())),
            RequestSet::Unreadable(keys) => {
                list.deletable.retain(|key| !keys.contains(key));
                list.unreadable = list.unreadable.saturating_sub(done.deleted);
            }
        }
        list.unreadable = list.unreadable.max(done.unreadable);
    }

    /// The request of `account`.
    pub(super) fn row(&self, account: AccountKey) -> Option<&RequestLine> {
        self.rows().iter().find(|row| row.account == account)
    }

    /// Drops the request of `account`.
    fn forget(&mut self, account: AccountKey) {
        if let Some(list) = &mut self.list {
            list.rows.retain(|row| row.account != account);
        }
    }
}

/// The page of the message requests, in the main pane.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestsPane {
    /// The request the person chose. In a box: most states of the shell have
    /// none.
    pub chosen: Option<Box<Chosen>>,
    /// What the last action came to, until the next choice.
    pub said: Option<Said>,
    /// An accept found no room in the history: the page says so, until there is
    /// room or the person goes on to something else.
    pub full: bool,
    /// The first line of each request read since the page opened.
    pub firsts: Vec<First>,
    /// The request whose messages are being read.
    pub reading: Option<(Op, RequestKey)>,
}

impl RequestsPane {
    /// The notice of a full history, when the page shows it.
    #[must_use]
    pub fn full_notice(&self) -> Option<Full> {
        self.full.then_some(Full::Accept)
    }
}

/// The request the person chose, with the comparison of its number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// The request, as the list read last says.
    pub line: RequestLine,
    /// The safety number, computed only when the person asks to compare it.
    pub number: Number,
    /// The comparison of the number.
    pub check: Check,
    /// Its messages.
    pub texts: Texts,
    /// They are read as soon as nothing else is asked for.
    pub due: bool,
    /// How much of each of them is drawn.
    pub cuts: Cuts,
}

impl Chosen {
    /// The request `line`, with nothing compared.
    const fn of(line: RequestLine) -> Self {
        Self {
            line,
            number: Number::Hidden,
            check: Check::Idle,
            texts: Texts::Reading,
            due: true,
            cuts: Cuts::new(),
        }
    }

    /// The message at `place` of those that were read.
    pub(super) fn text(&self, place: usize) -> Option<&MessageText> {
        match &self.texts {
            Texts::Held(held) => held.texts.get(place).map(|one| &one.text),
            Texts::Reading | Texts::Failed(_) => None,
        }
    }

    /// Whether "Accept" is offered: its messages were read, and its keys are
    /// not marked as changed.
    #[must_use]
    pub const fn may_accept(&self) -> bool {
        matches!(self.texts, Texts::Held(_)) && may_accept(self.line.trust, None)
    }

    /// Whether the account library compares the number now.
    #[must_use]
    pub const fn checking(&self) -> bool {
        matches!(self.check, Check::Checking(_))
    }

    /// The person did something else: a comparison that ended is said no more.
    pub(super) const fn quiet(&mut self) {
        self.cuts.quiet();
        if matches!(self.check, Check::Done) {
            self.check = Check::Idle;
        }
    }

    /// Takes `line`, the same request as the list says it now. A number shown
    /// for keys that changed since is dropped, and a comparison that is no
    /// longer asked for closes. While the keys are marked as changed no
    /// comparison counts as ended, so a list read later cannot say one did.
    fn refresh(&mut self, line: RequestLine) {
        let changed = line.trust == RequestTrust::KeysChanged;
        if changed && self.line.trust != RequestTrust::KeysChanged {
            self.number = Number::Hidden;
            self.check = Check::Idle;
        }
        if changed {
            self.quiet();
        } else {
            self.check = match self.check {
                Check::Typing => Check::Idle,
                Check::Refused(fault) if !matches!(fault, NumberFault::NotChanged) => Check::Idle,
                kept @ (Check::Idle | Check::Checking(_) | Check::Refused(_) | Check::Done) => kept,
            };
        }
        self.line = line;
    }
}

/// Whether a request of the trust `trust` can be accepted, after an accept that
/// failed with `fault`. The button, the press and the confirmation ask this one
/// rule: keys marked as changed stop an accept until the number is compared, and
/// messages that cannot be read stop it for good.
#[must_use]
pub const fn may_accept(trust: RequestTrust, fault: Option<AcceptFault>) -> bool {
    !matches!(trust, RequestTrust::KeysChanged)
        && !matches!(
            fault,
            Some(
                AcceptFault::KeysChanged
                    | AcceptFault::Unreadable
                    | AcceptFault::DeviceRemoved
                    | AcceptFault::Closed
            )
        )
}

/// What the page says after an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// The request was accepted, and what is told beside it.
    Accepted(Accepted),
    /// The request was deleted.
    Deleted,
    /// A deletion of many that found at least one of them.
    DeletedMany(RequestsDeleted),
    /// The request on the page, or each one a question was about, is not in the
    /// list any more.
    Gone,
}

impl Said {
    /// What the page says after a deletion of many that came to `done`.
    const fn of(done: RequestsDeleted) -> Self {
        if done.deleted == 0 && done.unreadable == 0 {
            Self::Gone
        } else {
            Self::DeletedMany(done)
        }
    }
}

impl Shell {
    /// The page of the requests, when the main pane shows it.
    pub(super) const fn requests_pane(&self) -> Option<&RequestsPane> {
        match &self.main {
            Main::Requests(pane) => Some(pane),
            Main::Home | Main::Contact(_) | Main::Conversation(_) => None,
        }
    }

    /// The request the page shows.
    pub(super) fn chosen_request(&self) -> Option<&Chosen> {
        self.requests_pane()?.chosen.as_deref()
    }

    /// Changes the request the page shows, when it shows one.
    pub(super) fn change_chosen(&mut self, change: impl FnOnce(&mut Chosen)) {
        if let Main::Requests(pane) = &mut self.main
            && let Some(chosen) = &mut pane.chosen
        {
            change(chosen);
        }
    }

    /// Changes the page of the requests, when the main pane shows it.
    pub(super) fn change_pane(&mut self, change: impl FnOnce(&mut RequestsPane)) {
        if let Main::Requests(pane) = &mut self.main {
            change(pane);
        }
    }

    /// This shell with the page, when it shows, on no request and saying
    /// `said`.
    fn saying(mut self, said: Said) -> Self {
        self.change_pane(|pane| *pane = pane.without_choice(Some(said)));
        self
    }

    /// This shell without the request of `account`, which is a contact now or
    /// was deleted. A read that runs may still hold it.
    pub(super) fn without_request(mut self, account: AccountKey) -> Self {
        self.requests.forget(account);
        if self.requests.loading.is_some() {
            self.requests.again = Some(Overtaken::ByAct);
        }
        self.settled()
    }

    /// This shell with the list of requests read again, after an act of this
    /// app.
    pub(super) fn reading_requests(mut self) -> (Self, ShellEffect) {
        if self.requests.loading.is_some() {
            self.requests.again = Some(Overtaken::ByAct);
            return (self, ShellEffect::None);
        }
        self.requests.again = None;
        let op = self.take_op();
        self.requests.loading = Some(op);
        (self, ShellEffect::LoadRequests { op })
    }

    /// This shell after the list of requests or the dialog over it changed: the
    /// chosen request and the dialog say what the list says now. A chosen
    /// request that left the list goes, unless its dialog is open. A question
    /// about a request whose place a newer one of the account took closes, and so
    /// does one about many of which none is left. One about many never takes
    /// another request.
    fn settled(mut self) -> Self {
        let requests = &self.requests;
        let replaced = self
            .request_ask
            .as_ref()
            .and_then(RequestAsk::asked)
            .is_some_and(|line| {
                requests
                    .row(line.account)
                    .is_some_and(|row| !row.same_request(line))
            });
        let none_left = matches!(
            &self.request_ask,
            Some(RequestAsk::DeleteMany { requests: asked, .. }) if !requests.may_hold(asked)
        );
        if replaced || none_left {
            self.request_ask = None;
            self = self.saying(Said::Gone);
        }
        let requests = &self.requests;
        if let Some(line) = self.request_ask.as_mut().and_then(RequestAsk::line_mut)
            && let Some(row) = requests.row(line.account)
            && row.same_request(line)
        {
            // The question keeps the name and the number it opened with; the rest,
            // the trust among it, is what the list says now.
            *line = RequestLine {
                name: line.name.clone(),
                number: line.number.clone(),
                ..row.clone()
            };
        }
        let Main::Requests(pane) = &mut self.main else {
            return self;
        };
        pane.firsts
            .retain(|first| requests.rows().iter().any(|row| row.key() == first.key));
        let Some(chosen) = &mut pane.chosen else {
            return self;
        };
        let row = requests
            .row(chosen.line.account)
            .filter(|row| row.same_request(&chosen.line));
        match row {
            Some(row) => chosen.refresh(row.clone()),
            None if self.request_ask.is_none() => return self.saying(Said::Gone),
            None => {}
        }
        self
    }
}

/// "Message requests" in the side column: the page, on no request. The setting
/// that refuses strangers is read with it: an empty list says when it is on. A
/// list that could not be read is read again.
pub(super) fn open(shell: &Shell) -> Step {
    let next = on_page(shell)?;
    if shell.requests.fault.is_some() && shell.requests.loading.is_none() {
        return Ok(next.reading_requests());
    }
    Ok((next, ShellEffect::None))
}

/// `shell` with the page of the requests, on no request. The list is not read.
fn on_page(shell: &Shell) -> Result<Shell, Refusal> {
    if !shell.uncovered() || !shell.requests.known() {
        return Err(Refusal::Unexpected);
    }
    let pane = shell
        .requests_pane()
        .map(|pane| pane.without_choice(None))
        .unwrap_or_default();
    let next = Shell {
        main: Main::Requests(pane),
        ..shell.clone()
    };
    Ok(next.reading_strangers())
}

/// "Try again" after the list could not be read.
pub(super) fn retry(shell: &Shell) -> Step {
    if shell.requests.loading.is_some() {
        return Err(Refusal::Busy);
    }
    if shell.requests.fault.is_none() {
        return Err(Refusal::Unexpected);
    }
    Ok(shell.clone().reading_requests())
}

/// A row of the list: its request.
pub(super) fn choose(shell: &Shell, account: AccountKey) -> Step {
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    let pane = shell.requests_pane().ok_or(Refusal::Unexpected)?;
    let line = shell.requests.row(account).ok_or(Refusal::Unexpected)?;
    if pane
        .chosen
        .as_ref()
        .is_some_and(|chosen| chosen.line.same_request(line))
    {
        return Ok((shell.clone(), ShellEffect::None));
    }
    let pane = RequestsPane {
        chosen: Some(Box::new(Chosen::of(line.clone()))),
        ..pane.without_choice(None)
    };
    Ok((
        Shell {
            main: Main::Requests(pane),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// The runtime says that the requests may have changed. `from` wrote, when the
/// runtime names an account: only the texts of that one can be others now.
pub(super) fn changed(shell: &Shell, from: Option<AccountKey>) -> Step {
    if !matches!(shell.link, super::Link::Open(_)) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    if let Some(account) = from {
        next.change_pane(|pane| pane.wrote(account));
    }
    Ok(due_after((next, ShellEffect::None)))
}

/// This shell with the requests read once more: after `effect`, which may read
/// the contacts first, and after a read of the requests that runs, whose answer
/// is shown. So the read is one, whoever asked.
pub(super) fn due_after((mut shell, effect): (Shell, ShellEffect)) -> (Shell, ShellEffect) {
    if effect == ShellEffect::None && shell.requests.loading.is_none() {
        return shell.reading_requests();
    }
    shell.requests.again.get_or_insert(Overtaken::ByEvent);
    (shell, effect)
}

/// The answer of `requests` of the operation `op`. The contacts that are due
/// are read before the requests are read once more.
pub(super) fn loaded(shell: &Shell, op: Op, answer: Result<RequestList, ListFault>) -> Step {
    if shell.requests.loading != Some(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.requests.loading = None;
    let overtaken = next.requests.again.take();
    if overtaken == Some(Overtaken::ByAct) {
        return Ok(next.reading_requests());
    }
    match answer {
        Ok(list) => {
            next.requests.list = Some(list);
            next.requests.fault = None;
        }
        Err(fault) => next.requests.fault = Some(fault),
    }
    let mut next = next.settled();
    if std::mem::take(&mut next.requests.contacts_due) {
        next.requests.again = overtaken;
        return Ok(next.reloading());
    }
    if overtaken.is_some() {
        return Ok(next.reading_requests());
    }
    Ok((next, ShellEffect::None))
}

/// The contacts were read: the requests are read if that waited for them. A
/// contact is no request, so a list that still holds one of them is read again.
pub(super) fn after_contacts(shell: Shell) -> (Shell, ShellEffect) {
    let stale = shell
        .requests
        .rows()
        .iter()
        .any(|row| shell.holds(row.account));
    let waited = shell.requests.loading.is_none() && shell.requests.again.is_some();
    if stale || waited {
        shell.reading_requests()
    } else {
        (shell, ShellEffect::None)
    }
}

/// The answer of `safety_number` of the operation `op`, for the request on the
/// page.
pub(super) fn number_loaded(
    shell: &Shell,
    op: Op,
    account: AccountKey,
    answer: Result<SafetyNumber, NumberFault>,
) -> Step {
    let waits = shell.chosen_request().is_some_and(|chosen| {
        chosen.line.account == account && chosen.number == Number::Loading(op)
    });
    if !waits {
        return Err(Refusal::Unexpected);
    }
    let number = match answer {
        Ok(number) => Number::Shown(number),
        Err(NumberFault::NotAContact) => return Ok(lost(shell)),
        Err(fault) => Number::Failed(fault),
    };
    let mut next = shell.clone();
    next.change_chosen(|chosen| chosen.number = number);
    Ok((next, ShellEffect::None))
}

/// The library holds no such request any more: the page says so, and the list
/// is read again.
fn lost(shell: &Shell) -> (Shell, ShellEffect) {
    shell.clone().saying(Said::Gone).reading_requests()
}

/// The number of the chosen request was refused, or could not be compared. A
/// refusal that says the trust is another one now reads the list again, and
/// the number is computed anew the next time.
pub(super) fn compare_refused(shell: &Shell, fault: NumberFault) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    next.change_chosen(|chosen| chosen.check = Check::Refused(fault));
    match fault {
        NumberFault::NotAContact => lost(shell),
        NumberFault::Retry | NumberFault::NotChanged => {
            next.change_chosen(|chosen| chosen.number = Number::Hidden);
            next.reading_requests()
        }
        NumberFault::Mismatch | NumberFault::Closed | NumberFault::Unclassified => {
            (next, ShellEffect::None)
        }
    }
}

/// This shell with the trust `trust` for the request of `account`, in its row
/// and on the page.
pub(super) fn with_trust(mut shell: Shell, account: AccountKey, trust: Trust) -> Shell {
    if let Some(list) = &mut shell.requests.list {
        for row in list.rows.iter_mut().filter(|row| row.account == account) {
            row.trust = RequestTrust::of(trust);
        }
    }
    shell.settled()
}

/// The list that holds `account` read again after its number was compared: the
/// requests, or the contacts.
pub(super) fn after_compare(shell: Shell, account: AccountKey) -> (Shell, ShellEffect) {
    if shell.requests.row(account).is_some() {
        shell.reading_requests()
    } else {
        shell.reloading()
    }
}

/// The request of `account` on the page, with its keys marked as changed: an
/// add of the account was refused for them. The comparison opens there, and its
/// number is what is read: the list is read after the comparison, or by "Try
/// again".
pub(super) fn compare_first(shell: &Shell, account: AccountKey) -> Step {
    let covered = Shell {
        add: None,
        ..shell.clone()
    };
    let (next, _) = choose(&on_page(&covered)?, account)?;
    super::verify::open(&next)
}
