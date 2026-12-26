// SPDX-License-Identifier: AGPL-3.0-only
//! One wrapper that makes a node or a connector fail the way a test scripts it:
//! the nth call of one operation fails, is lost after the node took it, is
//! answered in the node's place, never answers, is kept back, or is preceded by
//! a request of another device. Every other call goes to the wrapped node. The
//! directory side and the mailbox side (classes U and N) share one plan.
//!
//! The counters and the call log live in the [`FaultPlan`], which the test and
//! every connection of the wrapped connector share, so "the second publish"
//! means the second one of the whole test. A plan holds [`Rule`]s; every rule
//! that matches a call applies in order, and the first one that decides the
//! answer ends the call ([`Action::Precede`] and [`Action::Before`] only act and
//! never decide). Test support only: the unit tests of this crate
//! compile it under `cfg(test)`, and the integration tests include this file from
//! `tests/support/mod.rs`, so no product build holds it.

use std::{
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::{device::DeviceId, identity_records::device_list::RemoteDevice};
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, RecordKind},
    mailbox_id::MailboxId,
};

use pigeon_sdk::error::TransportError;

#[path = "faulty/directory.rs"]
mod directory;
#[path = "faulty/held.rs"]
pub mod held;
#[path = "faulty/mailbox.rs"]
mod mailbox;

/// A hook a rule runs before the request is forwarded.
pub type Hook = Arc<dyn Fn() + Send + Sync>;

/// What a connector opens a connection to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Connection {
    /// A class U connection to the device's own node.
    Own,
    /// A class N connection to write into another party's mailbox.
    Outbound,
    /// A directory connection.
    Directory,
}

/// The operations a rule can name; a counter of the plan exists for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Op {
    /// A directory `FetchRecord` of this kind.
    FetchRecord(RecordKind),
    /// A directory `PublishRecord` of this kind.
    PublishRecord(RecordKind),
    /// A directory `FetchBundle`.
    FetchBundle,
    /// A directory `PublishBundle`.
    PublishBundle,
    /// A directory `PublishPrekeys`.
    PublishPrekeys,
    /// A directory `PublishHandle`.
    PublishHandle,
    /// A directory `LookupHandle`.
    LookupHandle,
    /// A directory `SearchHandles`.
    SearchHandles,
    /// The dial of a connection.
    Connect(Connection),
    /// A class U `register`.
    Register,
    /// A class U `fetch`.
    Fetch,
    /// A class U `confirm`.
    Confirm,
    /// A class N `put`.
    Put,
    /// A class N `send_intro`.
    SendIntro,
    /// A class N `read_own_intro`.
    ReadIntro,
    /// A class N `confirm_own_intro`.
    ConfirmIntro,
}

impl Op {
    /// The operation of `request`; `None` for a request that fits no operation.
    fn of(request: &DirectoryRequest) -> Option<Self> {
        match request {
            DirectoryRequest::FetchRecord { kind, .. } => Some(Self::FetchRecord(*kind)),
            DirectoryRequest::PublishRecord { kind, .. } => Some(Self::PublishRecord(*kind)),
            DirectoryRequest::FetchBundle { .. } => Some(Self::FetchBundle),
            DirectoryRequest::PublishBundle(_) => Some(Self::PublishBundle),
            DirectoryRequest::PublishPrekeys(_) => Some(Self::PublishPrekeys),
            DirectoryRequest::PublishHandle { .. } => Some(Self::PublishHandle),
            DirectoryRequest::LookupHandle { .. } => Some(Self::LookupHandle),
            DirectoryRequest::SearchHandles { .. } => Some(Self::SearchHandles),
            DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => None,
        }
    }

    /// Whether the operation is a directory request.
    const fn is_directory(self) -> bool {
        match self {
            Self::FetchRecord(_)
            | Self::PublishRecord(_)
            | Self::FetchBundle
            | Self::PublishBundle
            | Self::PublishPrekeys
            | Self::PublishHandle
            | Self::LookupHandle
            | Self::SearchHandles => true,
            Self::Connect(_)
            | Self::Register
            | Self::Fetch
            | Self::Confirm
            | Self::Put
            | Self::SendIntro
            | Self::ReadIntro
            | Self::ConfirmIntro => false,
        }
    }
}

/// Which calls of the operation a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Nth {
    /// Only this call, counted from 1.
    Call(u32),
    /// This call and every later one.
    From(u32),
    /// Every call.
    Every,
}

impl Nth {
    const fn includes(self, call: u32) -> bool {
        match self {
            Self::Call(only) => call == only,
            Self::From(first) => call >= first,
            Self::Every => true,
        }
    }
}

/// How a call fails before it reaches the node.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// The call ends in this transport error.
    Transport(TransportError),
    /// A `send_intro` ends in `TicketRefused`, as a node that serves no such
    /// device does.
    TicketRefused,
}

/// What a matching rule does to the call.
#[derive(Clone)]
#[non_exhaustive]
pub enum Action {
    /// The node never sees the call; it fails this way.
    Fail(Fault),
    /// The node handles the call, and whatever it answers is dropped: the call
    /// ends in `TimedOut`.
    Lose,
    /// The node never sees the call; this is the response (directory only).
    Answer(DirectoryResponse),
    /// The call never answers.
    Delay,
    /// This request goes to the node first, and the node must take it (another
    /// device publishes first); then the call goes on (directory only).
    Precede(DirectoryRequest),
    /// This request goes to the node instead of the call, and the answer is
    /// lost: the call ends in `TimedOut` (directory only).
    Substitute(DirectoryRequest),
    /// The hook runs, then the call goes on.
    Before(Hook),
    /// A `put` or a `send_intro` is kept back and answered as stored: the
    /// sender sees a delivery, the node sees nothing.
    Hold,
}

impl Action {
    /// Whether the action can happen to a call of `op`.
    const fn fits(&self, op: Op) -> bool {
        match self {
            Self::Answer(_) | Self::Precede(_) | Self::Substitute(_) => op.is_directory(),
            Self::Hold => matches!(op, Op::Put | Op::SendIntro),
            Self::Fail(Fault::TicketRefused) => matches!(op, Op::SendIntro),
            Self::Fail(Fault::Transport(_)) | Self::Lose | Self::Delay | Self::Before(_) => true,
        }
    }
}

/// The calls of a rule: an operation, narrowed by number and by filters.
#[derive(Clone, Copy)]
pub struct When {
    op: Op,
    nth: Nth,
    after: Option<Op>,
    account: Option<[u8; 32]>,
    tag: Option<u32>,
    device: Option<DeviceId>,
}

/// One fault of a plan: which calls of which operation, and what happens.
#[derive(Clone)]
pub struct Rule {
    when: When,
    action: Action,
}

impl Rule {
    /// A rule for every call of `op` until narrowed: `Rule::on(op).call(2).lose()`.
    #[must_use]
    pub const fn on(op: Op) -> When {
        When {
            op,
            nth: Nth::Every,
            after: None,
            account: None,
            tag: None,
            device: None,
        }
    }
}

impl When {
    /// The rule of this `action`.
    ///
    /// # Panics
    /// When the action cannot happen to the operation (a directory answer on a
    /// `put`, a hold on a fetch): a test that scripts it is wrong.
    fn then(self, action: Action) -> Rule {
        assert!(
            action.fits(self.op),
            "the action does not fit the operation {:?}",
            self.op
        );
        Rule { when: self, action }
    }

    /// Whether `call`, the `number`th of its operation, is one of these, given
    /// the operations `seen` before it.
    fn matches(&self, call: &Call, number: u32, seen: &[Op]) -> bool {
        call.op == Some(self.op)
            && self.nth.includes(number)
            && self.after.is_none_or(|first| seen.contains(&first))
            && self.account.is_none_or(|id| call.account == Some(id))
            && self.tag.is_none_or(|tag| call.tag == tag)
            && self.device.is_none_or(|id| call.device == Some(id))
    }

    /// Only the `n`th call, counted from 1.
    #[must_use]
    pub const fn call(mut self, number: u32) -> Self {
        self.nth = Nth::Call(number);
        self
    }

    /// The `n`th call and every later one.
    #[must_use]
    pub const fn from(mut self, number: u32) -> Self {
        self.nth = Nth::From(number);
        self
    }

    /// Every call (the default).
    #[must_use]
    pub const fn every(mut self) -> Self {
        self.nth = Nth::Every;
        self
    }

    /// Armed only once `op` was seen before this call.
    #[must_use]
    pub const fn after(mut self, op: Op) -> Self {
        self.after = Some(op);
        self
    }

    /// Only a fetch that names `account`; a publish names no account and never
    /// matches.
    #[must_use]
    pub const fn of(mut self, account: [u8; 32]) -> Self {
        self.account = Some(account);
        self
    }

    /// Only calls of a wrapper with this tag (see [`Faulty::tagged`]).
    #[must_use]
    pub const fn tagged(mut self, tag: u32) -> Self {
        self.tag = Some(tag);
        self
    }

    /// Only a `send_intro` for this device.
    #[must_use]
    pub const fn to(mut self, device: DeviceId) -> Self {
        self.device = Some(device);
        self
    }

    /// The call fails with `error` before it reaches the node.
    #[must_use]
    pub fn fails(self, error: TransportError) -> Rule {
        self.then(Action::Fail(Fault::Transport(error)))
    }

    /// The `send_intro` ends in `TicketRefused` before it reaches the node.
    #[must_use]
    pub fn refuses_ticket(self) -> Rule {
        self.then(Action::Fail(Fault::TicketRefused))
    }

    /// The node handles the call and its answer is lost.
    #[must_use]
    pub fn lose(self) -> Rule {
        self.then(Action::Lose)
    }

    /// The call is answered with `response` and never reaches the node.
    #[must_use]
    pub fn answers(self, response: DirectoryResponse) -> Rule {
        self.then(Action::Answer(response))
    }

    /// The call never answers.
    #[must_use]
    pub fn delays(self) -> Rule {
        self.then(Action::Delay)
    }

    /// `request` goes to the node, and is taken, before the call.
    #[must_use]
    pub fn precedes(self, request: DirectoryRequest) -> Rule {
        self.then(Action::Precede(request))
    }

    /// `request` goes to the node in place of the call; the answer is lost.
    #[must_use]
    pub fn substitutes(self, request: DirectoryRequest) -> Rule {
        self.then(Action::Substitute(request))
    }

    /// `hook` runs before the call goes on.
    #[must_use]
    pub fn runs(self, hook: Hook) -> Rule {
        self.then(Action::Before(hook))
    }

    /// The `put` or `send_intro` is kept back and answered as stored.
    #[must_use]
    pub fn holds(self) -> Rule {
        self.then(Action::Hold)
    }
}

/// One call that reached a wrapper, as the plan logged it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Call {
    /// The operation; `None` for a directory request that fits none.
    pub op: Option<Op>,
    /// The tag of the wrapper that took the call (see [`Faulty::tagged`]).
    pub tag: u32,
    /// The node address the connection was opened to.
    pub address: String,
    /// The number of the connection that carried it ([`held::Held::number`]); `None` for a dial,
    /// and for a wrapper that no connector opened.
    pub connection: Option<usize>,
    /// The account a directory fetch names.
    pub account: Option<[u8; 32]>,
    /// The device a `send_intro` is for.
    pub device: Option<DeviceId>,
    /// The mailbox a `put` is for.
    pub mailbox: Option<MailboxId>,
    /// The first byte of the blob of a `put` or `send_intro`.
    pub first_byte: Option<u8>,
    /// What a `put` ended in; `None` for every other call and for a `put` that
    /// was held or never answered.
    pub outcome: Option<Result<(), TransportError>>,
}

/// A `put` a rule kept back.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HeldPut {
    /// The tag of the wrapper that held it.
    pub tag: u32,
    /// The mailbox it was meant for.
    pub mailbox: MailboxId,
    /// The sealed blob.
    pub blob: Vec<u8>,
}

/// A `send_intro` a rule kept back.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HeldIntro {
    /// The tag of the wrapper that held it.
    pub tag: u32,
    /// The device the blob is for.
    pub device: RemoteDevice,
    /// The sealed blob.
    pub blob: Vec<u8>,
}

#[derive(Default)]
struct PlanState {
    rules: Vec<Rule>,
    calls: Vec<(Op, u32)>,
    requests: Vec<DirectoryRequest>,
    log: Vec<Call>,
    held_puts: Vec<HeldPut>,
    held_intros: Vec<HeldIntro>,
    connections: held::Connections,
}

impl PlanState {
    fn calls_of(&self, op: Op) -> u32 {
        self.calls
            .iter()
            .find(|(counted, _)| *counted == op)
            .map_or(0, |(_, calls)| *calls)
    }

    fn count(&mut self, op: Op) -> u32 {
        if let Some((_, calls)) = self.calls.iter_mut().find(|(counted, _)| *counted == op) {
            *calls += 1;
            return *calls;
        }
        self.calls.push((op, 1));
        1
    }
}

/// The rules, counters and log of a test, shared by every connection it opens.
#[derive(Clone, Default)]
pub struct FaultPlan(Arc<Mutex<PlanState>>);

/// What the rules decided for one call: the effects to run in order, then the
/// first action that decides the answer, if any.
struct Verdict {
    entry: usize,
    effects: Vec<Action>,
    decision: Option<Action>,
}

impl Verdict {
    /// Runs the hooks of the matching rules.
    fn run_hooks(&self) {
        for effect in &self.effects {
            if let Action::Before(hook) = effect {
                hook();
            }
        }
    }

    fn holds(&self) -> bool {
        matches!(self.decision, Some(Action::Hold))
    }

    fn refuses_ticket(&self) -> bool {
        matches!(self.decision, Some(Action::Fail(Fault::TicketRefused)))
    }
}

impl FaultPlan {
    /// A plan with `rules` and every counter at zero.
    #[must_use]
    pub fn new(rules: impl IntoIterator<Item = Rule>) -> Self {
        let plan = Self::default();
        plan.begin(rules);
        plan
    }

    fn state(&self) -> MutexGuard<'_, PlanState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a phase: `rules` replace the old ones and every counter, the
    /// request log, the call log and the held calls return to zero. The connections stay: the
    /// program still holds them.
    pub fn begin(&self, rules: impl IntoIterator<Item = Rule>) {
        let mut state = self.state();
        *state = PlanState {
            rules: rules.into_iter().collect(),
            connections: std::mem::take(&mut state.connections),
            ..PlanState::default()
        };
    }

    /// Replaces the rules and keeps the counters, the logs and the held calls.
    pub fn set_rules(&self, rules: impl IntoIterator<Item = Rule>) {
        self.state().rules = rules.into_iter().collect();
    }

    /// How many calls of `op` reached the wrapper in this phase, whatever the
    /// rules did to them.
    #[must_use]
    pub fn calls(&self, op: Op) -> u32 {
        self.state().calls_of(op)
    }

    /// Every directory request that reached the wrapper in this phase, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<DirectoryRequest> {
        self.state().requests.clone()
    }

    /// Every call that reached a wrapper of this plan, in order.
    #[must_use]
    pub fn log(&self) -> Vec<Call> {
        self.state().log.clone()
    }

    /// Forgets the call log; counters and held calls stay.
    pub fn clear_log(&self) {
        self.state().log.clear();
    }

    /// The `put`s a rule kept back, oldest first.
    #[must_use]
    pub fn held_puts(&self) -> Vec<HeldPut> {
        self.state().held_puts.clone()
    }

    /// The `send_intro`s a rule kept back, oldest first; they are handed over
    /// and no longer held.
    #[must_use]
    pub fn take_held_intros(&self) -> Vec<HeldIntro> {
        std::mem::take(&mut self.state().held_intros)
    }

    fn note_request(&self, request: &DirectoryRequest) {
        self.state().requests.push(request.clone());
    }

    fn keep_put(&self, held: HeldPut) {
        self.state().held_puts.push(held);
    }

    fn keep_intro(&self, held: HeldIntro) {
        self.state().held_intros.push(held);
    }

    /// Records the end of the `put` that `verdict` judged.
    fn finish<T>(&self, verdict: &Verdict, result: &Result<T, TransportError>) {
        let outcome = result.as_ref().map(|_| ()).map_err(Clone::clone);
        if let Some(call) = self.state().log.get_mut(verdict.entry) {
            call.outcome = Some(outcome);
        }
    }

    /// Logs `call` and returns what the rules do to it.
    fn judge(&self, call: &Call) -> Verdict {
        let mut state = self.state();
        let mut verdict = Verdict {
            entry: state.log.len(),
            effects: Vec::new(),
            decision: None,
        };
        state.log.push(call.clone());
        let Some(op) = call.op else {
            return verdict;
        };
        let seen: Vec<Op> = state.calls.iter().map(|(counted, _)| *counted).collect();
        let number = state.count(op);
        for rule in &state.rules {
            if !rule.when.matches(call, number, &seen) {
                continue;
            }
            match &rule.action {
                Action::Precede(_) | Action::Before(_) => verdict.effects.push(rule.action.clone()),
                Action::Fail(_)
                | Action::Lose
                | Action::Answer(_)
                | Action::Delay
                | Action::Substitute(_)
                | Action::Hold => {
                    verdict.decision = verdict.decision.or_else(|| Some(rule.action.clone()));
                }
            }
        }
        verdict
    }
}

/// Runs `forward` as the verdict says: the node never sees a failed or delayed
/// call, and a lost call is run and its answer dropped. `forward` is a closure
/// so that a node whose method does its work when called, not when polled, is
/// not called at all. A held call and a ticket refusal are the caller's to
/// answer before it gets here.
async fn settle<T, E: From<TransportError>, F: Future<Output = Result<T, E>>>(
    verdict: &Verdict,
    forward: impl FnOnce() -> F,
) -> Result<T, E> {
    match &verdict.decision {
        Some(Action::Fail(Fault::Transport(error))) => Err(error.clone().into()),
        Some(Action::Lose) => {
            let _ = forward().await;
            Err(TransportError::TimedOut.into())
        }
        Some(Action::Delay) => std::future::pending().await,
        Some(
            Action::Fail(Fault::TicketRefused)
            | Action::Answer(_)
            | Action::Precede(_)
            | Action::Substitute(_)
            | Action::Before(_)
            | Action::Hold,
        )
        | None => forward().await,
    }
}

/// A node or connector `N` whose calls follow a [`FaultPlan`].
#[derive(Clone)]
pub struct Faulty<N> {
    inner: N,
    plan: FaultPlan,
    tag: u32,
    /// The connection this wrapper is, for the plan to note its end; `None` for a connector and
    /// for a node that no connector opened.
    open: Option<Arc<held::Open>>,
}

impl<N> Faulty<N> {
    /// Wraps `inner`; its calls follow `plan`.
    pub const fn new(inner: N, plan: FaultPlan) -> Self {
        Self {
            inner,
            plan,
            tag: 0,
            open: None,
        }
    }

    /// The same wrapper with `tag`, so one plan can tell the connectors of
    /// several devices apart (see [`When::tagged`]); every connection it opens
    /// carries the tag.
    #[must_use]
    pub const fn tagged(mut self, tag: u32) -> Self {
        self.tag = tag;
        self
    }

    /// The wrapped node or connector.
    pub const fn inner(&self) -> &N {
        &self.inner
    }

    /// The plan this wrapper follows.
    pub const fn plan(&self) -> &FaultPlan {
        &self.plan
    }

    /// A call of this wrapper, for the plan to log and judge.
    fn call(&self, op: Option<Op>) -> Call {
        let open = self.open.as_deref();
        Call {
            op,
            tag: self.tag,
            address: open.map_or_else(String::new, |open| open.address.clone()),
            connection: open.map(|open| open.number),
            account: None,
            device: None,
            mailbox: None,
            first_byte: None,
            outcome: None,
        }
    }

    /// Logs and judges `call`, then runs the hooks that match it.
    fn begin(&self, call: &Call) -> Verdict {
        let verdict = self.plan.judge(call);
        verdict.run_hooks();
        verdict
    }

    /// The wrapper of a connection this connector opened at `address` for `kind`; the plan counts
    /// it as held until it is dropped.
    fn connection<M>(&self, node: M, kind: Connection, address: &str) -> Faulty<M> {
        Faulty {
            inner: node,
            plan: self.plan.clone(),
            tag: self.tag,
            open: Some(self.plan.opened(kind, address)),
        }
    }

    /// Logs and judges the dial of a connection to `address`.
    fn dial(&self, connection: Connection, address: &str) -> Verdict {
        let mut call = self.call(Some(Op::Connect(connection)));
        address.clone_into(&mut call.address);
        self.begin(&call)
    }
}
