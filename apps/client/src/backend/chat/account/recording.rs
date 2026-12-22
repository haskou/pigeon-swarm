// SPDX-License-Identifier: AGPL-3.0-only
//! A double of the open account: it records every call of the lifecycle in
//! order, with the time it began, and answers the reads from a script.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::{HandleError, InboxOutcome, NetworkId, NetworkNodes, NodeRoles, RecheckSettings};
use tokio::time::Instant;

use super::Account;

/// The inbox the double opens.
pub(super) const INBOX: u8 = 7;

/// One call of the lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Call {
    /// The re-check started, with these settings.
    StartRecheck(RecheckSettings),
    /// The re-check stopped.
    StopRecheck,
    /// A rotation round began.
    Rotations,
    /// An inbox opened.
    PublishInbox,
    /// A read of `inbox` began.
    Receive {
        /// The inbox read.
        inbox: u8,
        /// The window asked for.
        window: Duration,
        /// The interval asked for.
        interval: Duration,
    },
    /// The delivery of `inbox` was confirmed.
    ConfirmDelivered(u8),
    /// The close began.
    Close,
    /// The close is done: its future was awaited to the end.
    Closed,
}

/// What the double was told to do, and what it saw.
#[derive(Default)]
struct State {
    /// Every call, with the time it began.
    calls: RefCell<Vec<(Call, Instant)>>,
    /// The answers of the next reads; a read after the last one never ends.
    reads: RefCell<VecDeque<Result<InboxOutcome, HandleError>>>,
    /// How long a rotation round takes.
    rotation_work: Cell<Duration>,
    /// Opening an inbox fails.
    publish_refused: Cell<bool>,
    /// The error of the next opening of an inbox, once.
    next_publish: RefCell<Option<HandleError>>,
}

/// The recording double. Clones share what it saw.
#[derive(Clone, Default)]
pub(super) struct Recording(Rc<State>);

impl Recording {
    /// A double whose reads end with `reads`, one answer each, in order.
    pub(super) fn answering(reads: Vec<Result<InboxOutcome, HandleError>>) -> Self {
        let double = Self::default();
        *double.0.reads.borrow_mut() = reads.into();
        double
    }

    /// Every rotation round takes `work` from now on.
    pub(super) fn rotations_take(&self, work: Duration) {
        self.0.rotation_work.set(work);
    }

    /// Every opening of an inbox fails from now on.
    pub(super) fn refuse_publish(&self) {
        self.0.publish_refused.set(true);
    }

    /// The next opening of an inbox fails with `error`, and only that one.
    pub(super) fn fail_next_publish(&self, error: HandleError) {
        *self.0.next_publish.borrow_mut() = Some(error);
    }

    /// Every call so far, in order.
    pub(super) fn calls(&self) -> Vec<Call> {
        self.0
            .calls
            .borrow()
            .iter()
            .map(|(call, _)| call.clone())
            .collect()
    }

    /// The time each call of the kind `kind` began, in order.
    pub(super) fn times_of(&self, kind: &Call) -> Vec<Instant> {
        self.0
            .calls
            .borrow()
            .iter()
            .filter(|(call, _)| call == kind)
            .map(|(_, at)| *at)
            .collect()
    }

    /// How many calls of the kind `kind` were made.
    pub(super) fn count(&self, kind: &Call) -> usize {
        self.times_of(kind).len()
    }

    fn record(&self, call: Call) {
        self.0.calls.borrow_mut().push((call, Instant::now()));
    }
}

impl Account for Recording {
    type Inbox = u8;

    fn start_own_list_recheck(
        &self,
        _networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
    ) -> impl Future<Output = Result<(), HandleError>> {
        self.record(Call::StartRecheck(settings));
        async { Ok(()) }
    }

    fn stop_own_list_recheck(&self) -> impl Future<Output = Result<(), HandleError>> {
        self.record(Call::StopRecheck);
        async { Ok(()) }
    }

    async fn run_due_rotations(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> Result<(), HandleError> {
        self.record(Call::Rotations);
        tokio::time::sleep(self.0.rotation_work.get()).await;
        Ok(())
    }

    fn publish_inbox(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> impl Future<Output = Result<u8, HandleError>> {
        self.record(Call::PublishInbox);
        let refused = self.0.publish_refused.get();
        let failure = self.0.next_publish.borrow_mut().take();
        async move {
            if let Some(error) = failure {
                Err(error)
            } else if refused {
                Err(HandleError::Busy)
            } else {
                Ok(INBOX)
            }
        }
    }

    async fn receive(
        &self,
        inbox: u8,
        window: Duration,
        interval: Duration,
    ) -> Result<InboxOutcome, HandleError> {
        self.record(Call::Receive {
            inbox,
            window,
            interval,
        });
        let next = self.0.reads.borrow_mut().pop_front();
        match next {
            Some(answer) => answer,
            None => std::future::pending().await,
        }
    }

    fn confirm_delivered(&self, inbox: u8) -> impl Future<Output = Result<(), HandleError>> {
        self.record(Call::ConfirmDelivered(inbox));
        async { Ok(()) }
    }

    async fn close(&self) -> Result<(), HandleError> {
        self.record(Call::Close);
        // The close ends later than it began: a quit that does not await it
        // leaves no `Closed` behind.
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.record(Call::Closed);
        Ok(())
    }
}
