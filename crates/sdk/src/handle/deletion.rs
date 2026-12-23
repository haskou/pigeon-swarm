// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the open profile through its handle (ADR 0027 section 2.4; ADR 0028 section
//! 2.9, "Shutdown and drop order").
//!
//! It is not a [`Command`](super::command::Command): a queued command never runs after the
//! deletion was allowed, so the request does not wait behind the queue. It has a channel of its
//! own, of one place, as the shutdown has. The owner thread checks the password with the profile
//! open; only a right one ends the session, and then the profile goes, by value and with the lock
//! it holds since its open, to [`Profile::delete_this_device_profile`].

use std::future::Future;

use tokio::sync::mpsc;

use super::{
    Handle,
    call::Call,
    command::Reply,
    error::HandleError,
    linking::GatePassword,
    wire::{Slot, commands},
};
use crate::profile::{Profile, UserAuthorization};

/// The requests the channel holds: one, since the first that is allowed is the last.
const WAITING_REQUESTS: usize = 1;

commands! {
    /// What [`Handle::delete_this_device_profile`] asks of the owner thread: a closed set of one,
    /// written by the macro so that its field and its answer are classed as those of a command.
    pub(super) enum DeletionRequest {
        DeleteThisDeviceProfile { password: GatePassword } -> (),
    }
}

/// The channel of the requests.
pub(super) fn requests() -> (
    mpsc::Sender<DeletionRequest>,
    mpsc::Receiver<DeletionRequest>,
) {
    mpsc::channel(WAITING_REQUESTS)
}

/// A deletion whose password was right: the session ends for it and the owner thread runs it on
/// the profile it still holds.
#[must_use = "an allowed deletion ends the session, and nothing is deleted until it runs"]
pub(super) struct AllowedDeletion {
    authorization: UserAuthorization,
    reply: Reply<()>,
}

impl AllowedDeletion {
    /// Deletes `profile` and gives the answer. The lock of the profile is released after the last
    /// removal, inside this call.
    pub(super) fn run(self, profile: Profile) {
        let deleted = profile.delete_this_device_profile(self.authorization);
        self.reply.send(deleted.map_err(HandleError::Deletion));
    }
}

/// The owner side of the requests: what arrived, and the one that was allowed.
pub(super) struct Deletions<'profile> {
    requests: mpsc::Receiver<DeletionRequest>,
    profile: &'profile Profile,
    allowed: Option<AllowedDeletion>,
}

impl<'profile> Deletions<'profile> {
    /// The owner side of `requests` over `profile`, with nothing allowed.
    pub(super) const fn new(
        requests: mpsc::Receiver<DeletionRequest>,
        profile: &'profile Profile,
    ) -> Self {
        Self {
            requests,
            profile,
            allowed: None,
        }
    }

    /// The next request; pends for ever once every handle is gone.
    pub(super) async fn asked(&mut self) -> DeletionRequest {
        match self.requests.recv().await {
            Some(request) => request,
            None => std::future::pending().await,
        }
    }

    /// Checks the password of `request`, on the owner thread and with no await. A wrong one, and
    /// every other refusal of the gate, is answered at once and the session goes on. A right one
    /// is kept for the end of the session, unless `is_ending` or its caller left meanwhile: then
    /// nothing is deleted.
    pub(super) fn decide(&mut self, request: DeletionRequest, is_ending: impl FnOnce() -> bool) {
        let DeletionRequest::DeleteThisDeviceProfile { password, reply } = request;
        let password = password.into_inner();
        let authorization = self.profile.authorize(password.as_bytes());
        drop(password);
        match authorization {
            Err(refused) => reply.send(Err(HandleError::Gate(refused))),
            Ok(_) if is_ending() || reply.caller_gone() => reply.send(Err(HandleError::Closed)),
            Ok(authorization) => {
                self.allowed = Some(AllowedDeletion {
                    authorization,
                    reply,
                });
            }
        }
    }

    /// Whether a deletion was allowed, so the session is ending.
    pub(super) const fn is_allowed(&self) -> bool {
        self.allowed.is_some()
    }

    /// The deletion the session ends for, if any.
    pub(super) fn take_allowed(&mut self) -> Option<AllowedDeletion> {
        self.allowed.take()
    }
}

impl DeletionRequest {
    /// Answers that a linking send runs. No password was checked.
    pub(super) fn refuse_during_a_linking_send(self) {
        let Self::DeleteThisDeviceProfile { password, reply } = self;
        drop(password);
        reply.send(Err(HandleError::LinkingSendRunning));
    }
}

impl Handle {
    /// Deletes the profile of this device from the disk, behind its password: the owner thread
    /// checks `password` with the profile open, ends the session as [`Handle::close`] does, and
    /// calls [`Profile::delete_this_device_profile`]. The lock of the profile is held from the
    /// check to the last removal, so nothing else opens it in between. Nothing can be undone, and
    /// what is still in the outbox goes with the profile and is not sent. The identity stays in
    /// the network, and the key of this device stays listed until another device revokes it.
    ///
    /// The request does not wait behind the queue. It is looked at while a read, a receive, a
    /// rotation run or the fetch of an offer runs, and cuts it only once the password was right.
    /// It waits for any other command that runs, a send for example, except a
    /// [`Handle::link_send`], which can take about 12 minutes: then it is refused. A command that
    /// is still queued when the password was right never runs and answers
    /// [`HandleError::Closed`], and so does every later call on any clone.
    ///
    /// When this future is dropped before the password was checked, nothing is deleted; after
    /// that the deletion runs to its end.
    ///
    /// A copy of the folder names the same item of the key store. When that item was the second
    /// factor of the profile, the copy does not open after the deletion, even with the right
    /// password.
    ///
    /// # Errors
    /// The profile is open and the handle goes on: [`HandleError::Gate`] for every refusal of the
    /// password gate, a wrong password or a key store that could not answer;
    /// [`HandleError::LinkingSendRunning`]; [`HandleError::Busy`] while another deletion waits.
    ///
    /// The session is over and the lock is free: [`HandleError::Deletion`], whose
    /// [`OwnExitError`](crate::OwnExitError) says whether nothing was removed, a file is left or
    /// only an item is left. [`HandleError::Closed`] when the handle ended before the password was
    /// right, with nothing deleted. [`HandleError::ActorPanicked`] when the owner thread panicked:
    /// the deletion may have stopped at any file, and [`Profile::stored_in`] says what is there.
    pub fn delete_this_device_profile(
        &self,
        password: GatePassword,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        let (reply, answer) = Reply::channel();
        let request = DeletionRequest::DeleteThisDeviceProfile {
            password: Slot::new(password),
            reply,
        };
        let call = match self.deletions.try_send(request) {
            Ok(()) => Call::Queued(answer, None),
            Err(mpsc::error::TrySendError::Full(_dropped)) => {
                Call::Refused(Some(HandleError::Busy))
            }
            Err(mpsc::error::TrySendError::Closed(_dropped)) => {
                Call::Refused(Some(HandleError::Closed))
            }
        };
        let ended = self.shared.wait_ended();
        async move {
            match call.await {
                // The handle goes on: its thread does not end.
                Err(
                    going_on @ (HandleError::Gate(_)
                    | HandleError::LinkingSendRunning
                    | HandleError::Busy),
                ) => Err(going_on),
                // No answer was given: the end of the thread says whether it panicked.
                Err(HandleError::Closed) => ended.await.and(Err(HandleError::Closed)),
                answered => {
                    let _ = ended.await;
                    answered
                }
            }
        }
    }
}
