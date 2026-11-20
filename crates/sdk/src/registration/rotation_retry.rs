// SPDX-License-Identifier: AGPL-3.0-only
//! The retry of the `Register` of a rotation: a `Register` that a node answers
//! `QUOTA_EXCEEDED` for the commit bound of its mailbox, or that gets no answer,
//! is sent again on the schedule of [`retry`](super::retry) and shown as a
//! status (spec section 3.2.1, rows W6 and W7; section 4.5.3; ADR 0021 sections
//! 2.3 and 4, "Rotation race").
//!
//! The retry is driven by the caller, one call per tick of the run of the
//! rotation (`ROTATION_TICK`), and reads the injected [`Clock`]: nothing sleeps
//! in here, so a test moves a manual clock instead of waiting 60 seconds. One
//! [`RotationRegisterRetry`] holds the wait of every mailbox of the device, one
//! per network; it holds no process-global state.
//!
//! What one call does:
//!
//! 1. A mailbox the node already holds at its newest local version sends
//!    nothing (`ensure_registered_with`).
//! 2. A mailbox that waits for its next send sends nothing either
//!    ([`RotationRegisterOutcome::Waiting`]). The wait is 60 s after the first
//!    failure and doubles to 16 min (`retry::RetrySchedule::PRODUCTION`), per
//!    mailbox. It runs on the wall clock of the device, so a clock that was set
//!    back would stretch it; a reading before the last failure therefore
//!    restarts the wait from that reading (spec section 4.5.3), and the send is
//!    at most one wait plus one tick of the run late. The retry never gives up:
//!    while it waits, the old write key may still be valid at the node.
//! 3. Otherwise the **newest** local version is sent. The versions that a
//!    rotation made while the retry waited coalesce into that one `Register`
//!    (the commit bound of the mailbox counts commits, ADR 0021 section 2.3). A
//!    version that was signed and failed is sent again as the same bytes, for
//!    whatever the failure was: a second signature is other bytes, which a node
//!    that kept the first answers `DENIED`.
//! 4. A `QUOTA_EXCEEDED` for a [`RegisterKind::Replace`], a time-out or an
//!    ended stream is a failure that is retried
//!    ([`RotationRegisterOutcome::Retrying`]); it never makes a key. A
//!    `DENIED` takes the one rotate-once path of `ensure_registered_with`, as
//!    every `Register` does (row W5). Every other answer is returned as an
//!    error with no wait and no status; the caller leaves the rotation pending
//!    until the next open (row W8).
//!
//! The state holds no secret: the public [`MailboxRegistration`] of the last
//! failed version (its public keys, its version and its signature), the cause,
//! a count and two times. The status shows the network, the cause and the
//! count, and nothing else.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime},
};

use pigeon_crypto::{
    clock::Clock, mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};
use pigeon_store::own_mailboxes::OwnMailbox;

use self::kept_record::{KeptRecord, registers};
pub use self::status::{PendingRotation, RotationRetryCause};
use super::{
    Ensured, Resend, ensure_registered_with, is_no_answer, retry::RetrySchedule, sign_record,
};
use crate::{
    error::{SdkError, TransportError},
    mailbox_vault::MailboxVault,
    port::OwnMailboxNode,
};

/// Whether the node already accepted the mailbox, which decides what a
/// `QUOTA_EXCEEDED` means (spec section 4.5.3, ADR 0021 section 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterKind {
    /// A node that already accepted an earlier version of this mailbox (a
    /// rotation): `QUOTA_EXCEEDED` is the commit bound of the mailbox and the
    /// `Register` is sent again.
    Replace,
    /// A node that never accepted this mailbox: `QUOTA_EXCEEDED` is the node
    /// being full, which waiting does not mend; it is reported to the caller,
    /// never retried on this schedule.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the first registration of a mailbox on a node (PS-504, the block rotation) is its caller; a rotation round is always a replace (spec section 3.2.1, row W6)"
        )
    )]
    Insert,
}

/// How one call of [`RotationRegisterRetry::register`] ended.
pub(crate) enum RotationRegisterOutcome {
    /// A node accepted the newest version; the mailbox as it stands after that.
    /// The mailbox no longer has a status.
    Registered(OwnMailbox),
    /// The call sent the `Register` and it failed in a way that is retried:
    /// the mailbox has a status and is sent again after the next wait.
    Retrying,
    /// The wait since the last failed `Register` is not over: nothing was sent.
    Waiting,
}

/// Why a call ended before a node answered; the [`Resend::Stop`] of the retry.
enum Unanswered {
    /// The wait of the last failure is not over: nothing was sent.
    Waiting,
    /// The `Register` failed in a way that is retried.
    Retrying,
}

/// A mailbox whose last `Register` failed in a way that is retried.
struct Failing {
    /// The record signed for the version that failed, sent again as it is
    /// while that version is the newest.
    record: MailboxRegistration,
    cause: RotationRetryCause,
    failed_attempts: u32,
    /// The waits still to come for this mailbox.
    schedule: RetrySchedule,
    /// The reading of the device clock at the last failure.
    failed_at: SystemTime,
    /// How long to wait after `failed_at` for the next send.
    wait: Duration,
}

/// The waits and the status of the rotations of one device, one per mailbox.
pub(crate) struct RotationRegisterRetry {
    failing: Mutex<BTreeMap<NetworkId, Failing>>,
}

impl RotationRegisterRetry {
    /// A retry with no pending rotation, on the production schedule of the
    /// module `retry`: 60 s, doubling, up to 16 min.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            failing: Mutex::new(BTreeMap::new()),
        }
    }

    /// Sends the `Register` of the **newest** local version of the mailbox of
    /// `network` to `node` (the class U connection of `node_address`), unless
    /// the wait after its last failure has not passed on `clock`.
    ///
    /// A `Register` answered `QUOTA_EXCEEDED` (only for `kind` `Replace`) or
    /// with no answer (`TimedOut`, `Request`) starts or continues the wait: 60 s
    /// first, doubling for each further failure up to 16 min, never giving up.
    /// The newest version is read from `vault` at every send, so rotations made
    /// while it waited coalesce into one `Register`; a version that was signed
    /// and failed is sent again as the same bytes. Nothing in here rotates a
    /// key, but a `DENIED` takes the rotate-once path of
    /// [`ensure_registered_with`]. A node that accepted the version is recorded
    /// with `vault` and ends the status. Every other answer, and
    /// `QUOTA_EXCEEDED` for `kind` `Insert`, is returned as an error with no
    /// wait and no status.
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] when the vault holds no mailbox for
    /// `network`; [`SdkError::OwnDeviceRemoved`] when the device was removed
    /// (asked for every send); [`SdkError::RegistrationRefused`] when the node
    /// refuses the record also after one rotation; [`SdkError::Transport`] for
    /// an answer that is not retried.
    pub(crate) async fn register<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
        &self,
        node: &mut N,
        node_address: &str,
        vault: &V,
        clock: &dyn Clock,
        network: &NetworkId,
        kind: RegisterKind,
    ) -> Result<RotationRegisterOutcome, SdkError> {
        let mailbox = vault.load(network)?.ok_or(SdkError::NoNodeAddress)?;
        let mut turn = Turn {
            retry: self,
            network,
            kind,
            clock,
            first_send: true,
            signed: None,
        };
        match ensure_registered_with(&mut turn, node, node_address, vault, clock, mailbox).await? {
            Ensured::Registered(registered) => {
                self.lock().remove(network);
                Ok(RotationRegisterOutcome::Registered(registered))
            }
            Ensured::Stopped(Unanswered::Waiting) => Ok(RotationRegisterOutcome::Waiting),
            Ensured::Stopped(Unanswered::Retrying) => Ok(RotationRegisterOutcome::Retrying),
        }
    }

    /// Whether the mailbox of `network` waits for its next send at `clock`: a
    /// caller asks before it opens a connection that [`Self::register`] would
    /// not use. A reading of `clock` before the last failure restarts the wait
    /// from that reading.
    pub(crate) fn is_waiting(&self, network: &NetworkId, clock: &dyn Clock) -> bool {
        let now = clock.now();
        let mut failing = self.lock();
        let Some(entry) = failing.get_mut(network) else {
            return false;
        };
        // A clock set back: the wait restarts from this reading.
        entry.failed_at = entry.failed_at.min(now);
        now.duration_since(entry.failed_at)
            .unwrap_or(Duration::ZERO)
            < entry.wait
    }

    /// The rotations that are waiting for a node to accept their `Register`,
    /// ascending by network; empty when every rotation was accepted or none was
    /// refused.
    #[must_use]
    pub(crate) fn status(&self) -> Vec<PendingRotation> {
        self.lock()
            .iter()
            .map(|(network, entry)| PendingRotation {
                network: network.clone(),
                cause: entry.cause,
                failed_attempts: entry.failed_attempts,
            })
            .collect()
    }

    /// Records that `record` failed with `cause` at `now`: the first failure
    /// of the mailbox starts the schedule, every later one takes the next wait.
    fn failed(
        &self,
        network: &NetworkId,
        record: MailboxRegistration,
        cause: RotationRetryCause,
        now: SystemTime,
    ) {
        let mut failing = self.lock();
        let entry = failing.entry(network.clone()).or_insert_with(|| Failing {
            record,
            cause,
            failed_attempts: 0,
            schedule: RetrySchedule::PRODUCTION,
            failed_at: now,
            wait: Duration::ZERO,
        });
        entry.record = record;
        entry.cause = cause;
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        entry.failed_at = now;
        entry.wait = entry.schedule.next_delay();
    }

    /// The record to send for the stored version of `mailbox`: the one kept
    /// from the last failed send of that version, or a fresh signature. The
    /// kept record must be of this mailbox (its id), at this version and with
    /// this write key; a mailbox that changed under the same version (a reset,
    /// row W4) is signed afresh, never sent as the old record, which a node
    /// would answer `Ok` as a repeat of a mailbox it holds.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] or [`SdkError::Registration`] when a record has to
    /// be signed and cannot be.
    fn record_for(&self, mailbox: &OwnMailbox) -> Result<MailboxRegistration, SdkError> {
        let write_public_key = MailboxWriteKey::public_key(mailbox.write_key())?;
        let kept = self
            .lock()
            .get(mailbox.network())
            .map(|entry| entry.record)
            .filter(|record| {
                registers(
                    record,
                    mailbox.mailbox_id(),
                    mailbox.registration_version(),
                    &write_public_key,
                )
            });
        match kept {
            Some(record) => Ok(record),
            None => sign_record(mailbox),
        }
    }

    /// Registers `mailbox` once, giving up at the first failure, with the
    /// record this retry kept for its version, so that the registration the
    /// inbox makes of a mailbox whose rotation is pending sends the same bytes
    /// as the retry: a fresh signature of a version the node already took is
    /// other bytes, which it answers `DENIED` and which would rotate the write
    /// key for nothing (ADR 0021 section 2.3). A node that accepts ends the
    /// status of the mailbox.
    ///
    /// # Errors
    /// As [`ensure_registered_with`]: the failure of the send itself.
    pub(crate) async fn ensure_registered<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
        &self,
        node: &mut N,
        node_address: &str,
        vault: &V,
        clock: &dyn Clock,
        mailbox: OwnMailbox,
    ) -> Result<OwnMailbox, SdkError> {
        let network = mailbox.network().clone();
        let mut once = KeptRecord { retry: self };
        match ensure_registered_with(&mut once, node, node_address, vault, clock, mailbox).await? {
            Ensured::Registered(registered) => {
                self.lock().remove(&network);
                Ok(registered)
            }
            Ensured::Stopped(never) => match never {},
        }
    }

    /// The state, also after a call that panicked: it holds no invariant that a
    /// half-done update could break.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<NetworkId, Failing>> {
        self.failing.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a failed `Register` was, if it is retried: a node that did not answer,
/// or `QUOTA_EXCEEDED` for a mailbox the node already holds.
const fn retried_cause(error: &TransportError, kind: RegisterKind) -> Option<RotationRetryCause> {
    if is_no_answer(error) {
        return Some(RotationRetryCause::NoAnswer);
    }
    match (error, kind) {
        (TransportError::Rejected(ErrorCode::QuotaExceeded), RegisterKind::Replace) => {
            Some(RotationRetryCause::QuotaExceeded)
        }
        _ => None,
    }
}

/// One call of [`RotationRegisterRetry::register`] as the [`Resend`] of the
/// shared registration: it holds the first send while the mailbox waits, hands
/// out the record kept for the version, and turns a failure that is retried
/// into the state of the retry instead of an error.
struct Turn<'a> {
    retry: &'a RotationRegisterRetry,
    network: &'a NetworkId,
    kind: RegisterKind,
    clock: &'a dyn Clock,
    /// Whether the next send is the first of this call. A later one is the
    /// version a rotation after `DENIED` made: it goes at once.
    first_send: bool,
    /// The record this call sent last.
    signed: Option<MailboxRegistration>,
}

impl<N: OwnMailboxNode> Resend<N> for Turn<'_> {
    type Stop = Unanswered;

    fn stop_before_send(&mut self) -> Option<Unanswered> {
        let first = std::mem::replace(&mut self.first_send, false);
        (first && self.retry.is_waiting(self.network, self.clock)).then_some(Unanswered::Waiting)
    }

    fn signed(&mut self, mailbox: &OwnMailbox) -> Result<MailboxRegistration, SdkError> {
        let record = self.retry.record_for(mailbox)?;
        self.signed = Some(record);
        Ok(record)
    }

    fn after_failure(
        &mut self,
        _node: &mut N,
        error: SdkError,
    ) -> impl Future<Output = Result<Option<Unanswered>, SdkError>> {
        std::future::ready(self.retry_or_fail(error))
    }
}

impl Turn<'_> {
    /// Turns the failure of a send into the state of the retry when it is
    /// retried, and into the error when it is not.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`SdkError` is an error enum, not a state: only a transport failure can be retried and every other error is returned as it is"
    )]
    fn retry_or_fail(&self, error: SdkError) -> Result<Option<Unanswered>, SdkError> {
        let cause = match &error {
            SdkError::Transport(transport) => retried_cause(transport, self.kind),
            _ => None,
        };
        // A failure after a send always has its record; with none, nothing was
        // sent and nothing is retried.
        let (Some(cause), Some(record)) = (cause, self.signed) else {
            return Err(error);
        };
        self.retry
            .failed(self.network, record, cause, self.clock.now());
        Ok(Some(Unanswered::Retrying))
    }
}

#[cfg(test)]
mod kept;
mod kept_record;
mod status;
#[cfg(test)]
mod tests;
