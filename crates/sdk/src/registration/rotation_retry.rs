// SPDX-License-Identifier: AGPL-3.0-only
//! The retry of the `Register` of a rotation: one that no node accepted is sent again on the
//! schedule of [`retry`](super::retry), whatever ended the attempt, and shown as a status (ADR
//! 0025 rows W6 and W7; ADR 0021 sections 2.3.1 and 4, "Rotation race").
//!
//! The caller drives it, one call per tick of the rotation run, and the injected [`Clock`] is read:
//! nothing sleeps here. One [`RotationRegisterRetry`] holds the wait of every mailbox of the device
//! and no global state. Per call: a mailbox the node already holds at its newest local version
//! sends nothing; a mailbox that waits sends nothing ([`RotationRegisterOutcome::Waiting`], 60 s
//! doubling to 16 min per mailbox, and a clock set back restarts the wait, spec section 4.5.3);
//! otherwise the newest local version is sent, so the versions made while it waited coalesce (the
//! commit bound counts commits, ADR 0021 section 2.3). A version signed and failed is sent again as
//! the same bytes, also after an attempt that sent nothing, because a second signature is other
//! bytes that a node holding the first answers `DENIED`. The retry never gives up: the old write
//! key may still be valid at the node.
//! Further reasoning: ADR 0021 section 2.15.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::SystemTime,
};

use pigeon_crypto::{
    clock::Clock, mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::{identity_records::NetworkId as ProtoNetworkId, mailbox_v1::ErrorCode};
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::OwnMailbox,
};

use self::kept_record::{KeptRecord, registers};
pub use self::status::{PendingRotation, RotationRetryCause};
use super::{Ensured, Resend, ensure_registered_with, is_no_answer, retry::RetryWait, sign_record};
use crate::{
    error::{SdkError, StoreCause, TransportError, is_refusal},
    identifiers::NetworkId,
    mailbox_vault::{self, MailboxVault},
    port::OwnMailboxNode,
};

/// Whether the node already accepted the mailbox, which decides what a
/// failure means (ADR 0021 section 2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterKind {
    /// A node that already accepted an earlier version of this mailbox (a
    /// rotation): it may still accept the old write key, so the `Register` is
    /// sent again after every failure.
    Replace,
    /// A node that never accepted this mailbox: `QUOTA_EXCEEDED` is the node
    /// being full, which waiting does not mend; it is reported to the caller,
    /// never retried on this schedule.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the first registration of a mailbox on a node (the block rotation) is its caller; a rotation round is always a replace (spec section 3.2.1, row W6)"
        )
    )]
    Insert,
}

/// How one call of [`RotationRegisterRetry::register`] ended.
pub(crate) enum RotationRegisterOutcome {
    /// A node accepted the newest version; the mailbox as it stands after that.
    /// The mailbox no longer has a status.
    Registered(OwnMailbox),
    /// The call sent the `Register` and no node accepted it, in a way that is
    /// retried: the mailbox has a status and is sent again after the next wait.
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

/// A mailbox whose last attempt to register failed in a way that is retried.
struct Failing {
    /// The record signed last, sent again as it is while its version is the
    /// newest. `None` while no attempt came as far as a signature.
    record: Option<MailboxRegistration>,
    cause: RotationRetryCause,
    wait: RetryWait,
}

/// The waits and the status of the rotations of one device, one per mailbox.
pub(crate) struct RotationRegisterRetry {
    failing: Mutex<BTreeMap<ProtoNetworkId, Failing>>,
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
    /// For `kind` `Replace` every failure starts or continues the wait: 60 s
    /// first, doubling up to 16 min, never giving up. Nothing in here rotates a
    /// key, but a `DENIED` takes the rotate-once path of
    /// [`ensure_registered_with`]. For `Insert` only no answer waits; every other
    /// failure is returned as an error with no wait and no status.
    ///
    /// # Errors
    /// With no wait: [`SdkError::NoNodeAddress`] when the vault holds no mailbox
    /// for `network`, [`SdkError::OwnDeviceRemoved`] when the device was removed
    /// (asked for every send). After the wait of a `Replace` was started: the
    /// failure of the device itself (a store that fails, a record that cannot be
    /// signed).
    pub(crate) async fn register<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
        &self,
        node: &mut N,
        node_address: &str,
        vault: &V,
        clock: &dyn Clock,
        network: &ProtoNetworkId,
        kind: RegisterKind,
    ) -> Result<RotationRegisterOutcome, SdkError> {
        let mailbox = match mailbox_vault::load_for(vault, network) {
            Ok(mailbox) => mailbox.ok_or(SdkError::NoNodeAddress)?,
            Err(error) => return self.ended_with(network, kind, None, error.into(), clock),
        };
        let mut turn = Turn {
            retry: self,
            network,
            kind,
            clock,
            first_send: true,
            signed: None,
        };
        match ensure_registered_with(&mut turn, node, node_address, vault, clock, mailbox).await {
            Ok(Ensured::Registered(registered)) => {
                self.end_wait(network);
                Ok(RotationRegisterOutcome::Registered(registered))
            }
            Ok(Ensured::Stopped(Unanswered::Waiting)) => Ok(RotationRegisterOutcome::Waiting),
            Ok(Ensured::Stopped(Unanswered::Retrying)) => Ok(RotationRegisterOutcome::Retrying),
            Err(error) => self.ended_with(network, kind, turn.signed, error, clock),
        }
    }

    /// The end of a call that no transport failure of a send explains: `error`
    /// came from the node's second `DENIED`, from another handle that moved the
    /// mailbox on, or from this device. A `Replace` waits after each of them with
    /// the record it `signed`; a removed device waits for nothing.
    ///
    /// # Errors
    /// `error` itself, unless the node or another handle is its cause.
    fn ended_with(
        &self,
        network: &ProtoNetworkId,
        kind: RegisterKind,
        signed: Option<MailboxRegistration>,
        error: SdkError,
        clock: &dyn Clock,
    ) -> Result<RotationRegisterOutcome, SdkError> {
        if matches!(kind, RegisterKind::Insert) || matches!(error, SdkError::OwnDeviceRemoved) {
            return Err(error);
        }
        if matches!(
            error,
            SdkError::RegistrationRefused
                | SdkError::Store(StoreCause(StoreError::Mailbox(
                    MailboxError::OwnMailboxChanged
                )))
        ) {
            self.failed(network, signed, RotationRetryCause::Refused, clock.now());
            return Ok(RotationRegisterOutcome::Retrying);
        }
        self.failed(
            network,
            signed,
            RotationRetryCause::LocalFailure,
            clock.now(),
        );
        Err(error)
    }

    /// Whether the mailbox of `network` waits for its next send at `clock`: a
    /// caller asks before it opens a connection that [`Self::register`] would
    /// not use. A reading of `clock` before the last failure restarts the wait
    /// from that reading.
    pub(crate) fn is_waiting(&self, network: &ProtoNetworkId, clock: &dyn Clock) -> bool {
        self.lock()
            .get_mut(network)
            .is_some_and(|entry| !entry.wait.is_over(clock.now()))
    }

    /// The rotations that are waiting for a node to accept their `Register`,
    /// ascending by network; empty when every rotation was accepted or none was
    /// refused.
    #[must_use]
    pub(crate) fn status(&self) -> Vec<PendingRotation> {
        self.lock()
            .iter()
            .map(|(network, entry)| PendingRotation {
                network: NetworkId::from_proto(network.clone()),
                cause: entry.cause,
                failed_attempts: entry.wait.failed_attempts(),
            })
            .collect()
    }

    /// Records that an attempt failed with `cause` at `now`: the first failure
    /// of the mailbox starts the schedule, every later one takes the next wait.
    /// `record` is what the attempt signed; with none, the one kept before stays.
    fn failed(
        &self,
        network: &ProtoNetworkId,
        record: Option<MailboxRegistration>,
        cause: RotationRetryCause,
        now: SystemTime,
    ) {
        let mut failing = self.lock();
        if let Some(entry) = failing.get_mut(network) {
            entry.record = record.or(entry.record);
            entry.cause = cause;
            entry.wait.failed_again(now);
        } else {
            let first = Failing {
                record,
                cause,
                wait: RetryWait::after_first_failure(now),
            };
            failing.insert(network.clone(), first);
        }
    }

    /// Records an attempt that ended with `cause` before it sent anything (no
    /// connection to the node): it takes the next wait, and the record signed
    /// before it is kept.
    pub(crate) fn failed_with_no_send(
        &self,
        network: &ProtoNetworkId,
        cause: RotationRetryCause,
        clock: &dyn Clock,
    ) {
        self.failed(network, None, cause, clock.now());
    }

    /// Ends the wait and the status of the mailbox of `network`: its newest
    /// version is accepted, or no round of it is due.
    pub(crate) fn end_wait(&self, network: &ProtoNetworkId) {
        self.lock().remove(network);
    }

    /// Ends every wait and the status with it: the device was removed and
    /// registers nothing more.
    pub(crate) fn end_every_wait(&self) {
        self.lock().clear();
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
            .and_then(|entry| entry.record)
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

    /// Keeps `record` as the bytes of the next send of the mailbox of `network`
    /// while it waits; the cause, the count and the wait stay. A mailbox with no
    /// wait keeps none.
    fn keep_for_the_next_send(&self, network: &ProtoNetworkId, record: MailboxRegistration) {
        if let Some(entry) = self.lock().get_mut(network) {
            entry.record = Some(record);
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
                self.end_wait(&network);
                Ok(registered)
            }
            Ensured::Stopped(never) => match never {},
        }
    }

    /// The state, also after a call that panicked: it holds no invariant that a
    /// half-done update could break.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<ProtoNetworkId, Failing>> {
        self.failing.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why a `Register` that failed with `error` is sent again, or `None` when it is
/// not: an insert only after no answer, a replace after every failure.
fn retried_cause(error: &TransportError, kind: RegisterKind) -> Option<RotationRetryCause> {
    match kind {
        RegisterKind::Insert => is_no_answer(error).then_some(RotationRetryCause::NoAnswer),
        RegisterKind::Replace => Some(match error {
            TransportError::Rejected(ErrorCode::QuotaExceeded) => RotationRetryCause::QuotaExceeded,
            refused if is_refusal(refused) => RotationRetryCause::Refused,
            _ => RotationRetryCause::NoAnswer,
        }),
    }
}

/// One call of [`RotationRegisterRetry::register`] as the [`Resend`] of the
/// shared registration: it holds the first send while the mailbox waits, hands
/// out the record kept for the version, and turns a failure that is retried
/// into the state of the retry instead of an error.
struct Turn<'a> {
    retry: &'a RotationRegisterRetry,
    network: &'a ProtoNetworkId,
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

    fn may_carry_admission(&self) -> bool {
        false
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
            .failed(self.network, Some(record), cause, self.clock.now());
        Ok(Some(Unanswered::Retrying))
    }
}

#[cfg(test)]
mod kept;
mod kept_record;
mod status;
#[cfg(test)]
mod tests;
