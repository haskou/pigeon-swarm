// SPDX-License-Identifier: AGPL-3.0-only
//! The registration of the new device's mailboxes inside the reply, and the
//! resend of a `Register` that got no answer (ADR 0021 section 2.3, "A
//! `Register` that gets no answer"; ADR 0025 section 2.8.4; SL-DEC-PS597-r2).
//!
//! A node that drops a `Register` (its class is full, or the source prefix is
//! over its rate) ends the stream with no answer. The client sees a time-out or
//! a failed request and cannot tell it from a lost answer, so it sends the
//! **same signed record** again on the schedule of
//! [`RetrySchedule::PRODUCTION`](crate::registration::retry::RetrySchedule).
//! The node answers an identical record `Ok` and never charges it to the commit
//! bucket of its mailbox (the per-prefix rate counts it like every `Register`);
//! a fresh signature would be other bytes, which it refuses (`DENIED`) and which
//! would rotate the write key for nothing. The record is signed once in
//! `registration.rs`; the retry here never holds a mailbox or a key.
//!
//! The retry stays inside the reply: nothing is sent, and no wait starts, when
//! the user cancelled, the hard cap passed or the next send would go later than
//! [`REPLY_DEADLINE`](super::super::REPLY_DEADLINE) after the acceptance. A
//! cancel wakes the wait. With the production schedule one mailbox waits at most
//! three times (60, 120 and 240 seconds) in one reply, so it sends a version at
//! most four times.

use std::time::Duration;

use pigeon_crypto::{identity_records::identity_doc::VerifiedIdentityDoc, write_grant::WriteGrant};

use super::{DeviceDraft, ReplyContext, WipeReason, reply_is_late};
use crate::{
    error::{SdkError, TransportError},
    linking::LinkingError,
    mailbox_vault::MailboxVault,
    port::NodeConnector,
    registration::{Ensured, Resend, ensure_registered_with, retry::RetrySchedule},
};

/// What the registration of the mailboxes did.
pub(in crate::linking::new_device) enum RegisterOutcome {
    /// Every mailbox is registered: one write grant per network, ascending by
    /// network id (the order of the `IdentityDoc`).
    Registered(Vec<WriteGrant>),
    /// The cancel, the hard cap or the reply cut-off came first; the caller
    /// wipes. Not an error.
    CutOff(WipeReason),
}

/// Creates (or loads) the mailbox of every network of the account in the
/// draft's vault and registers each at `own_node`, resending a record that got
/// no answer on `schedule`.
///
/// # Errors
/// [`LinkingError::NewDeviceKeys`] for a vault that fails,
/// [`LinkingError::MailboxRegistrationRefused`] when the node refuses a record
/// also after one rotation, and [`LinkingError::Transport`] for the failure of
/// a connection or an answer that is not "no answer" (including
/// `QUOTA_EXCEEDED` and `REGISTRATION_CLOSED`), or for the last no-answer
/// failure when the next wait would end after the reply deadline.
pub(in crate::linking::new_device) async fn register_mailboxes<K: NodeConnector>(
    context: &ReplyContext,
    accepted_at: Duration,
    schedule: RetrySchedule,
    connector: &K,
    draft: &dyn DeviceDraft,
    identity_doc: &VerifiedIdentityDoc,
    own_node: &str,
) -> Result<RegisterOutcome, LinkingError> {
    let mut node = connector.connect_own(own_node).await?;
    let vault = draft.mailboxes();
    let clock = context.clock.as_ref();
    let mut grants = Vec::with_capacity(identity_doc.network_ids().len());
    for network in identity_doc.network_ids() {
        let existing = vault
            .load(network)
            .map_err(|_| LinkingError::NewDeviceKeys)?;
        let mailbox = match existing {
            Some(mailbox) => mailbox,
            None => vault
                .create(network, clock)
                .map_err(|_| LinkingError::NewDeviceKeys)?,
        };
        let mut retry = NoAnswerRetry {
            connector,
            own_node,
            context,
            accepted_at,
            schedule,
        };
        let ensured =
            ensure_registered_with(&mut retry, &mut node, own_node, vault, clock, mailbox)
                .await
                .map_err(registration_error)?;
        match ensured {
            Ensured::Registered(registered) => grants.push(WriteGrant::new(
                network.clone(),
                registered.mailbox_id(),
                registered.write_key(),
                registered.registration_version(),
            )),
            Ensured::Stopped(reason) => return Ok(RegisterOutcome::CutOff(reason)),
        }
    }
    Ok(RegisterOutcome::Registered(grants))
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`SdkError` is an error enum, not a state: two variants map by name and every other failure is one `NewDeviceKeys`"
)]
fn registration_error(error: SdkError) -> LinkingError {
    match error {
        SdkError::Transport(transport) => LinkingError::Transport(transport),
        SdkError::RegistrationRefused => LinkingError::MailboxRegistrationRefused,
        _ => LinkingError::NewDeviceKeys,
    }
}

/// The resend of one mailbox's record: its own copy of the schedule, so the
/// waits of one mailbox do not shorten the first wait of the next.
struct NoAnswerRetry<'a, K> {
    connector: &'a K,
    own_node: &'a str,
    context: &'a ReplyContext,
    accepted_at: Duration,
    schedule: RetrySchedule,
}

impl<K: NodeConnector> Resend<K::Own> for NoAnswerRetry<'_, K> {
    type Stop = WipeReason;

    fn stop_before_send(&mut self) -> Option<WipeReason> {
        self.context.cut_off(self.accepted_at)
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`SdkError` is an error enum, not a state: only a transport answer that never came is retried and every other error is returned as it is"
    )]
    async fn after_failure(
        &mut self,
        node: &mut K::Own,
        error: SdkError,
    ) -> Result<Option<WipeReason>, SdkError> {
        match &error {
            SdkError::Transport(transport) if is_no_answer(transport) => {}
            _ => return Err(error),
        }
        let wait = self.schedule.next_delay();
        let elapsed = self.context.elapsed_since(self.accepted_at);
        if reply_is_late(elapsed.saturating_add(wait)) {
            return Err(error);
        }
        self.context.cancel.sleep(wait).await;
        if let Some(reason) = self.context.cut_off(self.accepted_at) {
            return Ok(Some(reason));
        }
        // The stream that failed may be dead: dial the class U node again,
        // and only that node. A failed dial ends the registration at once.
        *node = self.connector.connect_own(self.own_node).await?;
        Ok(None)
    }
}

/// Whether `error` is what a `Register` ends with when the node dropped it
/// without an answer: the node ends the stream (`OutboundFailure`, a
/// [`TransportError::Request`]) or the request timed out. Every other failure
/// is an answer or a fault that waiting does not mend: a refusal of the node
/// (`QUOTA_EXCEEDED` is reported, never retried on this schedule, ADR 0021
/// section 2.3), a connection that cannot be opened, a proof that cannot be
/// built. The match has no `_` arm, so a new variant must be decided here.
const fn is_no_answer(error: &TransportError) -> bool {
    match error {
        TransportError::TimedOut | TransportError::Request(_) => true,
        TransportError::InvalidAddress
        | TransportError::Build(_)
        | TransportError::Connect(_)
        | TransportError::Proof(_)
        | TransportError::Rejected(_)
        | TransportError::TimestampRefused { .. }
        | TransportError::UnexpectedResponse
        | TransportError::DirectoryRefused { .. } => false,
    }
}
