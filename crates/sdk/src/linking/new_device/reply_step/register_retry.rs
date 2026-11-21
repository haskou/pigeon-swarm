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
use pigeon_new_device::{MailboxRegistrar, RegisterRetry, Registered, RetryStep};

use super::{DeviceDraft, ReplyContext, WipeReason, reply_is_late};
use crate::{linking::LinkingError, port::NodeConnector, registration::retry::RetrySchedule};

use super::super::ports::{SdkRegistrar, sdk_error};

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
    let registrar = SdkRegistrar::new(connector, draft.mailboxes(), own_node);
    let registered = registrar
        .register_all(identity_doc.network_ids(), context.clock.as_ref(), || {
            NoAnswerRetry {
                context,
                accepted_at,
                schedule,
            }
        })
        .await
        .map_err(sdk_error)?;
    Ok(match registered {
        Registered::Grants(grants) => RegisterOutcome::Registered(grants),
        Registered::Stopped(reason) => RegisterOutcome::CutOff(reason),
    })
}

/// The resend of one mailbox's record: its own copy of the schedule, so the
/// waits of one mailbox do not shorten the first wait of the next.
struct NoAnswerRetry<'a> {
    context: &'a ReplyContext,
    accepted_at: Duration,
    schedule: RetrySchedule,
}

impl RegisterRetry for NoAnswerRetry<'_> {
    type Stop = WipeReason;

    fn stop_before_send(&mut self) -> Option<WipeReason> {
        self.context.cut_off(self.accepted_at)
    }

    async fn after_no_answer(&mut self) -> RetryStep<WipeReason> {
        let wait = self.schedule.next_delay();
        let elapsed = self.context.elapsed_since(self.accepted_at);
        if reply_is_late(elapsed.saturating_add(wait)) {
            return RetryStep::GiveUp;
        }
        self.context.cancel.sleep(wait).await;
        match self.context.cut_off(self.accepted_at) {
            Some(reason) => RetryStep::Stop(reason),
            None => RetryStep::Resend,
        }
    }
}
