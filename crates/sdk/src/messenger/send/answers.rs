// SPDX-License-Identifier: AGPL-3.0-only
//! How the answer of a node to one blob is read, once for every caller: a `Put` with the recovery
//! of a `DENIED` (ADR 0021 section 2.15), and the answer of an intro queue.

use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::received_grants::ReceivedGrant;

use super::super::{Messenger, Receiver};
use crate::{
    error::{IntroSendError, SdkError, TransportError},
    port::{DirectoryConnector, NodeConnector},
};

/// What a `Put` with the recovery of a `DENIED` came to.
pub(super) enum PutOutcome {
    /// A node stored the blob.
    Taken,
    /// The node refused every grant there was to try: the caller's next route is the intro queue,
    /// or the copy waits for a new grant.
    Denied,
    /// Another failure than `DENIED`: nothing was refused for good, the caller decides what it
    /// means.
    Failed(SdkError),
}

/// What the intro queue of a device answered to one blob.
pub(super) enum IntroQueueAnswer {
    /// The node took the blob.
    Taken,
    /// The connection or the answer failed: nothing was refused.
    Unanswered(TransportError),
    /// The node gave no ticket or has no room now. It answers the same for a spent limiter, a
    /// device it does not serve and an unknown account, so nothing is known to be refused for
    /// good; what it means is the caller's (ADR 0021 section 2.6.2, rule 9).
    NotNow,
    /// The node answered and refused the blob for good: its size, or the put itself.
    Refused,
}

impl From<Result<(), IntroSendError>> for IntroQueueAnswer {
    fn from(sent: Result<(), IntroSendError>) -> Self {
        match sent {
            Ok(()) => Self::Taken,
            Err(IntroSendError::Transport(error)) => Self::Unanswered(error),
            Err(IntroSendError::TicketRefused | IntroSendError::QueueFull) => Self::NotNow,
            Err(IntroSendError::BlobSizeRefused | IntroSendError::PutRefused) => Self::Refused,
        }
    }
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// `blob` put into the mailbox `grant` names, at the node it names, with the recovery of a
    /// `DENIED` (ADR 0021 section 2.15): read the own mailbox once through `inbox`, and put again
    /// only when the grant `device` holds for `network` is another mailbox or another registration
    /// version, at the node of that grant. The rotation and the fan-out, which have no receiver,
    /// never come here: they never `Put` (ADR 0021 section 2.16).
    ///
    /// # Errors
    /// The read of the own mailbox and of the held grants fail as they do elsewhere
    /// ([`SdkError::Store`], [`SdkError::OwnDeviceRemoved`]); a failed `Put` is
    /// [`PutOutcome::Failed`].
    pub(super) async fn put_with_recovery(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        device: &RemoteDevice,
        network: &NetworkId,
        grant: &ReceivedGrant,
        blob: &[u8],
    ) -> Result<PutOutcome, SdkError> {
        match self.put_once(grant, blob).await {
            PutOutcome::Denied => {}
            settled @ (PutOutcome::Taken | PutOutcome::Failed(_)) => return Ok(settled),
        }
        // The node refused the grant: the contact may have rotated its mailbox and written the
        // new grant to ours.
        inbox.take_grants_from_mailbox().await?;
        let Some(fresh) = self.profile.held_grant(device, network)? else {
            return Ok(PutOutcome::Denied);
        };
        if (fresh.mailbox_id(), fresh.registration_version())
            == (grant.mailbox_id(), grant.registration_version())
            || Self::put_withheld(inbox, &fresh)
        {
            return Ok(PutOutcome::Denied);
        }
        Ok(self.put_once(&fresh, blob).await)
    }

    /// One `Put` of `blob` with `grant`, its answer read once: `DENIED` is its own outcome.
    async fn put_once(&self, grant: &ReceivedGrant, blob: &[u8]) -> PutOutcome {
        match self.put(grant, blob.to_vec()).await {
            Ok(()) => PutOutcome::Taken,
            Err(error) if error.is_denied() => PutOutcome::Denied,
            Err(error) => PutOutcome::Failed(error),
        }
    }
}

#[cfg(test)]
mod tests;
