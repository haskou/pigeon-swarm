// SPDX-License-Identifier: AGPL-3.0-only
//! How the answer of a node to one blob is read, once for every caller: a `Put` with the recovery
//! of a `DENIED` (ADR 0021 section 2.15), and the answer of an intro queue.

use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_store::received_grants::ReceivedGrant;

use super::super::{Messenger, Receiver};
use crate::{
    error::{IntroSendError, SdkError, TransportError},
    node_address::ConnectFailure,
    port::{DirectoryConnector, NodeConnector},
    profile::UseOfNetwork,
};

/// What a `Put` with the recovery of a `DENIED` came to.
pub(super) enum PutOutcome {
    /// A node stored the blob.
    Taken,
    /// No grant there was to try is of use: its node refused it, or this device may not dial its
    /// address. The last one counts as withheld from now on
    /// ([`Receiver::withholds_put_with`]), so the caller's next route is the intro queue.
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
    /// only when the grant `device` holds for the network of `used` is another mailbox or another registration
    /// version, at the node of that grant. A grant that is refused after that, or whose address
    /// this device may not dial, is remembered for this open: no `Put` goes by it again until the
    /// contact sends another one (ADR 0021 section 2.6.2, rule 11). The rotation and the fan-out,
    /// which have no receiver, never come here: they never `Put` (ADR 0021 section 2.16).
    ///
    /// # Errors
    /// The read of the own mailbox and of the held grants fail as they do elsewhere
    /// ([`SdkError::Store`], [`SdkError::OwnDeviceRemoved`], [`SdkError::NetworkNotInUse`]); a failed `Put` is
    /// [`PutOutcome::Failed`].
    pub(super) async fn put_with_recovery(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        device: &RemoteDevice,
        used: &UseOfNetwork,
        grant: &ReceivedGrant,
        blob: &[u8],
    ) -> Result<PutOutcome, SdkError> {
        let mut answer = self.put(used, grant, blob.to_vec()).await;
        let mut fresh = None;
        if answer.as_ref().is_err_and(SdkError::is_denied) {
            // The node refused the grant: the contact may have rotated its mailbox and written the
            // new grant to ours.
            inbox.take_grants_from_mailbox().await?;
            fresh = self
                .profile
                .held_grant(device, used.as_proto())?
                .filter(|held| {
                    (held.mailbox_id(), held.registration_version())
                        != (grant.mailbox_id(), grant.registration_version())
                        && !Self::put_withheld(inbox, held)
                });
            if let Some(fresh) = &fresh {
                answer = self.put(used, fresh, blob.to_vec()).await;
            }
        }
        Ok(match answer {
            Ok(()) => PutOutcome::Taken,
            Err(error) if error.is_denied() || is_destination_refused(&error) => {
                inbox.refuse_put_with(fresh.as_ref().unwrap_or(grant));
                PutOutcome::Denied
            }
            Err(error) => PutOutcome::Failed(error),
        })
    }
}

/// Whether this device may not dial the address of the node: the destination rule or the dial
/// filter refused it, so no later try helps.
fn is_destination_refused(error: &SdkError) -> bool {
    matches!(error, SdkError::Transport(error)
        if ConnectFailure::of(error) == Some(ConnectFailure::DestinationRefused))
}

#[cfg(test)]
mod tests;
