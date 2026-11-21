// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants that leave with a device-bound message (ADR 0021 section
//! 2.5; card PS-502, holder SL-HOLD-PS502).
//!
//! A grant of this device's own mailbox goes inside the payload envelope of a
//! message, beside its text or alone (a grant-only control message), and only
//! through the one send path of the profile (`device_send.rs`), so it rides only
//! on a bound session that is `0x02` send-ready (rule R4) and its bytes are
//! written only into a `SecretPayload` (`pigeon_core::payload`).
//!
//! **The send gate, in order.** For every message the send path seals:
//!
//! 1. the session is `0x02` (the send path and the core seal refuse anything
//!    else);
//! 2. the device is the active holder of its id in the peer's held verified
//!    `DeviceList` (`commit.rs`, `ensure_holder`, before the seal);
//! 3. the peer is an accepted correspondent (`pigeon_store::correspondents`):
//!    a stranger whose first message was never answered gets no grant;
//! 4. the network the caller names (decision R5 of the holder note) is listed
//!    by the peer's verified `IdentityDoc` the profile holds, and this device
//!    has a mailbox there (steps 3 and 4 are row W10 of the grant gate,
//!    `Profile::grant_refusal` in `gate.rs`);
//! 5. the grant is appended inside the `SecretPayload` and leaves only through
//!    its send-ready exits.
//!
//! When a step refuses, a text message goes without a grant and a grant-only
//! message is refused with [`SdkError::GrantNotSent`]; nothing is sealed then
//! and no session state moves. A grant-only message runs steps 3 and 4 once
//! more before the send path starts, so a refused one confirms no record and,
//! when the peer's contact is held, fetches nothing. No record of a sent grant
//! exists (decision R4 of the holder note), so nothing is recorded as sent and
//! a later grant is never skipped. The sealed blob is returned, not delivered:
//! the `Put` and the intro path are PS-503's.

use std::sync::Arc;

use pigeon_core::{
    outbound::{OutboundConversation, SendingDevice},
    payload::{OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    account::AccountId, clock::Clock, device::DeviceId,
    identity_records::device_list::RemoteDevice, write_grant::WriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::error::{MailboxError, StoreError};

use crate::profile::{Profile, directory::stored_contacts::ReadContact};
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{GrantRefusal, SdkError},
    mailbox_vault,
    port::DirectoryNode,
};

/// What one send puts in its payload envelope, as the caller asked: a text or
/// nothing (a grant-only message), the network whose mailbox grant may go
/// with it, and the size class of the blob.
pub(in crate::profile) struct SendContent<'a> {
    text: Option<&'a [u8]>,
    network: &'a NetworkId,
    class: SizeClass,
}

impl<'a> SendContent<'a> {
    /// A message of `text`, with a grant of the mailbox in `network` when the
    /// send gate lets one go.
    pub(in crate::profile) const fn text(
        text: &'a [u8],
        network: &'a NetworkId,
        class: SizeClass,
    ) -> Self {
        Self {
            text: Some(text),
            network,
            class,
        }
    }

    /// A grant-only control message for the mailbox in `network`.
    pub(in crate::profile) const fn grant_only(network: &'a NetworkId, class: SizeClass) -> Self {
        Self {
            text: None,
            network,
            class,
        }
    }
}

impl Profile {
    /// Seals a grant-only control message for device `device_id` of `peer`
    /// (ADR 0021 section 2.5, way 2) and stores the session's new state;
    /// returns the blob of `class`. It goes through the one send path, so rule
    /// R4 and the send gate of the module documentation apply as to any
    /// message. This is the seal of the M1.3 grant-only sites: the acceptance
    /// of a correspondent ([`Profile::accept_correspondent`]) and the answer to
    /// a message an accepted device sent by the intro path because its `Put`
    /// was refused (ADR 0021 section 2.7; the intro path is PS-503's).
    ///
    /// # Errors
    /// [`SdkError::GrantNotSent`] when no grant may go to the device (the peer
    /// is not an accepted correspondent, the peer does not list `network`, this
    /// device has no mailbox there): nothing is sealed and the session state
    /// does not move, and when the peer's contact is held nothing is asked of
    /// `directory` either; otherwise the errors of [`Profile::seal_for_device`].
    #[expect(
        clippy::too_many_arguments,
        reason = "the send path's arguments and the grant's network and class"
    )]
    pub async fn seal_grant_only_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: DeviceId,
        network: &NetworkId,
        class: SizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        if let Err(refusal) = self.held_contact_grant_refusal(peer, network)? {
            return Err(SdkError::GrantNotSent(refusal));
        }
        self.seal_content_for_device(
            account,
            directory,
            (peer, device_id),
            &SendContent::grant_only(network, class),
            clock,
        )
        .await
    }

    /// The user accepted the request of `peer` (ADR 0021 section 2.5): makes
    /// it an accepted correspondent, then seals a grant-only message of this
    /// device's mailbox in `network` for each **active** device of the
    /// `DeviceList` the profile holds for it, in the size class `class`. A
    /// standby or revoked device gets none.
    ///
    /// Returns, for each active device id, its blob or why it was not sealed;
    /// one device that fails does not stop the others, and none of them is
    /// delivered here (the `Put` and the intro path are the caller's). A peer
    /// whose contact the profile does not hold has no device to grant: the list
    /// is empty and the peer is still a correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the set or the contact cannot be read or
    /// written; [`SdkError::PeerRecord`] for a stored contact that no longer
    /// verifies. The errors of one device's seal are in its entry, as
    /// [`Profile::seal_grant_only_for_device`] returns them.
    pub async fn accept_correspondent<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        network: &NetworkId,
        class: SizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<(DeviceId, Result<Vec<u8>, SdkError>)>, SdkError> {
        self.add_correspondent(peer)?;
        let Some(read) = self.read_contact(peer)? else {
            return Ok(Vec::new());
        };
        let mut sealed = Vec::new();
        for (device_id, _key) in read.contact.device_list().devices().active() {
            let blob = self
                .seal_grant_only_for_device(
                    account,
                    directory,
                    peer,
                    device_id,
                    network,
                    class,
                    Arc::clone(&clock),
                )
                .await;
            sealed.push((device_id, blob));
        }
        Ok(sealed)
    }

    /// Seals `content` on `conversation` for `device`, whose holder of the id
    /// in `basis` was checked: the payload carries a grant of the own mailbox
    /// in the content's network when the send gate lets one go.
    ///
    /// # Errors
    /// [`SdkError::GrantNotSent`] for a grant-only content whose grant may not
    /// go (nothing is sealed); [`SdkError::Store`] when the correspondents or
    /// the own mailbox cannot be read; [`SdkError::Core`] when the message does
    /// not seal.
    pub(in crate::profile) fn seal_content(
        &self,
        conversation: &mut OutboundConversation,
        content: &SendContent<'_>,
        sending: &SendingDevice<'_>,
        (basis, device): (&ReadContact, &RemoteDevice),
    ) -> Result<Vec<u8>, SdkError> {
        let offer = self.grant_offer(device.account_id(), basis, content.network)?;
        let payload = match (content.text, &offer) {
            (Some(text), Ok(grant)) => OutgoingPayload::text(text).with_grant(grant),
            (Some(text), Err(_)) => OutgoingPayload::text(text),
            (None, Ok(grant)) => OutgoingPayload::grant_only(grant),
            (None, Err(refusal)) => return Err(SdkError::GrantNotSent(*refusal)),
        };
        Ok(conversation.seal_from_device(&payload, content.class, sending)?)
    }

    /// The grant of this device's mailbox in `network` for `peer`, whose
    /// contact is `basis`, or why none may go: steps 3 and 4 of the send gate
    /// (module documentation). The checks run before the key is opened, so a
    /// refused grant opens no key. The refusal is the gate's alone: a mailbox
    /// that the gate saw and the load does not find is an error, not a refusal.
    fn grant_offer(
        &self,
        peer: &AccountId,
        basis: &ReadContact,
        network: &NetworkId,
    ) -> Result<Result<WriteGrant, GrantRefusal>, SdkError> {
        if let Err(refusal) =
            self.grant_refusal(peer, Some(basis.contact.identity_doc()), network)?
        {
            return Ok(Err(refusal));
        }
        // The gate saw an own mailbox in `network`, so the record is there; a
        // record that is gone since is a local fault (another handle removed
        // it), never a second reason a grant may not go: the gate is the one
        // place of row W10.
        let Some(mailbox) = mailbox_vault::load_mailbox(&self.database, &self.root_key, network)?
        else {
            return Err(SdkError::Store(StoreError::Mailbox(
                MailboxError::OwnMailboxChanged,
            )));
        };
        Ok(Ok(WriteGrant::new(
            network.clone(),
            mailbox.mailbox_id(),
            mailbox.write_key(),
            mailbox.registration_version(),
        )))
    }
}
