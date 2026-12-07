// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants that leave with a device-bound message (ADR 0021 section
//! 2.5).
//!
//! A grant of this device's own mailbox goes inside the payload envelope of a
//! message, beside its text or alone, and only through the one send path of the
//! profile (`device_send.rs`), so it rides only on a `0x02` send-ready session
//! (rule R4) and its bytes are written only into a `SecretPayload`. The send
//! gate, in order: the session is `0x02`; the device is the active holder of
//! its id in the peer's held `DeviceList` (`commit.rs`, `ensure_holder`); the
//! peer is an accepted correspondent; the named network is listed by the peer's
//! verified `IdentityDoc` and this device has a mailbox there (row W10,
//! `Profile::seal_refusal` in `gate.rs`). When a step refuses, a text goes
//! without a grant and a grant-only message is refused with
//! [`SdkError::GrantNotSent`], with nothing sealed. No record of a sent grant
//! exists, so a later grant is never skipped.

use std::sync::Arc;

use pigeon_core::{
    grants::gate::GrantRefusal as CoreGrantRefusal,
    outbound::OutboundConversation,
    outbox::{MessageId, state::Admission},
    payload::{OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    account::AccountId, clock::Clock, device::DeviceId,
    identity_records::device_list::RemoteDevice, write_grant::WriteGrant,
};
use pigeon_proto::identity_records::NetworkId;

use crate::profile::{
    Profile, devices::own_records::PublishedRecords, directory::stored_contacts::ReadContact,
    sessions::device_send::QueueCopy,
};
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{GrantRefusal, SdkError},
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::{OwnMailboxGrant as _, load_own_mailbox_or_fault},
    port::DirectoryNode,
    size_class::SizeClass as SdkSizeClass,
};

/// What one send puts in its payload envelope, as the caller asked: a text
/// with the id of its copy, nothing (a grant-only message) or the
/// acknowledgement of a received copy, the network whose mailbox grant may go
/// with a text or a grant-only message, and the size class of the blob.
pub(in crate::profile) struct SendContent<'a> {
    body: Body<'a>,
    network: &'a NetworkId,
    class: SizeClass,
}

/// The body of a [`SendContent`].
enum Body<'a> {
    /// A text, the id of the copy that carries it and the time of its send in
    /// milliseconds, the same on every copy of the send.
    Text(&'a [u8], MessageId, u64),
    /// A grant-only message.
    GrantOnly,
    /// An acknowledgement of the received copy of this id, alone.
    Ack(MessageId),
}

impl<'a> SendContent<'a> {
    /// A message of `text` in the copy `id`, sent at `sent_ms`, with a grant
    /// of the mailbox in `network` when the send gate lets one go.
    pub(in crate::profile) const fn text(
        text: &'a [u8],
        id: MessageId,
        sent_ms: u64,
        network: &'a NetworkId,
        class: SizeClass,
    ) -> Self {
        Self {
            body: Body::Text(text, id, sent_ms),
            network,
            class,
        }
    }

    /// A grant-only control message for the mailbox in `network`.
    pub(in crate::profile) const fn grant_only(network: &'a NetworkId, class: SizeClass) -> Self {
        Self {
            body: Body::GrantOnly,
            network,
            class,
        }
    }

    /// An acknowledgement-only control message of the received copy `acked`,
    /// sent into the mailbox in `network`; no grant goes with it.
    pub(in crate::profile) const fn ack(
        acked: MessageId,
        network: &'a NetworkId,
        class: SizeClass,
    ) -> Self {
        Self {
            body: Body::Ack(acked),
            network,
            class,
        }
    }

    /// The text of a message, which the history row of its send holds.
    pub(in crate::profile) const fn text_bytes(&self) -> Option<&'a [u8]> {
        match self.body {
            Body::Text(text, ..) => Some(text),
            Body::GrantOnly | Body::Ack(_) => None,
        }
    }

    /// The admission of the copy this content is queued as
    /// ([`ContentKind::admission`]).
    pub(in crate::profile) const fn admission(&self) -> Admission {
        self.body.kind().admission()
    }
}

impl Body<'_> {
    /// What this body is, without its bytes.
    const fn kind(&self) -> ContentKind {
        match self {
            Self::Text(..) => ContentKind::Text,
            Self::GrantOnly => ContentKind::GrantOnly,
            Self::Ack(_) => ContentKind::Ack,
        }
    }
}

/// What a send carries, without its bytes: the one input of the caps a copy
/// is queued under.
#[derive(Clone, Copy)]
pub(crate) enum ContentKind {
    /// A text and its id.
    Text,
    /// A grant-only message.
    GrantOnly,
    /// An acknowledgement-only message.
    Ack,
}

impl ContentKind {
    /// The caps a copy of this content is queued under (ADR 0021 section
    /// 2.6.2): a text awaits its acknowledgement, a grant-only message ends
    /// when a node takes it, and an acknowledgement, made due by a received
    /// text, ends the same way and takes only the acknowledgement share.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(crate) const fn admission(self) -> Admission {
        match self {
            Self::Text => Admission::Message,
            Self::GrantOnly => Admission::Control,
            Self::Ack => Admission::Acknowledgement,
        }
    }
}

/// One device of a peer: the account and the device id a send is for.
#[derive(Clone, Copy)]
pub(in crate::profile) struct PeerDevice<'a> {
    /// The account of the peer.
    pub(in crate::profile) peer: &'a AccountId,
    /// The id of the device among the peer's devices.
    pub(in crate::profile) device_id: DeviceId,
}

/// A device a send is for, and the contact `basis` it was read from. Nothing
/// is checked yet: `seal_and_commit` asks the holder rule of the device
/// against `basis` before it seals.
#[derive(Clone, Copy)]
pub(in crate::profile) struct DeviceAndBasis<'a> {
    /// The contact as read before the send.
    pub(in crate::profile) basis: &'a ReadContact,
    /// The device the send is for.
    pub(in crate::profile) device: &'a RemoteDevice,
}

impl Profile {
    /// Seals a grant-only control message for device `device_id` of `peer` (ADR
    /// 0021 section 2.5, way 2) through the one send path, so rule R4 and the
    /// send gate apply; the session does not move when no grant may go.
    ///
    /// # Errors
    /// `GrantNotSent` (nothing sealed), those of the seal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the send path's arguments and the grant's network and class"
    )]
    pub(crate) async fn seal_grant_only_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: SdkDeviceId,
        network: &SdkNetworkId,
        class: SdkSizeClass,
        clock: Arc<dyn Clock>,
        queue: Option<&QueueCopy>,
    ) -> Result<Vec<u8>, SdkError> {
        let (device_id, network, class) =
            (device_id.to_crypto(), network.as_proto(), class.to_core());
        if let Err(refusal) = self.held_contact_grant_refusal(peer, network)? {
            return Err(SdkError::GrantNotSent(GrantRefusal::from_core(refusal)));
        }
        self.seal_content_for_device(
            account,
            directory,
            PeerDevice { peer, device_id },
            &SendContent::grant_only(network, class),
            clock,
            queue,
        )
        .await
    }

    /// Seals `content` on `conversation` for the device of `target`; its
    /// holder rule was asked first by `seal_and_commit`, the only caller. The
    /// payload of a text or a grant-only message carries a grant of the own
    /// mailbox when the send gate lets one go; an acknowledgement carries
    /// none, and no key is opened for it. Errors: `GrantNotSent` (nothing
    /// sealed), `Store`, `Core`.
    pub(in crate::profile) fn seal_content(
        &self,
        conversation: &mut OutboundConversation,
        content: &SendContent<'_>,
        own_records: &PublishedRecords,
        target: DeviceAndBasis<'_>,
    ) -> Result<Vec<u8>, SdkError> {
        let DeviceAndBasis { basis, device } = target;
        let mut seal = |payload: &OutgoingPayload<'_>| {
            self.permitted_signer()?.seal_from_device(
                conversation,
                payload,
                content.class,
                own_records,
            )
        };
        match &content.body {
            Body::Text(text, id, sent_ms) => {
                match self.grant_offer(device.account_id(), basis, content.network)? {
                    Ok(grant) => {
                        seal(&OutgoingPayload::text(text, id, *sent_ms).with_grant(&grant))
                    }
                    Err(_) => seal(&OutgoingPayload::text(text, id, *sent_ms)),
                }
            }
            Body::GrantOnly => {
                match self.grant_offer(device.account_id(), basis, content.network)? {
                    Ok(grant) => seal(&OutgoingPayload::grant_only(&grant)),
                    Err(refusal) => Err(SdkError::GrantNotSent(GrantRefusal::from_core(refusal))),
                }
            }
            Body::Ack(acked) => seal(&OutgoingPayload::delivery_ack(acked)),
        }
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
    ) -> Result<Result<WriteGrant, CoreGrantRefusal>, SdkError> {
        if let Err(refusal) =
            self.seal_refusal(peer, basis.contact.identity_doc_crypto(), network)?
        {
            return Ok(Err(refusal));
        }
        // The gate saw an own mailbox in `network`, so the record is there; a
        // record that is gone since is a local fault, never a second reason a
        // grant may not go: the gate is the one place of row W10.
        Ok(Ok(load_own_mailbox_or_fault(self, network)?.write_grant()))
    }
}
