// SPDX-License-Identifier: AGPL-3.0-only
//! Sending a message to a contact card (ADR 0021 sections 2.5, 2.7, 2.13, 2.15; ADR 0011 section
//! 2.6). A card names an account and its nodes: the first holds the mailbox, the others are intro
//! nodes. Per send:
//! 1. The `IdentityDoc` of the first intro node that answers must name the claimed account; only
//!    then is the `DeviceList` stored. An identity change refuses a verified contact
//!    ([`SdkError::VerifiedIdentityChanged`]) and warns for an unverified one.
//! 2. Each active device gets its own sealed message: a `Put` when a grant is held (a `DENIED`
//!    starts the recovery of ADR 0021 section 2.15, then the intro queue; any other failure is a
//!    retryable [`Delivery::Failed`]), else an intro blob, node by node in card order.
//!
//! The text is written once to the local chat history, in the transaction that stores the first
//! copy of the send, whichever device it is for; every later copy carries the index of that row.
//! A failed write fails the whole send ([`SdkError::HistoryWrite`]) before any other device is
//! routed: no copy exists, no ratchet moved, and the caller keeps the text.
//!
//! Every copy is stored with its session row; one no node took stays queued and is sent again
//! ([`Messenger::resend_queued`]). A copy a node took awaits its acknowledgement, and one that
//! nothing answers is sealed again once from its history row, then fails. No log line or error
//! carries a message, blob, grant or address.

mod answers;
mod copies;
mod fanout;
mod outbox;
mod report;
mod reseal;
mod routes;

use std::sync::Arc;

use pigeon_core::outbox::{MessageId as CoreMessageId, state::Admission};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::RecordError,
    identity_records::identity_doc::account_of_doc,
};
use pigeon_proto::identity_records::NetworkId;

pub use self::copies::{
    DeliveryState, DroppedReason, FailedReason, MessageId, OutboxCap, QueuedCopyRef,
};
pub use self::fanout::FanoutReport;
pub(crate) use self::outbox::OutboxPacing;
pub use self::outbox::ResendReport;
pub use self::report::{Delivery, DeviceUnreachable, SendReport};
use super::{Messenger, Receiver};
use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    contact_card::{CardNodes, ContactCard},
    contacts::{StoredContact, block_or},
    directory::{DirectoryClient, FetchKind},
    error::SdkError,
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::MailboxVault as _,
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::{ContentKind, CopyRoute, QueueCopy, SentRow},
};

/// What a send carries to each device.
#[derive(Clone, Copy)]
enum Content<'a> {
    /// A text message; a grant of this device's mailbox goes with it when the
    /// send gate lets one go.
    Text(&'a [u8]),
    /// A grant-only message: the answer to a message request (ADR 0021 section
    /// 2.5).
    GrantOnly,
}

impl Content<'_> {
    /// What this content is, for the caps of the copy a seal of it queues.
    const fn kind(self) -> ContentKind {
        match self {
            Self::Text(_) => ContentKind::Text,
            Self::GrantOnly => ContentKind::GrantOnly,
        }
    }
}

/// Where the copies a route queues come from.
#[derive(Clone)]
enum Origin {
    /// A new send: the copies of a text share the history row of the send, which the first one
    /// that commits writes; a grant-only message has none.
    Send(Option<Arc<SentRow>>),
    /// The one new seal of a copy a node took and nothing acknowledged: it keeps the id, takes
    /// the text from the history row `history_index` and the time `sent_ms` of that row.
    Reseal {
        id: CoreMessageId,
        history_index: u64,
        sent_ms: u64,
    },
}

/// One device of the recipient and what is sent to it.
struct Target<'a> {
    peer: &'a AccountId,
    device_id: DeviceId,
    network: &'a NetworkId,
    content: Content<'a>,
    origin: Origin,
}

impl Target<'_> {
    /// The caps a copy of this target is queued under: the new seal of a text that already holds
    /// its place takes the queued caps only.
    const fn admission(&self) -> Admission {
        match self.origin {
            Origin::Send(_) => self.content.kind().admission(),
            Origin::Reseal { .. } => Admission::Continuation,
        }
    }

    /// A new copy of this target for `route`: with a fresh id for a send, with the id of the copy
    /// it seals again for a re-seal.
    fn copy(&self, route: CopyRoute) -> QueueCopy {
        match &self.origin {
            Origin::Send(Some(row)) => QueueCopy::of_text(route, Arc::clone(row)),
            Origin::Send(None) => QueueCopy::fresh(route),
            Origin::Reseal {
                id,
                history_index,
                sent_ms,
            } => QueueCopy::resealed(*id, route, *history_index, *sent_ms),
        }
    }

    /// The time every copy of this target's text carries in its payload, in milliseconds since
    /// 1970: the time of the history row of the send. `None` for a target with no text.
    fn sent_ms(&self) -> Option<u64> {
        match &self.origin {
            Origin::Send(row) => row.as_ref().map(|row| row.time_ms()),
            Origin::Reseal { sent_ms, .. } => Some(*sent_ms),
        }
    }
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// Seals `text` for every active device of the account `card` names and
    /// delivers it (see the module documentation). A grant of this device's
    /// mailbox in `network` goes with the text when the send gate lets one go.
    ///
    /// `inbox` is the [`Receiver`] of this device that
    /// [`Messenger::publish_inbox`] returned: a `Put` that the node refuses with
    /// `DENIED` reads the own mailbox through it, so that no second reader, no
    /// second cursor and no second linking state exist. A message that read
    /// finds waits for the next [`Receiver::poll`].
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device;
    /// [`SdkError::ReceiverOfAnotherProfile`] for a receiver of another profile;
    /// [`SdkError::Transport`] when no intro node of the card answers the
    /// directory; [`SdkError::PeerRecord`] and [`SdkError::PeerBundle`] when the
    /// node serves a document of another account or records that do not verify;
    /// [`SdkError::OwnListAsContactList`] for a card of this account;
    /// [`SdkError::VerifiedIdentityChanged`] for a verified contact whose
    /// identity is marked changed, also when the records a node served just
    /// showed the change (see the module documentation). A failure for one
    /// device is in its [`Delivery`], not here.
    pub async fn send(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        card: &ContactCard,
        network: &SdkNetworkId,
        text: &[u8],
    ) -> Result<SendReport, SdkError> {
        self.deliver(inbox, card, network.as_proto(), Content::Text(text))
            .await
    }

    /// The user accepted the message request of the account `card` names (ADR
    /// 0021 section 2.5): makes it an accepted correspondent and sends a
    /// grant-only message of this device's mailbox in `network` to each of its
    /// active devices, by the route [`Messenger::send`] takes. A device that is
    /// not reached is [`Delivery::Unreachable`].
    ///
    /// # Errors
    /// As [`Messenger::send`].
    pub async fn accept(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        card: &ContactCard,
        network: &SdkNetworkId,
    ) -> Result<SendReport, SdkError> {
        self.deliver(inbox, card, network.as_proto(), Content::GrantOnly)
            .await
    }

    /// The account `card` names, as the lower type: the body of
    /// [`Messenger::confirm_senders`], which holds the rules and the errors.
    pub(crate) async fn confirm_senders_crypto(
        &self,
        card: &ContactCard,
    ) -> Result<AccountId, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let addresses: Vec<&str> = card.node_addresses().collect();
        let nodes = CardNodes::of(&addresses)?;
        let (_directory, peer, _contact) = self.fetch_contact(card, &nodes).await?;
        Ok(peer)
    }

    /// Fetches the `DeviceList` of the account `card` names the way step 1 of a
    /// send does (see the module documentation), and seals and sends nothing:
    /// the list is stored as the contact, and its active devices count as
    /// fetched in this open of the profile. A message that one of them sends
    /// after this call, on its session, names its sender
    /// ([`InboxOutcome::Message`](crate::InboxOutcome::Message)); without a fetch
    /// in the open it would be an `UnconfirmedMessage` (ADR 0002 section 2.10,
    /// R7 receive side). This is how a program that only receives, such as one
    /// run of the command-line `receive`, confirms the sender it expects.
    ///
    /// Returns the account the card's node proved, never the card's claim
    /// alone. The account does not become an accepted correspondent.
    ///
    /// # Errors
    /// As step 1 of [`Messenger::send`]: [`SdkError::OwnDeviceRemoved`],
    /// [`SdkError::Transport`] when no intro node of the card answers,
    /// [`SdkError::PeerRecord`] and [`SdkError::PeerEquivocation`] for records
    /// that do not verify or a fork, [`SdkError::OwnListAsContactList`] for a
    /// card of this account, and [`SdkError::Store`]. Nothing is recorded as
    /// fetched then.
    pub async fn confirm_senders(&self, card: &ContactCard) -> Result<SdkAccountId, SdkError> {
        self.confirm_senders_crypto(card)
            .await
            .map(SdkAccountId::from_crypto)
    }

    async fn deliver(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        card: &ContactCard,
        network: &NetworkId,
        content: Content<'_>,
    ) -> Result<SendReport, SdkError> {
        if !inbox.is_of(self.profile) {
            return Err(SdkError::ReceiverOfAnotherProfile);
        }
        // A removed device seals and connects nothing; each put and intro takes
        // its own permit right before it is sent.
        let _ = self.profile.refuse_when_removed()?;
        let addresses: Vec<&str> = card.node_addresses().collect();
        let nodes = CardNodes::of(&addresses)?;
        let (mut directory, peer, document) = self.resolve_at_answering_node(card, &nodes).await?;
        let contact = match self.store_fetched(&mut directory, &peer, &document).await {
            Ok(contact) => contact,
            Err(refused) => return Err(self.block_or(&peer, refused)),
        };
        let gate = self.profile.send_gate(&peer)?;
        self.profile.add_correspondent_crypto(&peer)?;
        let row = match content {
            Content::Text(_) => Some(self.profile.sent_row_now()),
            Content::GrantOnly => None,
        };
        let mut devices = Vec::new();
        let mut copies = Vec::new();
        for (device_id, _key) in contact.device_list_crypto().devices().active() {
            let target = Target {
                peer: &peer,
                device_id,
                network,
                content,
                origin: Origin::Send(row.clone()),
            };
            let routed = self.route(inbox, &mut directory, &nodes, &target).await;
            // The row is written with the first copy that commits: its failure leaves nothing of
            // the send anywhere, and no other device is routed after it.
            if let Delivery::Failed(SdkError::HistoryWrite(error)) = &routed.delivery {
                return Err(SdkError::HistoryWrite(*error));
            }
            if let Some(id) = routed.copy {
                copies.push(QueuedCopyRef {
                    device: SdkDeviceId::from_crypto(device_id),
                    id,
                });
            }
            devices.push((device_id, routed.delivery));
        }
        Ok(SendReport::new(devices, copies, gate.warns()))
    }

    /// The error of a send whose records `peer`'s node served were refused: the
    /// block when `peer` is a verified contact marked changed (the refused
    /// records may be the ones that marked it), else `refused` as it is.
    fn block_or(&self, peer: &AccountId, refused: SdkError) -> SdkError {
        block_or(&self.profile.send_gate(peer), refused)
    }

    /// Step 1 of a send (see the module documentation): the account `card`
    /// claims, proven at the first intro node of `nodes` that answers, its list
    /// fetched there and stored as the contact. Returns that directory
    /// connection, the proven account and the stored contact.
    ///
    /// The fetch is also the list fetch of the first send after an open (spec
    /// section 3.11.4, R4): the profile records the active devices of the
    /// stored contact as fetched, so the seals of the send ask no second time
    /// and the messages those devices send in this open name their sender. Only
    /// after the acceptance returned `Ok`.
    async fn fetch_contact(
        &self,
        card: &ContactCard,
        nodes: &CardNodes<'_>,
    ) -> Result<
        (
            DirectoryClient<<C as DirectoryConnector>::Node>,
            AccountId,
            StoredContact,
        ),
        SdkError,
    > {
        let (mut directory, peer, document) = self.resolve_at_answering_node(card, nodes).await?;
        let contact = self.store_fetched(&mut directory, &peer, &document).await?;
        Ok((directory, peer, contact))
    }

    /// The rest of step 1 once `peer` is proven by `document`: its list fetched
    /// from `directory` and both stored as the contact, whose active devices
    /// count as fetched in this open (`Profile::fetch_and_accept_contact`).
    async fn store_fetched(
        &self,
        directory: &mut DirectoryClient<<C as DirectoryConnector>::Node>,
        peer: &AccountId,
        document: &[u8],
    ) -> Result<StoredContact, SdkError> {
        self.profile
            .fetch_and_accept_contact(directory, peer, document)
            .await
    }

    /// The directory connection of the first intro node that **answers** the
    /// fetch of the claimed account's `IdentityDoc`, with the proven account and
    /// the document. A node that connects and then fails, or does not hold the
    /// document, is passed over; a document that does not verify ends the send.
    async fn resolve_at_answering_node(
        &self,
        card: &ContactCard,
        nodes: &CardNodes<'_>,
    ) -> Result<
        (
            DirectoryClient<<C as DirectoryConnector>::Node>,
            AccountId,
            Vec<u8>,
        ),
        SdkError,
    > {
        let mut last = SdkError::NoNodeAddress;
        for address in nodes.intro {
            let node = match self.connector.connect_directory(address).await {
                Ok(node) => node,
                Err(error) => {
                    last = error.into();
                    continue;
                }
            };
            let mut directory = DirectoryClient::new(node);
            match resolve_claimed_account(&mut directory, *card.account_bytes()).await {
                Ok((peer, document)) => return Ok((directory, peer, document)),
                Err(error @ SdkError::Transport(_)) => last = error,
                Err(other) => return Err(other),
            }
        }
        Err(last)
    }
}

/// The account `claimed` (the account bytes of a card, or of a carried
/// correspondent), checked on the `IdentityDoc` the directory serves for the
/// claim (spec section 3.13.7): the two keys of the document must name exactly
/// the claimed account, compared before the document or the account is used for
/// anything. Returns the account and the document bytes.
///
/// The account of the document's keys (`account_of_doc`) is a lookup key, never
/// a proof: a document with the claimed account's classical key and another PQ
/// key names another account and is refused here, as is a consistent document of
/// another account. The proof is `VerifiedIdentityDoc::verify` of the same bytes
/// for this account, signatures included, which the contact rules run when the
/// document is stored as a contact (`Profile::accept_contact`, and the fold of
/// `Profile::add_contact_from_answers`); no signature is checked here.
///
/// # Errors
/// [`SdkError::Transport`] when the node does not answer;
/// [`SdkError::PeerBundle`] with `DeviceNotActive` is never returned here;
/// [`SdkError::PeerRecord`] for a document that does not decode, whose keys are
/// not canonical or name another account.
pub(super) async fn resolve_claimed_account<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    claimed: [u8; 32],
) -> Result<(AccountId, Vec<u8>), SdkError> {
    let document = directory
        .fetch_record(FetchKind::IdentityDoc, claimed)
        .await?;
    let account = account_of_doc(&document)?;
    if account.as_bytes() != &claimed {
        return Err(RecordError::WrongAccount.into());
    }
    Ok((account, document))
}
