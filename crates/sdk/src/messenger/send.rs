// SPDX-License-Identifier: AGPL-3.0-only
//! Sending a message to a messaging target (ADR 0021 sections 2.5, 2.7, 2.13, 2.15, 2.16; ADR 0011
//! section 2.6): a contact card the recipient issued, whose first node holds the mailbox and whose
//! others are intro nodes, or the target this device made of a held contact
//! ([`crate::MessagingTarget`]); both name intro nodes only, and a `Put` goes to the node of the
//! grant held (section 2.16.1). Per send:
//! 1. The `IdentityDoc` of the first intro node that answers must name the claimed account; only
//!    then is the `DeviceList` stored. An identity change of an accepted correspondent refuses a
//!    verified contact ([`SdkError::VerifiedIdentityChanged`]) and warns for an unverified one; an
//!    account that was never accepted is refused, verified or not
//!    ([`SdkError::ChangedIdentityNotAccepted`]), and before any node is asked when the change is
//!    stored already.
//! 2. Each active device gets its own sealed message: a `Put` at the node of the grant when a
//!    grant is held (a `DENIED` starts the recovery of ADR 0021 section 2.15, then the intro
//!    queue; any other failure is a retryable [`Delivery::Failed`]), else an intro blob, node by
//!    node in card order.
//!
//! A list with no active device is [`SdkError::NoActiveDevice`], decided after the list is stored
//! and before anything else is written: no history row, copy or kept text, and no new
//! correspondent. The report of a send is never empty, and a send in which every device failed
//! before a copy was committed (a cap of the outbox, no grant or bundle usable, a transport failure
//! with the send gate closed) is the error of its first failed device, in device-id order.
//!
//! The text is written once to the local chat history, in the transaction that stores the first
//! copy of the send, whichever device it is for; every later copy carries the index of that row.
//! A failed write of the first copy is the error of the send ([`SdkError::HistoryWrite`]) before
//! any other device is routed: no copy exists, no ratchet moved, and the caller keeps the text. A
//! later copy is refused the same way when a delete of the conversation replaced the row the send
//! holds meanwhile: the copies of the devices routed before it are committed, so the send is a
//! report that names them ([`SendReport::copies`]) and marks that device and every one after it as
//! [`Delivery::Failed`]; an error means that nothing of the send was committed and a report that
//! at least one copy was (ADR 0021 section 2.6.2, "What a send reports"). The accepted
//! correspondent record is written before the first seal, because the grant that goes with the
//! copy is decided on it; it is the user's act of writing to the account, it is written once, in a
//! transaction that reads the mark of an identity change again on the contact just stored, and it
//! stays on every error after it: the refusal of the first copy and the failure of every device.
//!
//! An unsent text ([`Messenger::send_unsent`]) is read before the first wait, and the transaction
//! that writes the history row ends it. One that is gone by then ends the whole send: no copy
//! exists, and no device after it is routed.
//!
//! A text for an accepted correspondent that cannot be sealed yet, because no node gave the list
//! or the bundle or a session cannot be confirmed, is kept as one pending row per device and
//! reported as [`Delivery::Queued`]; the drain seals it once the keys arrive (the `pending`
//! module). For any other account that failure is the error of the send and nothing is kept.
//!
//! Every copy is stored with its session row; one no node took stays queued and is sent again
//! ([`Messenger::resend_queued`]). A copy a node took awaits its acknowledgement, and one that
//! nothing answers is sealed again once from its history row, then fails. No log line or error
//! carries a message, blob, grant or address.

mod accepted;
mod answers;
mod behind;
mod copies;
mod fanout;
mod inbox_first;
mod outbox;
mod pending;
mod report;
mod reseal;
mod routes;
mod rows;
mod waiting_copy;
mod withheld;

use std::sync::Arc;

use pigeon_core::{
    history::row_id::RowId,
    outbox::{MessageId as CoreMessageId, state::Admission},
};
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    device::DeviceId,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{OutboxError, StoreError},
    outbox::StateBaseKey,
};
use zeroize::Zeroizing;

use self::accepted::Delivered;
pub use self::accepted::{AcceptReport, ReplyNotMade};
pub use self::copies::{
    DeliveryState, DroppedReason, FailedReason, HistoryRowId, MessageId, OutboxCap, QueuedCopyRef,
};
pub use self::fanout::FanoutReport;
pub use self::report::{Delivery, DeviceUnreachable, KeptText, ResendReport, SendReport};
pub use self::rows::{CopyOfRow, DeviceDelivery, RowDelivery, ToSendKinds};
use super::{Messenger, Receiver};
use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    contact_card::{CardNodes, ContactCard},
    contacts::{StoredContact, block_or},
    directory::{DirectoryClient, FetchKind, claim::account_of_claim},
    error::SdkError,
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::MailboxVault as _,
    messaging_target::{AsMessagingTarget, MessagingTarget},
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::{ContentKind, CopyRoute, QueueCopy, ReadContact, SentRow, UseOfNetwork},
};

/// What a send carries to each device, with where its copies come from: a variant holds exactly
/// what its copies need, so a text with no send row, or a grant-only message with a row or a
/// re-seal, cannot be built.
#[derive(Clone)]
enum Content<'a> {
    /// A new text; a grant of this device's mailbox goes with it when the send gate lets one go.
    /// The copies of a text share the history row of the send, which the first one that commits
    /// writes.
    Text { text: &'a [u8], row: Arc<SentRow> },
    /// A grant-only message: the answer to a message request (ADR 0021 section 2.5). It has no
    /// text and no history row.
    GrantOnly,
    /// The one new seal of a copy a node took and nothing acknowledged: it keeps the id, takes
    /// the text from the history row `history_index` and the time `sent_ms` of that row. `silent`
    /// is the session state of the first seal, which this one never goes on; `None` for a copy
    /// that is still queued.
    Reseal {
        text: &'a [u8],
        id: CoreMessageId,
        history_index: u64,
        sent_ms: u64,
        silent: Option<StateBaseKey>,
    },
    /// The one seal of a text kept until its keys arrived: it keeps the id of the kept text and
    /// takes the text from its history row `history_index`, written at `sent_ms`; the queued
    /// copy carries the enqueue time `enqueued_at` of the kept text (unix seconds).
    Kept {
        text: &'a [u8],
        id: CoreMessageId,
        history_index: u64,
        enqueued_at: u64,
        sent_ms: u64,
    },
}

impl Content<'_> {
    /// What this content is, for the caps of the copy a seal of it queues.
    const fn kind(&self) -> ContentKind {
        match self {
            Self::Text { .. } | Self::Reseal { .. } | Self::Kept { .. } => ContentKind::Text,
            Self::GrantOnly => ContentKind::GrantOnly,
        }
    }

    /// The text of this content and the time every copy of it carries in its payload, in
    /// milliseconds since 1970 (the time of the history row of the send); `None` for a message
    /// with no text.
    fn text_sent(&self) -> Option<(&[u8], u64)> {
        match self {
            Self::Text { text, row } => Some((text, row.time_ms())),
            Self::Reseal { text, sent_ms, .. } | Self::Kept { text, sent_ms, .. } => {
                Some((text, *sent_ms))
            }
            Self::GrantOnly => None,
        }
    }
}

/// The text a send is asked to carry.
struct Outgoing<'a> {
    text: &'a [u8],
    /// The unsent text it was read from, which the write of its history row ends.
    unsent: Option<RowId>,
}

/// An unsent text read for the call that ends it. No `Debug`: it holds message plaintext.
pub(crate) struct ReadUnsent {
    row: RowId,
    network: SdkNetworkId,
    text: Zeroizing<Vec<u8>>,
}

impl ReadUnsent {
    /// The network the text was stored for.
    pub(crate) const fn network(&self) -> &SdkNetworkId {
        &self.network
    }
}

/// One device of the recipient and what is sent to it.
struct Target<'a> {
    peer: &'a AccountId,
    device_id: DeviceId,
    used: &'a UseOfNetwork,
    content: Content<'a>,
}

impl Target<'_> {
    /// The caps a copy of this target is queued under: the new seal of a text that already holds
    /// its place takes the queued caps only.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn admission(&self) -> Admission {
        match &self.content {
            Content::Text { .. } | Content::GrantOnly => self.content.kind().admission(),
            Content::Reseal { .. } => Admission::Continuation,
            Content::Kept { .. } => Admission::Kept,
        }
    }

    /// The unsent text this send ends, whose place in the outbox its first copy takes.
    fn unsent(&self) -> Option<&RowId> {
        match &self.content {
            Content::Text { row, .. } => row.unsent(),
            Content::GrantOnly | Content::Reseal { .. } | Content::Kept { .. } => None,
        }
    }

    /// A new copy of this target for `route`: with a fresh id for a send, with the id of the copy
    /// it seals again for a re-seal.
    fn copy(&self, route: CopyRoute) -> QueueCopy {
        match &self.content {
            Content::Text { row, .. } => QueueCopy::of_text(route, Arc::clone(row)),
            Content::GrantOnly => QueueCopy::fresh(route),
            Content::Reseal {
                id,
                history_index,
                sent_ms,
                silent,
                ..
            } => QueueCopy::resealed(*id, route, *history_index, *sent_ms, *silent),
            Content::Kept {
                id,
                history_index,
                enqueued_at,
                ..
            } => QueueCopy::kept(*id, route, *history_index, *enqueued_at),
        }
    }
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// Seals `text` for every active device of the account `target` names and
    /// delivers it (see the module documentation). A grant of this device's
    /// mailbox in `network` goes with the text when the send gate lets one go.
    ///
    /// `target` is a [`ContactCard`] the recipient issued or a [`MessagingTarget`]:
    /// a target this device made of a held contact
    /// ([`Messenger::target_of_contact`]). Neither names a `Put` node: a copy goes to the node
    /// the held grant names, and through the intro queue only when no grant is held (ADR 0021
    /// section 2.16.1).
    ///
    /// `inbox` is the [`Receiver`] of this device that
    /// [`Messenger::publish_inbox`] returned: a `Put` that the node refuses with
    /// `DENIED` reads the own mailbox through it, so that no second reader, no
    /// second cursor and no second linking state exist. A message that read
    /// finds waits for the next [`Receiver::poll`].
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device;
    /// [`SdkError::ReceiverOfAnotherProfile`] for a receiver of another profile and
    /// [`SdkError::ReceiverOfAnotherNetwork`] for one that does not read `network`;
    /// [`SdkError::Transport`] when no intro node of the card answers the
    /// directory; [`SdkError::PeerRecord`] and [`SdkError::PeerBundle`] when the
    /// node serves a document of another account or records that do not verify;
    /// [`SdkError::OwnListAsContactList`] for a card of this account;
    /// [`SdkError::VerifiedIdentityChanged`] for a verified contact whose
    /// identity is marked changed, also when another handle stored the mark while the
    /// node was asked (see the module documentation);
    /// [`SdkError::ChangedIdentityNotAccepted`] for an account so marked that is no accepted
    /// correspondent yet, verified or not: only the contact and its mark may have changed;
    /// [`SdkError::ProfileNotAContact`] for a contact that was deleted while the send waited for a
    /// node: it is not written back;
    /// [`SdkError::HistoryWrite`] with `ConversationFull` or `ProfileFull` for a text that would
    /// pass a bound of the local history (the texts of the message request that this send accepts
    /// count with it, and are moved into the history first), and for the first copy when its row
    /// cannot be written (nothing is sent, sealed or deleted); [`SdkError::NoActiveDevice`] when
    /// the list just fetched has no active device. An error means that no copy, kept text or
    /// history row of the send was committed. The accepted correspondent record of the contact is
    /// written before the first seal and stays: when it ended a message request, the error of a
    /// failure after it is [`SdkError::RequestAcceptedNotSent`], with the reason and the count of
    /// deleted texts, and any other error leaves the request as it was. When every device failed
    /// before a copy was committed, the error is that of the first failed device
    /// ([`SdkError::OutboxFull`], a transport failure with the send gate closed, and so on). A
    /// failure for one device while another committed a copy is in its [`Delivery`], not here, and
    /// so is the refusal of the row by a later copy.
    pub async fn send<T: AsMessagingTarget + ?Sized>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        target: &T,
        network: &SdkNetworkId,
        text: &[u8],
    ) -> Result<SendReport, SdkError> {
        let target = target.messaging_target();
        let outgoing = Outgoing { text, unsent: None };
        self.deliver(inbox, &target, network.as_proto(), Some(outgoing))
            .await?
            .into_send()
    }

    /// Sends the unsent text `row` (ADR 0021 section 2.6.2, "Unsent") to the account `target`
    /// names: [`Messenger::send`] with its text, in the network it was stored for, under the id it
    /// has. `inbox` is the receiver of that network. The message has the time of this call, not the
    /// time the text was stored at.
    ///
    /// The transaction that writes the history row of the message ends the unsent text, so the text
    /// is in one of the two places and never in both, and an unsent text that is still there proves
    /// that nothing of its message left. When the text was deleted or replaced while the send ran,
    /// the send ends with [`SdkError::UnsentRefused`] and nothing of it leaves.
    ///
    /// # Errors
    /// [`SdkError::UnsentRefused`], before any node is asked and before any wait, when there is no
    /// unsent text of `row` (a message that was sent has none) and when it belongs to another
    /// account; [`SdkError::Store`] with `RecordMalformed` for one that does not read back; else as
    /// [`Messenger::send`]. After every error the unsent text is there as it was, unless something
    /// else deleted it.
    pub async fn send_unsent<T: AsMessagingTarget + ?Sized>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        target: &T,
        row: HistoryRowId,
    ) -> Result<SendReport, SdkError> {
        let target = target.messaging_target();
        let unsent = self.read_unsent(target.card().account_bytes(), row)?;
        let outgoing = Outgoing {
            text: unsent.text.as_slice(),
            unsent: Some(unsent.row),
        };
        self.deliver(inbox, &target, unsent.network.as_proto(), Some(outgoing))
            .await?
            .into_send()
    }

    /// The unsent text `row` of the account whose bytes are `claim`.
    ///
    /// # Errors
    /// [`SdkError::UnsentRefused`] when there is none and for one of another account;
    /// [`SdkError::Store`] for one that does not read back.
    pub(crate) fn read_unsent(
        &self,
        claim: &[u8; ACCOUNT_ID_LEN],
        row: HistoryRowId,
    ) -> Result<ReadUnsent, SdkError> {
        let row = row.to_core();
        let unsent = self.profile.unsent_to_send(claim, &row)?;
        let network = NetworkId::new(unsent.network().to_vec())
            .map_err(|_| StoreError::from(OutboxError::RecordMalformed))?;
        Ok(ReadUnsent {
            row,
            network: SdkNetworkId::from_proto(network),
            text: unsent.into_text(),
        })
    }

    /// The user accepted the message request of the account `target` names (ADR
    /// 0021 section 2.5): makes it an accepted correspondent and sends a
    /// grant-only message of this device's mailbox in `network` to each of its
    /// active devices, by the route [`Messenger::send`] takes. What became of
    /// the copy of each device is its [`Delivery`]; one that waits in the outbox is no failure.
    ///
    /// The texts of the request go into the chat history in the transaction that accepts it, oldest
    /// first; those of a device that the list just served no longer names are deleted, and the
    /// answer counts them ([`AcceptReport::request_texts_deleted`]).
    ///
    /// Once the account is accepted the answer is an [`AcceptReport`], also when no reply could be
    /// made: [`AcceptReport::reply`] says why. So an error means that nobody was accepted.
    ///
    /// # Errors
    /// The refusals of [`Messenger::send`] that come before its acceptance, and the request is as
    /// it was in each. [`SdkError::HistoryWrite`] with `ConversationFull` or `ProfileFull`
    /// means that the history has no room for the texts of the request: no node was asked, and the
    /// request is as it was. A request with no text is accepted with a full history.
    /// [`SdkError::Store`] with `RequestMalformed` is a request whose texts do not read back: it
    /// can only be deleted.
    pub async fn accept<T: AsMessagingTarget + ?Sized>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        target: &T,
        network: &SdkNetworkId,
    ) -> Result<AcceptReport, SdkError> {
        let target = target.messaging_target();
        let delivered = self.deliver(inbox, &target, network.as_proto(), None);
        Ok(delivered.await?.into_accept())
    }

    /// The account `target` names, as the lower type: the body of
    /// [`Messenger::confirm_senders`], which holds the rules and the errors.
    pub(crate) async fn confirm_senders_crypto(
        &self,
        network: &NetworkId,
        target: &MessagingTarget,
    ) -> Result<AccountId, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let addresses: Vec<&str> = target.card().node_addresses().collect();
        let nodes = target.nodes(&addresses)?;
        let held_at_start = self
            .profile
            .held_contact_account_crypto(target.card())?
            .is_some();
        let (_directory, peer, _contact) = self
            .fetch_contact(network, target.card(), &nodes, held_at_start)
            .await?;
        Ok(peer)
    }

    /// Fetches the `DeviceList` of the account `target` names in `network`, the way step 1 of a
    /// send does (see the module documentation), and seals and sends nothing:
    /// the list is stored as the contact, and its active devices count as
    /// fetched in this open of the profile. A message that one of them sends
    /// after this call, on its session, names its sender
    /// ([`InboxOutcome::Message`](crate::InboxOutcome::Message)); without a fetch
    /// in the open it would be an `UnconfirmedMessage` (ADR 0002 section 2.10,
    /// R7 receive side). This is how a program that only receives, such as one
    /// run of the command-line `receive`, confirms the sender it expects.
    ///
    /// Returns the account the target's node proved, never the claim alone.
    /// The account does not become an accepted correspondent. `target` is a
    /// [`ContactCard`] or a [`MessagingTarget`], as for [`Messenger::send`].
    ///
    /// # Errors
    /// As step 1 of [`Messenger::send`]: [`SdkError::OwnDeviceRemoved`],
    /// [`SdkError::Transport`] when no intro node of the card answers,
    /// [`SdkError::PeerRecord`] and [`SdkError::PeerEquivocation`] for records
    /// that do not verify or a fork, [`SdkError::OwnListAsContactList`] for a
    /// card of this account, [`SdkError::ProfileNotAContact`] for a contact
    /// that was deleted during the call, and [`SdkError::Store`]. Nothing is
    /// recorded as fetched then.
    pub async fn confirm_senders<T: AsMessagingTarget + ?Sized>(
        &self,
        network: &SdkNetworkId,
        target: &T,
    ) -> Result<SdkAccountId, SdkError> {
        self.confirm_senders_crypto(network.as_proto(), &target.messaging_target())
            .await
            .map(SdkAccountId::from_crypto)
    }

    /// The send of `outgoing`, or of the grant-only answer when it is `None`, to every active device.
    ///
    /// # Errors
    /// Whatever refuses before the account is accepted: the request is as it was. After that
    /// commit nothing is an error of this call ([`Delivered::sent`]).
    async fn deliver(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        target: &MessagingTarget,
        network: &NetworkId,
        outgoing: Option<Outgoing<'_>>,
    ) -> Result<Delivered, SdkError> {
        inbox.check_reads(self.profile, network)?;
        let used = &inbox.used().clone();
        let card = target.card();
        // Read before the first wait: a contact that is deleted from here on stays deleted.
        let held_at_start = self.profile.held_contact_account_crypto(card);
        // The removal that the first check of this open may find refuses this send.
        self.first_own_check_over(network).await;
        // A removed device seals and connects nothing, and its copies are dropped; each put and
        // intro takes its own permit right before it is sent.
        self.refuse_when_removed_dropping()?;
        self.profile.check_use(used)?;
        let held_at_start = held_at_start?.is_some();
        self.profile.refuse_stored_change(card.account_bytes())?;
        // A text that cannot be stored is refused before any node is asked or anything is sealed,
        // and so is a message request whose texts do not fit; the claim is the account the send
        // proves (resolution refuses another one).
        self.profile.check_history_room(
            card.account_bytes(),
            outgoing.as_ref().map(|outgoing| outgoing.text.len()),
        )?;
        let content = match outgoing {
            Some(Outgoing { text, unsent }) => Content::Text {
                text,
                row: match unsent {
                    Some(id) => self.profile.sent_row_of_unsent(id),
                    None => self.profile.sent_row_now(),
                },
            },
            None => Content::GrantOnly,
        };
        let addresses: Vec<&str> = card.node_addresses().collect();
        let nodes = target.nodes(&addresses)?;
        // A text whose account or list no node served is kept, when the failure is the wire's.
        let (mut directory, peer, document) = match self
            .resolve_at_answering_node(network, card, &nodes, Some(used))
            .await
        {
            Ok(resolved) => resolved,
            Err(error) => {
                return self
                    .keep_after_step_one(card, used, &content, error)
                    .map(Delivered::kept);
            }
        };
        let stored = self
            .store_fetched(&mut directory, &peer, &document, held_at_start, Some(used))
            .await;
        let stored = match stored {
            Ok(stored) => stored,
            Err(refused) => {
                let error = self.block_or(&peer, refused);
                return self
                    .keep_after_step_one(card, used, &content, error)
                    .map(Delivered::kept);
            }
        };
        self.profile.check_acceptance(&peer)?;
        let gate = self.profile.send_gate(&peer)?;
        let active: Vec<DeviceId> = stored
            .contact()
            .device_list_crypto()
            .devices()
            .active()
            .into_iter()
            .map(|(device_id, _key)| device_id)
            .collect();
        // Decided before any row is written: a list with no active device has nothing to seal,
        // and the list just stored is what taught it.
        if active.is_empty() {
            return Err(SdkError::NoActiveDevice);
        }
        if let Content::Text { row, .. } = &content {
            row.reaches(active.len());
        }
        let accepted = self.profile.accept_fetched(stored)?;
        // The acceptance is committed: what its sender owes this account may go now. No grant of
        // the sender's device is held yet when a request is answered, so this mostly finds the
        // entries still owed; the grant that arrives with the answer settles them.
        inbox.settle_owed_acks(Some(&peer)).await;
        let row = match &content {
            Content::Text { row, .. } => Some(HistoryRowId::from_core(*row.id())),
            Content::GrantOnly | Content::Reseal { .. } | Content::Kept { .. } => None,
        };
        let targets = active.into_iter().map(|device_id| Target {
            peer: &peer,
            device_id,
            used,
            content: content.clone(),
        });
        let sent = self
            .deliver_to_each(inbox, &mut directory, &nodes, targets)
            .await;
        Ok(Delivered {
            ended_request: accepted.ended_request,
            sent: sent.map(|(devices, copies)| SendReport::new(devices, copies, row, gate.warns())),
        })
    }

    /// Seals and routes one copy for each of `targets`, the active devices of one accepted
    /// account: what happened to each, and the copies that were committed.
    ///
    /// # Errors
    /// Why no copy was committed. The acceptance of the account stays.
    async fn deliver_to_each(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<<C as DirectoryConnector>::Node>,
        nodes: &CardNodes<'_>,
        targets: impl Iterator<Item = Target<'_>>,
    ) -> Result<(Vec<(DeviceId, Delivery)>, Vec<QueuedCopyRef>), SdkError> {
        let mut devices = Vec::new();
        let mut copies = Vec::new();
        let mut refused = None;
        for target in targets {
            let device_id = target.device_id;
            if let Some(error) = refused {
                devices.push((device_id, Delivery::Failed(SdkError::HistoryWrite(error))));
                continue;
            }
            let routed = self.route_in_order(inbox, directory, nodes, &target).await;
            // The unsent text of the send was deleted or replaced meanwhile. The first copy that
            // commits ends it, so no copy exists: the whole send ends here, whatever failed before.
            if let Delivery::Failed(SdkError::UnsentRefused(gone)) = routed.delivery {
                return Err(gone.into());
            }
            // The row is written with the first copy that commits, so a refusal of it leaves
            // nothing of the send and is the error of the send. A later copy is refused when a
            // delete of the conversation replaced the row the send holds: the copies already
            // committed stay, the send is a report that names them, and no device after it is
            // routed.
            if let Delivery::Failed(SdkError::HistoryWrite(error)) = &routed.delivery {
                // An earlier route of this device may have committed a copy before the refusal.
                if copies.is_empty() && routed.copy.is_none() {
                    return Err(SdkError::HistoryWrite(*error));
                }
                refused = Some(*error);
            }
            if let Some(id) = routed.copy {
                copies.push(QueuedCopyRef {
                    device: SdkDeviceId::from_crypto(device_id),
                    id,
                });
            }
            devices.push((device_id, routed.delivery));
        }
        // No copy was committed: the send is the error of the first device that failed, in the
        // order of the device ids, and nothing of it is left in the profile. It is never a report.
        if copies.is_empty() {
            let first = devices
                .into_iter()
                .find_map(|(_, delivery)| match delivery {
                    Delivery::Failed(error) => Some(error),
                    Delivery::Put
                    | Delivery::Intro
                    | Delivery::Queued
                    | Delivery::Unreachable(_) => None,
                });
            return Err(first.unwrap_or(SdkError::NoNodeAddress));
        }
        Ok((devices, copies))
    }

    /// The error of a send whose records `peer`'s node served were refused: the
    /// refusal of the acceptance when `peer` is marked changed and was never
    /// accepted, the block when it is a verified contact marked changed, else
    /// `refused` as it is. The refused records marked nothing: the mark is read
    /// again because another handle may have stored one.
    fn block_or(&self, peer: &AccountId, refused: SdkError) -> SdkError {
        let refused = block_or(&self.profile.send_gate(peer), refused);
        self.profile.refusal_of_records(peer, refused)
    }

    /// Step 1 of a send (see the module documentation) for a confirmation of
    /// senders, which this device may ask for in a network it never used: the account `card`
    /// claims, proven at the first intro node of `nodes` that answers, its list
    /// fetched there and stored as the contact. Returns that directory
    /// connection, the proven account and the stored contact.
    ///
    /// The fetch is also the list fetch of the first send after an open (spec
    /// section 3.11.4, R4): the profile records the active devices of the
    /// stored contact as fetched, so the seals of the send ask no second time
    /// and the messages those devices send in this open name their sender. Only
    /// after the acceptance returned `Ok`. `held_at_start` as
    /// `Profile::fetch_and_accept_contact` takes it.
    async fn fetch_contact(
        &self,
        network: &NetworkId,
        card: &ContactCard,
        nodes: &CardNodes<'_>,
        held_at_start: bool,
    ) -> Result<
        (
            DirectoryClient<<C as DirectoryConnector>::Node>,
            AccountId,
            StoredContact,
        ),
        SdkError,
    > {
        let (mut directory, peer, document) = self
            .resolve_at_answering_node(network, card, nodes, None)
            .await?;
        let stored = self
            .store_fetched(&mut directory, &peer, &document, held_at_start, None)
            .await?;
        Ok((directory, peer, stored.into_contact()))
    }

    /// The rest of step 1 once `peer` is proven by `document`: its list fetched
    /// from `directory` and both stored as the contact, whose active devices
    /// count as fetched in this open (`Profile::fetch_and_accept_contact`). Nothing is asked for
    /// once the use `used` is over.
    async fn store_fetched(
        &self,
        directory: &mut DirectoryClient<<C as DirectoryConnector>::Node>,
        peer: &AccountId,
        document: &[u8],
        held_at_start: bool,
        used: Option<&UseOfNetwork>,
    ) -> Result<ReadContact, SdkError> {
        self.permit_request(used)?;
        self.profile
            .fetch_and_accept_contact(directory, peer, document, held_at_start)
            .await
    }

    /// The directory connection in `network` of the first intro node that **answers** the
    /// fetch of the claimed account's `IdentityDoc`, with the proven account and
    /// the document. A node that connects and then fails, or does not hold the
    /// document, is passed over; a document that does not verify ends the send, and so does the end
    /// of the use `used`, after which no node is asked.
    async fn resolve_at_answering_node(
        &self,
        network: &NetworkId,
        card: &ContactCard,
        nodes: &CardNodes<'_>,
        used: Option<&UseOfNetwork>,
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
            let opened = match used {
                Some(used) => self.directory_in_use(used, address).await,
                None => self.directory_in(network, address).await,
            };
            let mut directory = match opened {
                Ok(directory) => directory,
                Err(error @ SdkError::Transport(_)) => {
                    last = error;
                    continue;
                }
                Err(other) => return Err(other),
            };
            self.permit_request(used)?;
            match resolve_claimed_account(&mut directory, *card.account_bytes()).await {
                Ok((peer, document)) => return Ok((directory, peer, document)),
                Err(error @ SdkError::Transport(_)) => last = error,
                Err(other) => return Err(other),
            }
        }
        Err(last)
    }

    /// Refuses a request of the work that holds `used` once that use is over or this device was
    /// removed. `None` is a confirmation of senders, which holds no use.
    fn permit_request(&self, used: Option<&UseOfNetwork>) -> Result<(), SdkError> {
        used.map_or(Ok(()), |used| self.profile.permit_in(used).map(drop))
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
    let account = account_of_claim(&document, &claimed)?;
    Ok((account, document))
}

#[cfg(test)]
mod tests;
