// SPDX-License-Identifier: AGPL-3.0-only
//! Sending a message to a contact card (ADR 0021 sections 2.5, 2.7 and 2.13;
//! ADR 0011 section 2.6).
//!
//! A card names an account and its nodes; it names no mailbox and no key. By the
//! rule C1 of SL-DEC-G12 the first node of a card is the node of the mailbox the
//! device registered (the only one a `Put` goes to) and the nodes after it are
//! the intro nodes, where the device holds its bundle and its one-time prekeys
//! and reads its intro queue: with two or more nodes the directory, the bundle
//! and the intro go to those only, and a card of one node uses it for all. The
//! send goes, per device of the account:
//!
//! 1. the account the card **claims** is proven: the two keys of the
//!    `IdentityDoc` that the first intro node **that answers** serves must name
//!    the claimed account (`resolve_claimed_account`), and only then is the list
//!    of its devices fetched from that node and stored as the contact (the
//!    contact rules of the profile verify both records). A node that connects
//!    and then fails does not end the send; a node that serves another account's
//!    document gets nothing sent;
//! 2. the recipient becomes an accepted correspondent before anything is sealed
//!    (the inline grant of a first send goes only to one);
//! 3. each **active** device of the verified `DeviceList` gets its own message,
//!    sealed on its device-bound session by the profile (`Profile::seal_for_device`,
//!    rules R1 to R4: a device that is not the active holder of its id gets
//!    nothing). The route is decided **before** sealing, per device:
//!    - a device whose grant this device holds for `network` is written to with
//!      `Put`, on a class N connection to the first node of the card, signed
//!      with the write key of the grant. A grant of a revoked earlier holder of
//!      the same device id is never found: the lookup is by the key of the active
//!      holder. Only `DENIED`, the one answer of a node for a stale grant or a
//!      mailbox it does not hold (ADR 0021 section 2.3), starts the recovery:
//!      one read of the own mailbox through the receiver given to the send (the
//!      linking state first, the cursor kept, the intake of ADR 0021 section 2.5
//!      stores a grant the contact wrote there after it rotated), then one more
//!      `Put` if the grant held for the device changed, then the intro queue. Any
//!      other refusal or failure is a typed, retryable [`Delivery::Failed`] and
//!      takes no ticket (the pacing is the outbox's, not this module's);
//!    - any other device gets an intro blob, padded to the 16 KiB bucket at least
//!      (spec section 4.5.8, "Padding of intro blobs"), left in its intro queue
//!      through the intro nodes **one at a time in card order**, at most one
//!      `send_intro` per node and device in one send, stopping at the first node
//!      that accepts it. A session is started with the bundle that the node it is
//!      then sent to serves, fetched just before the blob is. When a node refused
//!      it and none took it, the device is [`DeviceUnreachable`]; when no node
//!      answered, it is a retryable [`Delivery::Failed`]; the other devices are
//!      still sent.
//!
//! The list fetch of step 1 happens on every send, so it also is the fetch that
//! the first send to a device after a profile open owes (spec section 3.11.4,
//! R4): the profile is told which devices it covered, and the seal of each device
//! asks no second time (`Profile::note_lists_fetched`). A send never makes fewer
//! list fetches than the profile alone would. [`Messenger::confirm_senders`] is
//! step 1 alone, for a program that receives from a contact it has not sent to
//! in this open of the profile.
//!
//! The routes of one device are in `routes`, the outcome types in `report`.
//!
//! **An identity change** (spec section 3.2, "Verification"). After step 1, and
//! before the recipient becomes a correspondent, the send reads the gate of
//! the profile (`contacts::SendGate`): a verified contact marked changed is
//! refused with [`SdkError::VerifiedIdentityChanged`] and nothing is sealed; an
//! unverified one is sent to and the report carries the warning
//! ([`SendReport::identity_changed`]). Step 1 is also where a node can show the
//! change: its answer is marked by the contact rules and refused, and the send
//! then returns the block for a verified contact, or the refusal of the
//! records for an unverified one, whose warning the caller reads from
//! `Profile::contact_trust`. The seal of each device checks the gate again.
//!
//! A removed device sends nothing. No log line or error carries a message, a
//! blob, a grant or a card address.

mod fanout;
mod report;
mod routes;

use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::RecordError,
    identity_records::identity_doc::account_of_doc,
};
use pigeon_proto::identity_records::NetworkId;

pub use self::fanout::FanoutReport;
pub use self::report::{Delivery, DeviceUnreachable, SendReport};
use super::{Messenger, Receiver};
use crate::{
    contact_card::{CardNodes, ContactCard},
    contacts::{SendGate, StoredContact},
    directory::{DirectoryClient, FetchKind, OwnAccount},
    error::SdkError,
    mailbox_vault::MailboxVault as _,
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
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

/// One device of the recipient and what is sent to it.
struct Target<'a> {
    peer: &'a AccountId,
    device_id: DeviceId,
    network: &'a NetworkId,
    content: Content<'a>,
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
        network: &NetworkId,
        text: &[u8],
    ) -> Result<SendReport, SdkError> {
        self.deliver(inbox, card, network, Content::Text(text))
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
        network: &NetworkId,
    ) -> Result<SendReport, SdkError> {
        self.deliver(inbox, card, network, Content::GrantOnly).await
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
    pub async fn confirm_senders(&self, card: &ContactCard) -> Result<AccountId, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let addresses: Vec<&str> = card.node_addresses().collect();
        let nodes = CardNodes::of(&addresses)?;
        let (_directory, peer, _contact) = self.fetch_contact(card, &nodes).await?;
        Ok(peer)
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
        self.profile.add_correspondent(&peer)?;
        let mut devices = Vec::new();
        for (device_id, _key) in contact.device_list().devices().active() {
            let target = Target {
                peer: &peer,
                device_id,
                network,
                content,
            };
            let delivery = match self.route(inbox, &mut directory, &nodes, &target).await {
                Ok(delivery) => delivery,
                Err(error) => Delivery::Failed(error),
            };
            devices.push((device_id, delivery));
        }
        Ok(SendReport::new(devices, gate.warns()))
    }

    /// The error of a send whose records `peer`'s node served were refused: the
    /// block when `peer` is a verified contact marked changed (the refused
    /// records may be the ones that marked it), else `refused` as it is.
    fn block_or(&self, peer: &AccountId, refused: SdkError) -> SdkError {
        SendGate::block_or(&self.profile.send_gate(peer), refused)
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
    /// count as fetched in this open.
    async fn store_fetched(
        &self,
        directory: &mut DirectoryClient<<C as DirectoryConnector>::Node>,
        peer: &AccountId,
        document: &[u8],
    ) -> Result<StoredContact, SdkError> {
        let list = directory
            .fetch_device_list(*peer.as_bytes())
            .await?
            .of_contact(&OwnAccount::of_profile(self.profile))?;
        let contact = self.profile.accept_contact(peer, document, &list)?;
        self.profile.note_lists_fetched(&contact);
        Ok(contact)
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
