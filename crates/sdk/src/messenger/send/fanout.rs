// SPDX-License-Identifier: AGPL-3.0-only
//! The one grant-only message of a linked device to each carried correspondent
//! device (spec section 4.5.5, "New device"; section 3.8.10).
//!
//! A device linked to an account holds the write grants of the correspondents'
//! devices that the provisioning carried, and has made mailboxes of its own that
//! no correspondent can write to yet. After activation it sends, to each active
//! device of each carried correspondent, one grant-only message of its own
//! mailbox by a normal `Put` with the carried grant, and records per device that
//! it did, so a restart resumes and repeats nothing. The records are the
//! fan-out records of the activation (`pigeon_store::grant_fanout`); this module
//! only reads and marks them.
//!
//! One run is made for one network (`Messenger::fan_out_grants`, which
//! `Messenger::publish_inbox` calls after the mailbox of the network is open),
//! on class N connections to the intro node of the device's `NodeRoles` only,
//! never the class U node, and goes per fan-out record in ascending order of the
//! carried account:
//!
//! 1. **First sight.** The carried bytes are a claim. The `IdentityDoc` fetched
//!    for them must name exactly that account (both keys hash to it,
//!    `resolve_claimed_account`, spec section 3.13.7) before any signature is
//!    checked; the `DeviceList` follows, and the contact rules store both as a
//!    contact that is **unverified** when it is new (a held contact keeps its
//!    own trust). No trust comes from the existing device, and the correspondent
//!    record the carrier wrote is the authority to send. A record or list that
//!    is refused leaves the fan-out record pending and goes on with the next
//!    account.
//! 2. **Per device**, ascending by device id, every active device of the
//!    verified list: a device of which this device holds no carried grant for
//!    the network gets nothing (no bundle fetch, no intro; it is healed by the
//!    intro path, spec section 3.8.11); one already recorded done is skipped;
//!    otherwise the message is sealed (`Profile::seal_grant_only_for_device`: the
//!    send gate, rule R4 and the session floor (spec section 3.12.5) apply as to any
//!    message) and put into the mailbox the carried grant names, signed with its
//!    write key. A `DENIED` (the correspondent rotated since) falls to the intro
//!    path of spec section 4.5.8: the blob is sealed again at the intro size
//!    and left in the intro queue. The device is recorded done only after a node
//!    stored the blob; a crash between the answer and the mark repeats one
//!    message on the session the first one started (no second one-time prekey).
//!    Any other refusal of a node leaves that device pending and the run goes on.
//! 3. A transport error or no answer ends the run: the rest stays pending and
//!    the next open resumes. No pace value applies.
//!
//! The record of an account is deleted when no device has a message left to send
//! (`Profile::fanout_outstanding`). A removed device sends nothing. No log line
//! or error carries an account, a device, a grant or a blob.

use pigeon_core::payload::SizeClass;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    grant_fanout::{DoneEntry, FanoutRecord},
    received_grants::ReceivedGrant,
};

use super::super::Messenger;
use super::routes::{IntroSent, is_denied};
use super::{Content, Target, resolve_claimed_account};
use crate::{
    contact_card::CardNodes,
    contacts::StoredContact,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    mailbox_vault::MailboxVault as _,
    node_roles::NodeRoles,
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
};

/// What one run of the fan-out did, in counts only: it names no account, device
/// or network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FanoutReport {
    sent: usize,
    completed: usize,
    pending: usize,
}

impl FanoutReport {
    /// The grant-only messages a node stored in this run, by `Put` or by the
    /// intro queue.
    #[must_use]
    pub const fn sent(&self) -> usize {
        self.sent
    }

    /// The carried correspondents whose fan-out record this run deleted because
    /// nothing is left to send them.
    #[must_use]
    pub const fn completed(&self) -> usize {
        self.completed
    }

    /// The fan-out records left for the next open: a correspondent that could
    /// not be reached or fetched, a device a node refused, a network this run
    /// was not for, and a stored value that does not read as a record.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.pending
    }
}

/// How a step of the run ended.
enum Step {
    /// A node stored the message, or the account has nothing to send.
    Done,
    /// This device or account stays pending; the run goes on.
    Pending,
    /// A transport error or no answer: the run ends.
    Stop,
}

/// The device one message goes to and what is needed to send it.
struct Recipient<'a> {
    target: Target<'a>,
    device: &'a RemoteDevice,
    grant: &'a ReceivedGrant,
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Sends the one grant-only message of this device's mailbox in `network`
    /// to each active device of each carried correspondent it has not sent it to
    /// yet, and returns the counts (see the module documentation). A profile
    /// that was not linked has no fan-out record, and the call asks no node for
    /// anything.
    ///
    /// [`Messenger::publish_inbox`] makes this call after the mailbox is open
    /// and ignores its outcome; a program may call it again to resume.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (no node is asked);
    /// [`SdkError::NoNodeAddress`]; [`SdkError::Store`] when the profile cannot
    /// read or write its records. Whatever a node or a correspondent does is in
    /// the report, never here.
    pub async fn fan_out_grants(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> Result<FanoutReport, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let pending = self.profile.pending_fanouts()?;
        let mut report = FanoutReport {
            pending: pending.malformed,
            ..FanoutReport::default()
        };
        let own = self.account.account_id()?;
        let addresses = [roles.named()];
        let nodes = CardNodes::of(&addresses)?;
        let total = pending.records.len();
        for (index, record) in pending.records.into_iter().enumerate() {
            let step = if record.account() == own.as_bytes() {
                self.settle(&record)?
            } else {
                self.fan_out_to(record, network, &nodes, &mut report)
                    .await?
            };
            match step {
                Step::Done => report.completed += 1,
                Step::Pending => report.pending += 1,
                Step::Stop => {
                    report.pending += total - index;
                    break;
                }
            }
        }
        Ok(report)
    }

    /// A record of this account's own: nothing to send to oneself, so it is
    /// deleted.
    fn settle(&self, record: &FanoutRecord) -> Result<Step, SdkError> {
        self.profile.finish_fanout(record)?;
        Ok(Step::Done)
    }

    /// One fan-out record: first sight of the correspondent, then one message
    /// per active device.
    async fn fan_out_to(
        &self,
        record: FanoutRecord,
        network: &NetworkId,
        nodes: &CardNodes<'_>,
        report: &mut FanoutReport,
    ) -> Result<Step, SdkError> {
        let Ok(node) = self.connector.connect_directory(nodes.mailbox).await else {
            return Ok(Step::Stop);
        };
        let mut directory = DirectoryClient::new(node);
        let contact = match self.first_sight(&mut directory, *record.account()).await {
            Ok(contact) => contact,
            Err(error) => return Ok(step_after(&error)),
        };
        let mut record = record;
        for device in contact.active_holders() {
            let Ok(Some(grant)) = self.profile.held_grant(&device, network) else {
                continue;
            };
            let hash = device.key().device_address_hash();
            if record.is_done(&hash, network) {
                continue;
            }
            let recipient = Recipient {
                target: Target {
                    peer: contact.account_id(),
                    device_id: device.device_id(),
                    network,
                    content: Content::GrantOnly,
                },
                device: &device,
                grant: &grant,
            };
            match self.send_grant(&mut directory, nodes, &recipient).await? {
                Step::Done => {
                    record = self.mark_done(&record, hash, network, &contact)?;
                    report.sent += 1;
                }
                Step::Pending => {}
                Step::Stop => return Ok(Step::Stop),
            }
        }
        if self.profile.fanout_outstanding(&record, &contact)? {
            return Ok(Step::Pending);
        }
        self.profile.finish_fanout(&record)?;
        Ok(Step::Done)
    }

    /// The contact of a carried account: its `IdentityDoc` fetched by the
    /// carried bytes and checked to name them, its `DeviceList`, and both stored
    /// by the contact rules (a new contact is unverified, a held one keeps its
    /// trust). The active devices count as fetched in this open.
    async fn first_sight<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        carried: [u8; 32],
    ) -> Result<StoredContact, SdkError> {
        let (account, document) = resolve_claimed_account(directory, carried).await?;
        self.profile
            .fetch_and_add_contact(directory, &account, &document)
            .await
    }

    /// Records the message for `hash` in `network` as sent.
    fn mark_done(
        &self,
        record: &FanoutRecord,
        hash: [u8; 32],
        network: &NetworkId,
        contact: &StoredContact,
    ) -> Result<FanoutRecord, SdkError> {
        let entry = DoneEntry::new(hash, network.clone());
        self.profile.mark_fanout_done(record, entry, contact)
    }

    /// One grant-only message to one device: sealed, put into the mailbox of the
    /// carried grant, and by the intro queue when the node answers `DENIED`.
    async fn send_grant<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        recipient: &Recipient<'_>,
    ) -> Result<Step, SdkError> {
        let blob = match self
            .seal(directory, &recipient.target, SizeClass::MailboxPut)
            .await
        {
            Ok(blob) => blob,
            Err(error) => return Ok(step_after(&error)),
        };
        match self.put(nodes.mailbox, recipient.grant, blob).await {
            Ok(()) => Ok(Step::Done),
            Err(error) if is_denied(&error) => self.leave_in_intro_queue(nodes, recipient).await,
            Err(error) => Ok(step_after(&error)),
        }
    }

    /// The path of a `DENIED` carried grant (spec section 4.5.8): the one path
    /// of the route to the intro queue of the device (`routes.rs`), at the one
    /// node of this run, read by the rules of the fan-out.
    async fn leave_in_intro_queue(
        &self,
        nodes: &CardNodes<'_>,
        recipient: &Recipient<'_>,
    ) -> Result<Step, SdkError> {
        let sent = self
            .intro_at(nodes.mailbox, &recipient.target, recipient.device)
            .await?;
        Ok(match sent {
            IntroSent::Taken => Step::Done,
            IntroSent::Unreached(_) => Step::Stop,
            IntroSent::Failed(error) => step_after(&SdkError::Transport(error)),
            IntroSent::Unsealed(error) => step_after(&error),
            IntroSent::Refused => Step::Pending,
        })
    }
}

/// What a failure does to the run: an answer of a node that refuses the request
/// (or a record that does not verify) leaves its device or account pending; no
/// answer at all, or a reply of the wrong kind, ends the run.
const fn step_after(error: &SdkError) -> Step {
    match error {
        SdkError::Transport(
            TransportError::Rejected(_)
            | TransportError::DirectoryRefused { .. }
            | TransportError::TimestampRefused { .. },
        ) => Step::Pending,
        SdkError::Transport(_) => Step::Stop,
        _ => Step::Pending,
    }
}

#[cfg(test)]
mod tests;
