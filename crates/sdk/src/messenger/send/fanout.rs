// SPDX-License-Identifier: AGPL-3.0-only
//! The one grant-only message of a linked device to each carried correspondent device (spec section
//! 4.5.5, "New device"; section 3.8.10; further reasoning: ADR 0021 section 2.15).
//!
//! After activation the device sends each active device of each carried correspondent that granted
//! it a mailbox one grant-only message of its own mailbox, through the intro queue of that device
//! at the intro node, and records it per device, so a restart repeats nothing. A run is for one
//! network, on class N connections to the intro node only:
//! 1. First sight: the carried bytes are a claim. The fetched `IdentityDoc` must name exactly that
//!    account (`resolve_claimed_account`, spec section 3.13.7) before any signature is checked; the
//!    contact is stored unverified when new, so no trust comes from the existing device.
//! 2. Per active device: no carried grant, nothing (the intro path heals it); else seal at the
//!    intro size (`Profile::seal_grant_only_for_device`) and leave it in the intro queue.
//!
//! The carried grant is never written with a `Put`: it names no node, and no card the
//! correspondent issued names the node of its mailbox, so a `Put` at the intro node would show that
//! node the mailbox id beside the account it just served (ADR 0021 sections 2.13 and 2.16).
//!
//! No log line or error carries an account, device, grant or blob.

use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::grant_fanout::{DoneEntry, FanoutRecord};

use super::super::Messenger;
use super::routes::IntroSent;
use super::{Content, Target, resolve_claimed_account};
use crate::{
    contacts::StoredContact,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    identifiers::NetworkId as SdkNetworkId,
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
    /// The grant-only messages a node stored in this run, in the intro queue.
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
        network: &SdkNetworkId,
        roles: &NodeRoles,
    ) -> Result<FanoutReport, SdkError> {
        let network = network.as_proto();
        let _ = self.profile.refuse_when_removed()?;
        let pending = self.profile.pending_fanouts()?;
        let mut report = FanoutReport {
            pending: pending.malformed,
            ..FanoutReport::default()
        };
        let own = self.account.account_id_crypto()?;
        let named = roles.named();
        let total = pending.records.len();
        for (index, record) in pending.records.into_iter().enumerate() {
            let step = if record.account() == own.as_bytes() {
                self.settle(&record)?
            } else {
                self.fan_out_to(record, network, named, &mut report).await?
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
        named: &str,
        report: &mut FanoutReport,
    ) -> Result<Step, SdkError> {
        let Ok(node) = self.connector.connect_directory(named).await else {
            return Ok(Step::Stop);
        };
        let mut directory = DirectoryClient::new(node);
        let contact = match self.first_sight(&mut directory, *record.account()).await {
            Ok(contact) => contact,
            Err(error) => return Ok(step_after(&error)),
        };
        let mut record = record;
        for device in contact.active_holders() {
            // A device that granted no mailbox gets nothing: the intro path heals it.
            if !matches!(self.profile.held_grant(&device, network), Ok(Some(_))) {
                continue;
            }
            let hash = device.key().device_address_hash();
            if record.is_done(&hash, network) {
                continue;
            }
            let recipient = Recipient {
                target: Target {
                    peer: contact.account_id_crypto(),
                    device_id: device.device_id(),
                    network,
                    content: Content::GrantOnly,
                },
                device: &device,
            };
            match self.leave_in_intro_queue(named, &recipient).await? {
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

    /// One grant-only message to one device: the one path of the route to the
    /// intro queue of the device (`routes.rs`), sealed at the intro size at the
    /// one node of this run, read by the rules of the fan-out.
    async fn leave_in_intro_queue(
        &self,
        named: &str,
        recipient: &Recipient<'_>,
    ) -> Result<Step, SdkError> {
        let sent = self
            .intro_at(named, &recipient.target, recipient.device, None)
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
