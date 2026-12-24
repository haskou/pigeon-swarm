// SPDX-License-Identifier: AGPL-3.0-only
//! The one grant-only message that tells an account of the grant of the own mailbox (ADR 0021
//! sections 2.5.3 and 2.15), for each account with a fan-out record: the carried correspondents of
//! a linked device, and every accepted correspondent and the other devices of the account after a
//! rotation that a `DENIED` forced or a new address of the node.
//!
//! A run is for one network, on class N connections only, and records each device it served, so a
//! restart repeats nothing. A device whose grant is not held gets nothing: it learns the new grant
//! with the next message to it, or with the answer to its own next intro message. Every other
//! active device gets one message in its intro queue, and never a `Put` (section 2.16.1).
//!
//! A run ends at the first node that does not answer, because the open of the inbox waits for it;
//! the next tick goes on from there. What is left at the end is tried again after a wait. No log
//! line or error carries an account, device, grant or blob.

use std::sync::Arc;

use pigeon_crypto::{account::AccountId, device::DeviceId};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::grant_fanout::{DoneEntry, FanoutRecord};

use super::super::{
    Messenger,
    pacing::{FanOutProgress, Told},
};
use super::{Delivery, resolve_claimed_account};
use crate::{
    contacts::StoredContact,
    directory::DirectoryClient,
    error::{SdkError, is_refusal},
    identifiers::{AccountId as SdkAccountId, NetworkId as SdkNetworkId},
    mailbox_vault::{MailboxVault as _, OwnMailboxGrant as _, load_for},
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

    /// The accounts whose fan-out record this run deleted because nothing is
    /// left to send them.
    #[must_use]
    pub const fn completed(&self) -> usize {
        self.completed
    }

    /// The fan-out records left for a later run: a correspondent that could not
    /// be reached or fetched or that still has unsent copies, a device a node
    /// refused, a network this run was not for, and a stored value that does not
    /// read as a record.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.pending
    }
}

/// How the step of one account ended.
enum Step {
    /// Nothing is left to send to the account.
    Done,
    /// The account stays pending; the run goes on.
    Pending,
    /// The contact was deleted while a node was asked: nothing is left of the account.
    Gone,
    /// A node did not answer: the run ends, and the next one goes on with this account.
    Silent,
    /// The own grant changed while the run waited for a node: the records it read are out of date.
    GrantChanged,
}

/// What became of the message for one device of a contact.
enum Answer {
    Taken,
    Refused,
    Silent,
}

/// One run: what it tells, where it may ask, and what it saw so far.
struct Run<'a> {
    network: &'a NetworkId,
    roles: &'a NodeRoles,
    grant: Told,
    progress: &'a mut FanOutProgress,
    sent: usize,
}

impl Run<'_> {
    /// The nodes of `addresses` that may still answer.
    fn answering(&self, addresses: &[String]) -> Vec<String> {
        let mut addresses = addresses.to_vec();
        addresses.retain(|address| !self.progress.silent.contains(address));
        addresses
    }

    /// Whether `error` means that the node at `address` gave no answer, which is then remembered.
    fn note_silence(&mut self, address: &str, error: &SdkError) -> bool {
        let silent = matches!(error, SdkError::Transport(error) if !is_refusal(error));
        if silent {
            self.progress.silent.insert(address.to_owned());
        }
        silent
    }
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Sends the one grant-only message of this device's mailbox in `network`
    /// to each device of each account with a fan-out record that it has not sent
    /// it to yet, and returns the counts (see the module documentation). With no
    /// record, or no node yet that the grant could name, it asks no node for
    /// anything, and neither does a call beside one in progress.
    ///
    /// It returns after the first node that does not answer; the next call goes
    /// on from there. [`Messenger::publish_inbox`] makes this call after the
    /// mailbox is open and ignores its outcome, and
    /// [`Messenger::run_due_rotations`] goes on with it: at once after such a
    /// node, and after 60 s, the wait doubling up to 16 min, with what is left
    /// of a run that asked everybody. A program may call it too.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (no node is asked);
    /// [`SdkError::Store`] when the profile cannot read or write its records.
    /// Whatever a node or a correspondent does is in the report, never here.
    pub async fn fan_out_grants(
        &self,
        network: &SdkNetworkId,
        roles: &NodeRoles,
    ) -> Result<FanoutReport, SdkError> {
        let network = network.as_proto();
        let _ = self.profile.refuse_when_removed()?;
        let Some(mut progress) = self.rotation.start_fan_out() else {
            let pending = self.profile.pending_fanouts()?;
            return Ok(FanoutReport {
                pending: pending.records.len() + pending.malformed,
                ..FanoutReport::default()
            });
        };
        let progress = progress.entry(network.clone()).or_default();
        let clock = self.clock.as_ref();
        if progress.stopped.is_none() && !self.rotation.fan_out_waits(network, clock) {
            progress.silent.clear();
        }
        let ended = self.run_fan_out(network, roles, progress).await;
        // Accounts that were not reached yet wait for the next tick only.
        if progress.stopped.is_none() {
            let left = !matches!(&ended, Ok(report) if report.pending == 0);
            self.rotation.fan_out_ended(network, left, clock);
        }
        ended
    }

    /// [`Messenger::fan_out_grants`] before its end is recorded.
    async fn run_fan_out(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        progress: &mut FanOutProgress,
    ) -> Result<FanoutReport, SdkError> {
        let stopped = progress.stopped.take();
        let pending = self.profile.pending_fanouts()?;
        let total = pending.records.len();
        let mut report = FanoutReport {
            pending: pending.malformed + total,
            ..FanoutReport::default()
        };
        if total == 0 {
            return Ok(report);
        }
        let Some(grant) = self.grant_now(network)? else {
            return Ok(report);
        };
        let mut run = Run {
            network,
            roles,
            grant,
            progress,
            sent: 0,
        };
        // Another grant is one that the accounts before it do not have either.
        let start = stopped.filter(|(told, _)| *told == run.grant);
        let own = self.account.account_id_crypto()?;
        let mut point = self.closing.rows();
        for listed in pending.records {
            let account = *listed.account();
            if start.as_ref().is_some_and(|(_, start)| account < *start) {
                continue;
            }
            // A close ends the run between two accounts: the records left wait for the next open.
            if point.stops().await {
                break;
            }
            // A contact deleted while a node was asked about another one has no record now.
            let Some(record) = self.profile.pending_fanout(&account)? else {
                report.pending -= 1;
                continue;
            };
            let step = if record.account() == own.as_bytes() {
                self.tell_siblings(record, &mut run).await?
            } else {
                self.fan_out_to(record, &mut run).await?
            };
            match step {
                Step::Done => {
                    report.completed += 1;
                    report.pending -= 1;
                }
                Step::Pending => {}
                Step::Gone => report.pending -= 1,
                Step::Silent => {
                    run.progress.stopped = Some((run.grant.clone(), account));
                    break;
                }
                Step::GrantChanged => break,
            }
        }
        report.sent = run.sent;
        Ok(report)
    }

    /// What a grant of the own mailbox in `network` says now, or `None` when none can go out.
    fn grant_now(&self, network: &NetworkId) -> Result<Option<Told>, SdkError> {
        let Some(mailbox) = load_for(self.profile, network)? else {
            return Ok(None);
        };
        let version = mailbox.registration_version();
        let node = self.profile.own_grant_node(&mailbox)?;
        Ok(node.map(|node| Told { version, node }))
    }

    /// Whether the own grant is no longer the one `run` tells of: asked after every wait for a node
    /// and before anything is recorded, so a device is never marked for a grant it did not get.
    fn grant_changed(&self, run: &Run<'_>) -> Result<bool, SdkError> {
        Ok(self.grant_now(run.network)?.as_ref() != Some(&run.grant))
    }

    /// The other devices of this account: the sibling step of a rotation round, for each one that
    /// is not recorded done, at the class N node of the roles.
    async fn tell_siblings(
        &self,
        mut record: FanoutRecord,
        run: &mut Run<'_>,
    ) -> Result<Step, SdkError> {
        let (network, roles) = (run.network, run.roles);
        let named = roles.named();
        let known = &run.progress.siblings;
        let told = !known.is_empty() && known.iter().all(|key| record.is_done(key, network));
        if told || run.progress.silent.contains(named) {
            return Ok(Step::Pending);
        }
        let Some(mailbox) = load_for(self.profile, network)? else {
            return Ok(Step::Pending);
        };
        let grant = mailbox.write_grant(run.grant.node.clone());
        let clock = Arc::clone(&self.clock);
        let nodes = [named];
        let step = self
            .profile
            .sibling_step(&self.account, &self.connector, &nodes, &grant, clock);
        let mut step = match step.await {
            Ok(Some(step)) => step,
            Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
            Err(error) if run.note_silence(named, &error) => return Ok(Step::Silent),
            Ok(None) | Err(_) => return Ok(Step::Pending),
        };
        if self.grant_changed(run)? {
            return Ok(Step::GrantChanged);
        }
        let (mut siblings, mut keys) = (Vec::new(), Vec::new());
        for device_id in step.device_ids() {
            if let Some(sibling) = self.profile.sibling_in(&step, device_id)? {
                keys.push(sibling.key().device_address_hash());
                siblings.push(sibling);
            }
        }
        run.progress.siblings.clone_from(&keys);
        for (sibling, key) in siblings.iter().zip(&keys) {
            if record.is_done(key, network) {
                continue;
            }
            let answer = self.profile.send_to_sibling(&mut step, sibling).await?;
            run.sent += usize::from(answer.is_stored());
            if self.grant_changed(run)? {
                return Ok(Step::GrantChanged);
            }
            if answer.is_silent() {
                run.progress.silent.insert(named.to_owned());
                return Ok(Step::Silent);
            }
            if answer.is_stored() {
                record = self
                    .profile
                    .mark_sibling_told(&record, *key, network, &keys)?;
            }
        }
        if !self.profile.siblings_are_told(&record, &keys)? {
            return Ok(Step::Pending);
        }
        self.profile.finish_fanout(&record)?;
        Ok(Step::Done)
    }

    /// One fan-out record: the correspondent as its node serves it, then one
    /// message per active device.
    async fn fan_out_to(
        &self,
        mut record: FanoutRecord,
        run: &mut Run<'_>,
    ) -> Result<Step, SdkError> {
        // A contact whose rows do not read stays pending and holds no other.
        let (held, nodes) = match self.profile.held_account_of_claim_crypto(record.account()) {
            Ok(None) => (None, vec![run.roles.named().to_owned()]),
            Ok(Some(held)) => match self.nodes_of_held(&held, &record, run) {
                Ok(Asked::At(nodes)) => (Some(held), nodes),
                Ok(Asked::Nobody(step)) => return Ok(step),
                Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
                Err(_unreadable) => return Ok(Step::Pending),
            },
            Err(_unreadable) => return Ok(Step::Pending),
        };
        let seen = self
            .contact_at(&nodes, *record.account(), held.as_ref(), run)
            .await;
        if self.grant_changed(run)? {
            return Ok(Step::GrantChanged);
        }
        let contact = match seen {
            Ok(contact) => contact,
            Err(step) => return Ok(step),
        };
        for device in contact.active_holders() {
            // A device whose grant is not held gets nothing: it learns the grant with the next
            // message to it, or with the answer to its own next intro message.
            if !matches!(self.profile.held_grant(&device, run.network), Ok(Some(_))) {
                continue;
            }
            let hash = device.key().device_address_hash();
            if record.is_done(&hash, run.network) {
                continue;
            }
            let account = contact.account_id_crypto();
            let answer = self
                .tell_device(&nodes, account, device.device_id(), run)
                .await?;
            if self.grant_changed(run)? {
                return Ok(Step::GrantChanged);
            }
            match answer {
                Answer::Taken => {
                    let entry = DoneEntry::new(hash, run.network.clone());
                    record = self.profile.mark_fanout_done(&record, entry, &contact)?;
                }
                Answer::Refused => {}
                Answer::Silent => return Ok(Step::Silent),
            }
        }
        self.settle(&record, &contact)
    }

    /// The message for one device, at the first node of `nodes` that takes it: one node at a time,
    /// so that a silent one is known by its address also when another one refused.
    async fn tell_device(
        &self,
        nodes: &[String],
        account: &AccountId,
        device_id: DeviceId,
        run: &mut Run<'_>,
    ) -> Result<Answer, SdkError> {
        for address in run.answering(nodes) {
            let sent = self
                .deliver_grant_by_intro(&[&address], account, device_id, run.network)
                .await;
            match sent {
                Ok(Delivery::Intro) => {
                    run.sent += 1;
                    return Ok(Answer::Taken);
                }
                Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
                Ok(Delivery::Failed(error)) | Err(error) => {
                    if run.note_silence(&address, &error) {
                        return Ok(Answer::Silent);
                    }
                }
                Ok(Delivery::Put | Delivery::Queued | Delivery::Unreachable(_)) => {}
            }
        }
        Ok(Answer::Refused)
    }

    /// Deletes `record` when it has nothing left to send to `contact`.
    fn settle(&self, record: &FanoutRecord, contact: &StoredContact) -> Result<Step, SdkError> {
        if self.profile.fanout_outstanding(record, contact)?.is_empty() {
            self.profile.finish_fanout(record)?;
            return Ok(Step::Done);
        }
        Ok(Step::Pending)
    }

    /// Where to tell the held contact `held`, decided from the profile alone, so that no node is
    /// asked about a contact with nothing to tell, one that no grant may go to now or one whose
    /// queued copies go first.
    fn nodes_of_held(
        &self,
        held: &AccountId,
        record: &FanoutRecord,
        run: &Run<'_>,
    ) -> Result<Asked, SdkError> {
        let Some(contact) = self.profile.contact_crypto(held)? else {
            return Ok(Asked::Nobody(Step::Pending));
        };
        let outstanding = self.profile.fanout_outstanding(record, &contact)?;
        if !outstanding.contains(run.network) {
            return Ok(Asked::Nobody(self.settle(record, &contact)?));
        }
        let refused = self
            .profile
            .held_contact_grant_refusal(held, run.network)?
            .is_err();
        if refused || self.profile.holds_unsent_copy(held)? {
            return Ok(Asked::Nobody(Step::Pending));
        }
        let account = SdkAccountId::from_crypto(*held);
        let target = self.target_of_contact(&account, run.roles)?;
        let nodes = target.card().node_addresses().map(str::to_owned).collect();
        Ok(Asked::At(nodes))
    }

    /// The contact of `account` with its list as the first node of `nodes` that answers serves it:
    /// learned for the contact `held`, as in a round, so that a contact deleted meanwhile stays
    /// deleted; the first sight of a carried account that is no contact yet.
    ///
    /// # Errors
    /// The end of the step of the account, when there is no contact to tell.
    async fn contact_at(
        &self,
        nodes: &[String],
        account: [u8; 32],
        held: Option<&AccountId>,
        run: &mut Run<'_>,
    ) -> Result<StoredContact, Step> {
        for address in run.answering(nodes) {
            let seen = match self.connector.connect_directory(&address).await {
                Ok(node) => {
                    let mut directory = DirectoryClient::new(node);
                    match held {
                        Some(held) => self.profile.learn_contact_list(&mut directory, held).await,
                        None => self.first_sight(&mut directory, account).await.map(Some),
                    }
                }
                Err(error) => Err(SdkError::Transport(error)),
            };
            match seen {
                Ok(Some(contact)) => return Ok(contact),
                Ok(None) => return Err(Step::Gone),
                Err(error) if run.note_silence(&address, &error) => return Err(Step::Silent),
                Err(_) => {}
            }
        }
        Err(Step::Pending)
    }

    /// The contact of a carried account: its `IdentityDoc` fetched by the
    /// carried bytes and checked to name them before any signature is checked
    /// (spec section 3.13.7), its `DeviceList`, and both stored by the contact
    /// rules as an unverified contact: no trust comes from the existing device.
    /// The active devices count as fetched in this open.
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
}

/// Whom a run asks about one held contact.
enum Asked {
    /// These nodes, in order.
    At(Vec<String>),
    /// No node: the step of the account ended as this.
    Nobody(Step),
}

#[cfg(test)]
mod tests;
