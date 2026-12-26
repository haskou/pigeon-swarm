// SPDX-License-Identifier: AGPL-3.0-only
//! The one grant-only message that tells an account of the grant of the own mailbox (ADR 0021
//! sections 2.5.3 and 2.15), for each account with a fan-out record: the carried correspondents of
//! a linked device, the correspondents and the other devices of the account that a change of the
//! grant wrote down, and a device of a contact that did not get the answer to its message. It is
//! the only way anybody is told, whatever changed the grant.
//!
//! A run is for one network, on class N connections only, and records each device it served, so a
//! restart repeats nothing. Who is told was decided when the record was written and is not asked
//! again. Each active device, by the list a node served in this run, gets one message in its intro
//! queue, and never a `Put` (section 2.16.1).
//!
//! A run ends at the first node that does not answer, because the open of the inbox waits for it;
//! the next tick goes on from there. What is left at the end is tried again after a wait
//! ([`FanOutProgress`]). No log line or error carries an account, device, grant or blob.

use std::sync::Arc;

use pigeon_core::outbox::inbox_read::OwnMailboxes;
use pigeon_crypto::{account::AccountId, device::DeviceId, session::record::SessionRecordAddress};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::grant_fanout::{FanoutRecord, Pending};

use super::super::{
    Messenger,
    pacing::{FanOutEnd, FanOutProgress, NodeAnswers, Told},
};
use super::{Delivery, resolve_claimed_account};
use crate::{
    contacts::StoredContact,
    directory::DirectoryClient,
    error::{SdkError, is_silence},
    identifiers::{AccountId as SdkAccountId, NetworkId as SdkNetworkId},
    mailbox_vault::{MailboxVault as _, OwnMailboxGrant as _, load_for},
    node_roles::NodeRoles,
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::{SiblingAnswer, UseOfNetwork},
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
    /// be reached or fetched or that still has unsent copies in this network, a
    /// device a node refused, a network this run was not for, and a stored value
    /// that does not read as a record.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.pending
    }
}

/// How the step of one account ended.
enum Step {
    /// Nothing is left to send to the account.
    Done,
    /// The account keeps its record, if it still has one; the run goes on.
    Pending,
    /// The account keeps its record, and no node was asked because none of its nodes may be asked
    /// before the wait is over.
    NoTurn,
    /// A node did not answer: the run ends, and the next one goes on with this account.
    Silent,
    /// The own grant changed while the run waited for a node: the records it read are out of date.
    GrantChanged,
}

/// How a run ended that met no error.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// Every account that was due had its turn, or could have none.
    Pass,
    /// A node did not answer.
    Silent,
    /// Another grant is to be told now.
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
    used: UseOfNetwork,
    roles: &'a NodeRoles,
    grant: Told,
    progress: &'a mut FanOutProgress,
    /// What the nodes did with the messages for the account whose turn it is.
    answers: NodeAnswers,
    sent: usize,
    completed: usize,
}

impl Run<'_> {
    const fn network(&self) -> &NetworkId {
        self.used.as_proto()
    }

    /// Whether `error` means that the node at `address` gave no answer, which is then remembered.
    fn note_silence(&mut self, address: &str, error: &SdkError) -> bool {
        let silent = matches!(error, SdkError::Transport(error) if is_silence(error));
        if silent {
            self.progress.note_silence(address);
        }
        silent
    }

    /// The node at `address` stored a message for the account.
    fn note_taken(&mut self, address: &str) {
        self.sent += 1;
        self.answers.took.insert(address.to_owned());
    }

    /// The node at `address` refused a message for the account.
    fn note_refused(&mut self, address: &str) {
        self.answers.refused.insert(address.to_owned());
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
    /// of a run that asked everybody. Neither makes it during that wait. A
    /// program may call it at any time: a node that did not answer, or that
    /// refused three accounts one after another, is then still not asked before
    /// the wait is over.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (no node is asked);
    /// [`SdkError::NetworkNotInUse`] when the use of the network ended during the call (no node is
    /// asked after it); [`SdkError::Store`] when the profile cannot read or write its records.
    /// Whatever a node or a correspondent does is in the report, never here.
    pub async fn fan_out_grants(
        &self,
        network: &SdkNetworkId,
        roles: &NodeRoles,
    ) -> Result<FanoutReport, SdkError> {
        let named = network;
        let network = network.as_proto();
        let _ = self.profile.refuse_when_removed()?;
        let mut report = FanoutReport::default();
        // With no grant to tell of nothing is tried, so nothing failed and no wait starts.
        if let Some(grant) = self.grant_now(network)?
            && let Some(mut progress) = self.rotation.start_fan_out()
        {
            let clock = self.clock.as_ref();
            let progress = progress.entry(network.clone()).or_default();
            progress.begin(&grant, self.rotation.fan_out_waits(network, &grant, clock));
            let mut run = Run {
                used: self.profile.use_of(named)?,
                roles,
                grant,
                progress,
                answers: NodeAnswers::default(),
                sent: 0,
                completed: 0,
            };
            let ended = self.tell_accounts(&mut run).await;
            self.end_run(&mut run, &ended);
            ended?;
            (report.sent, report.completed) = (run.sent, run.completed);
        }
        let pending = self.profile.pending_fanouts()?;
        report.pending = pending.records.len() + pending.malformed;
        Ok(report)
    }

    /// [`Messenger::fan_out_grants`], unless the network waits for its next attempt: the call of
    /// the open and of the tick. Errors: as there.
    pub(in crate::messenger) async fn fan_out_when_due(
        &self,
        network: &SdkNetworkId,
        roles: &NodeRoles,
    ) -> Result<(), SdkError> {
        let grant = self.grant_now(network.as_proto())?;
        let waits = |grant: &Told| {
            self.rotation
                .fan_out_waits(network.as_proto(), grant, self.clock.as_ref())
        };
        if grant.as_ref().is_some_and(waits) {
            return Ok(());
        }
        self.fan_out_grants(network, roles).await.map(|_report| ())
    }

    /// Gives each account with a record that is due its turn.
    async fn tell_accounts(&self, run: &mut Run<'_>) -> Result<End, SdkError> {
        let own = self.account.account_id_crypto()?;
        let mut point = self.closing.rows();
        for account in run
            .progress
            .due(accounts_of(&self.profile.pending_fanouts()?))
        {
            // A close ends the run between two accounts: the records left wait for the next open.
            if point.stops().await {
                break;
            }
            let goes_on = run.progress.take_turn(account);
            // A contact deleted while a node was asked about another one has no record now.
            let Some(record) = self.profile.pending_fanout(&account)? else {
                continue;
            };
            let step = if account == *own.as_bytes() {
                self.tell_siblings(record, run).await?
            } else {
                self.fan_out_to(record, run).await?
            };
            let answers = std::mem::take(&mut run.answers);
            run.progress.note_answers(account, &answers);
            match step {
                Step::Done => run.completed += 1,
                Step::Pending => {}
                Step::NoTurn => {
                    if !goes_on {
                        run.progress.give_turn_back(&account);
                    }
                }
                Step::Silent => {
                    run.progress.stop_at(account);
                    return Ok(End::Silent);
                }
                Step::GrantChanged => return Ok(End::GrantChanged),
            }
        }
        Ok(End::Pass)
    }

    /// Records how `run` ended, for its wait and for the status. A run whose grant changed leaves
    /// nothing, for the next one tells of another grant, and neither does a removed device.
    fn end_run(&self, run: &mut Run<'_>, ended: &Result<End, SdkError>) {
        if matches!(ended, Ok(End::GrantChanged))
            || ended.as_ref().is_err_and(SdkError::ends_the_work)
        {
            return;
        }
        let stopped = matches!(ended, Ok(End::Silent));
        let pending = self.profile.pending_fanouts();
        let failed = ended.is_err() || pending.is_err();
        let accounts = pending.as_ref().map(accounts_of).unwrap_or_default();
        let malformed = pending.map_or(0, |pending| pending.malformed);
        let end = FanOutEnd {
            stopped,
            left: failed || !accounts.is_empty() || malformed > 0,
            no_turn_yet: failed || !run.progress.all_had_a_turn(&accounts),
        };
        if !stopped {
            run.progress.end_pass(accounts);
        }
        self.rotation
            .fan_out_ended(run.used.as_proto(), &run.grant, end, self.clock.as_ref());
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
        Ok(self.grant_now(run.network())?.as_ref() != Some(&run.grant))
    }

    /// The other devices of this account: each one that is not recorded done gets the grant at the
    /// class N node of the roles.
    async fn tell_siblings(
        &self,
        mut record: FanoutRecord,
        run: &mut Run<'_>,
    ) -> Result<Step, SdkError> {
        let (used, roles) = (&run.used.clone(), run.roles);
        let network = used.as_proto();
        let named = roles.named();
        let known = &run.progress.siblings;
        if !known.is_empty() && known.iter().all(|key| record.is_done(key, network)) {
            return Ok(Step::Pending);
        }
        if run.progress.answering(&[named.to_owned()]).is_empty() {
            return Ok(Step::NoTurn);
        }
        let Some(mailbox) = load_for(self.profile, network)? else {
            return Ok(Step::Pending);
        };
        let grant = mailbox.write_grant(run.grant.node.clone());
        let clock = Arc::clone(&self.clock);
        let step = self.profile.sibling_step(
            &self.account,
            self.connector.as_ref(),
            named,
            &grant,
            used,
            clock,
        );
        let mut step = match step.await {
            Ok(step) => step,
            Err(ended) if ended.ends_the_work() => return Err(ended),
            Err(error) if run.note_silence(named, &error) => return Ok(Step::Silent),
            Err(_) => return Ok(Step::Pending),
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
            match answer {
                SiblingAnswer::Stored => run.note_taken(named),
                SiblingAnswer::Refused => run.note_refused(named),
                SiblingAnswer::Silent => run.progress.note_silence(named),
                SiblingAnswer::NotSealed => {}
            }
            if self.grant_changed(run)? {
                return Ok(Step::GrantChanged);
            }
            match answer {
                SiblingAnswer::Stored => {
                    record = self.profile.mark_sibling_told(&record, *key, used, &keys)?;
                }
                SiblingAnswer::Silent => return Ok(Step::Silent),
                SiblingAnswer::Refused | SiblingAnswer::NotSealed => {}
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
                Err(ended) if ended.ends_the_work() => return Err(ended),
                Err(_unreadable) => return Ok(Step::Pending),
            },
            Err(_unreadable) => return Ok(Step::Pending),
        };
        if !nodes.is_empty() && run.progress.answering(&nodes).is_empty() {
            return Ok(Step::NoTurn);
        }
        // Read before the contact is stored: storing it can delete that grant.
        let only_stored = held.is_none()
            && !self
                .profile
                .holds_a_grant_or_unreadable_name_of(record.account())?;
        let seen = self
            .contact_at(&nodes, *record.account(), held.as_ref(), run)
            .await?;
        // Before the record is deleted as well: a change writes the same bytes again.
        if self.grant_changed(run)? {
            return Ok(Step::GrantChanged);
        }
        let contact = match seen {
            Ok(contact) => contact,
            Err(step) => return Ok(step),
        };
        if only_stored {
            self.profile.finish_fanout(&record)?;
            return Ok(Step::Done);
        }
        for device in contact.active_holders() {
            let hash = device.key().device_address_hash();
            if record.is_done(&hash, run.network()) {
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
                    record = self
                        .profile
                        .mark_fanout_done(&record, hash, &run.used, &contact)?;
                }
                Answer::Refused => {}
                Answer::Silent => return Ok(Step::Silent),
            }
        }
        if self
            .profile
            .fanout_outstanding(&record, &contact)?
            .is_empty()
        {
            self.profile.finish_fanout(&record)?;
            return Ok(Step::Done);
        }
        Ok(Step::Pending)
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
        for address in run.progress.answering(nodes) {
            let sent = self
                .deliver_grant_by_intro(&[&address], account, device_id, &run.used)
                .await;
            match sent {
                Ok(Delivery::Intro) => {
                    run.note_taken(&address);
                    return Ok(Answer::Taken);
                }
                Err(ended) if ended.ends_the_work() => return Err(ended),
                Ok(Delivery::Failed(error)) | Err(error) => {
                    if run.note_silence(&address, &error) {
                        return Ok(Answer::Silent);
                    }
                    // Any other error is of this device or of what the contact published.
                    if matches!(error, SdkError::Transport(_)) {
                        run.note_refused(&address);
                    }
                }
                Ok(Delivery::Unreachable(_)) => run.note_refused(&address),
                Ok(Delivery::Put | Delivery::Queued) => {}
            }
        }
        Ok(Answer::Refused)
    }

    /// Where to tell the held contact `held`, decided from the profile alone, so that no node is
    /// asked about a contact with nothing to tell in this network, one that no grant may go to now
    /// or one whose copies queued in this network go first; a copy of another network holds back no
    /// grant. With nothing left to tell by the held list, a node is asked for the list once more
    /// before the record ends: the held one may be out of date.
    fn nodes_of_held(
        &self,
        held: &AccountId,
        record: &FanoutRecord,
        run: &Run<'_>,
    ) -> Result<Asked, SdkError> {
        let Some(contact) = self.profile.contact_crypto(held)? else {
            return Ok(Asked::Nobody(Step::Pending));
        };
        if self.profile.fanout_networks(&contact)?.is_empty() {
            self.profile.finish_fanout(record)?;
            return Ok(Asked::Nobody(Step::Done));
        }
        let outstanding = self.profile.fanout_outstanding(record, &contact)?;
        if !outstanding.is_empty() && !outstanding.contains(run.network()) {
            return Ok(Asked::Nobody(Step::Pending));
        }
        let refused = self
            .profile
            .held_contact_grant_refusal(held, run.network())?
            .is_err();
        if refused || self.queues_in(&contact, run.network())? {
            return Ok(Asked::Nobody(Step::Pending));
        }
        let account = SdkAccountId::from_crypto(*held);
        let target = self.target_of_contact(&account, run.roles)?;
        let nodes = target.card().node_addresses().map(str::to_owned).collect();
        Ok(Asked::At(nodes))
    }

    /// Whether a copy for an active device of `contact` is queued that a send in `network` would
    /// queue behind.
    fn queues_in(&self, contact: &StoredContact, network: &NetworkId) -> Result<bool, SdkError> {
        let mailboxes = OwnMailboxes::unread(network.as_bytes());
        for device in contact.active_holders() {
            let address = SessionRecordAddress::of(&device)?;
            if self.profile.queue_head(&address, &mailboxes)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The contact of `account` with its list as the first node of `nodes` that answers serves it:
    /// learned for the contact `held`, so that a contact deleted meanwhile stays deleted; the first
    /// sight of a carried account that is no contact yet. A node that does not serve the list, or
    /// serves one the contact rules refuse, is passed over: nobody is told by the held list.
    ///
    /// The inner error is the end of the step of the account, when there is no contact to tell.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] and [`SdkError::NetworkNotInUse`]: no node is asked after it.
    async fn contact_at(
        &self,
        nodes: &[String],
        account: [u8; 32],
        held: Option<&AccountId>,
        run: &mut Run<'_>,
    ) -> Result<Result<StoredContact, Step>, SdkError> {
        for address in run.progress.answering(nodes) {
            let seen = match self.directory_in_use(&run.used, &address).await {
                Ok(mut directory) => {
                    let _ = self.profile.permit_in(&run.used)?;
                    match held {
                        Some(held) => self.profile.fetch_contact_list(&mut directory, held).await,
                        None => self
                            .first_sight(&mut directory, account, &run.used)
                            .await
                            .map(Some),
                    }
                }
                Err(error) => Err(error),
            };
            match seen {
                Ok(Some(contact)) => return Ok(Ok(contact)),
                Ok(None) => return Ok(Err(Step::Pending)),
                Err(ended) if ended.ends_the_work() => return Err(ended),
                Err(error) if run.note_silence(&address, &error) => return Ok(Err(Step::Silent)),
                Err(_) => {}
            }
        }
        Ok(Err(Step::Pending))
    }

    /// The contact of a carried account: its `IdentityDoc` fetched by the
    /// carried bytes and checked to name them before any signature is checked
    /// (spec section 3.13.7), its `DeviceList`, and both stored by the contact
    /// rules as an unverified contact: no trust comes from the existing device.
    /// The active devices count as fetched in this open. The list is not asked for
    /// once the use `used` is over.
    async fn first_sight<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        carried: [u8; 32],
        used: &UseOfNetwork,
    ) -> Result<StoredContact, SdkError> {
        let (account, document) = resolve_claimed_account(directory, carried).await?;
        let _ = self.profile.permit_in(used)?;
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

/// The accounts of the records of `pending`, in stored order.
fn accounts_of(pending: &Pending) -> Vec<[u8; 32]> {
    let accounts = pending.records.iter();
    accounts.map(|record| *record.account()).collect()
}

#[cfg(test)]
mod tests;
