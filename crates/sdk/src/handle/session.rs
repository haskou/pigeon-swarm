// SPDX-License-Identifier: AGPL-3.0-only
//! The loop of the owner thread: one command at a time, in arrival order, over the messenger and
//! the receivers that this thread owns (ADR 0028 section 2.9, "Thread").
//!
//! Serial on purpose: one reader and one cursor of the own mailbox (rule A1 of ADR 0025 section
//! 2.8.4), one database connection, and `&mut` receivers. The fields drop in declaration order,
//! which is the order the claims need: receivers, re-check, the messenger of the caller.

use std::{future::Future, pin::Pin};

use pigeon_platform::error_chain::chain_text;
use tokio::sync::mpsc;

use super::{
    command::Command,
    contact_list::Revisions,
    conversations::Order,
    deletion::AllowedDeletion,
    delivery::Returned,
    interrupts::Interrupts,
    linking::offers::Offers,
    receivers::{ReceiverIds, Receivers},
};
use crate::{
    messenger::Messenger,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{Profile, username::UsernameConfig},
};

mod contact_device_ops;
mod contact_list_ops;
mod contact_ops;
mod history_ops;
mod linking_ops;
mod message_request_ops;
mod messenger_ops;
mod outbox_ops;
mod own_device_ops;
mod paper_check_ops;
mod password_ops;
mod receiver_ops;
mod trust_ops;
mod unsent_ops;
mod username_ops;

/// What the owner thread holds while it serves commands. `C` is the connector the messenger holds
/// too (a clone of one `SharedConnector`), which the linking commands dial with.
pub(super) struct Session<'messenger, 'profile, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector,
{
    receivers: Receivers<'profile, C>,
    interrupts: Interrupts<'messenger>,
    messenger: &'messenger Messenger<'profile, C>,
    /// The profile the messenger works on: the gate, the send and step four read it.
    profile: &'profile Profile,
    connector: C,
    /// The one live offer of the existing-device linking and the id of the one sent.
    offers: Offers<<C as LinkingConnector>::Node>,
    /// The username configuration of the username commands, given at spawn.
    usernames: UsernameConfig,
    /// The order of the contact list this thread read last: what tells a cursor that still holds
    /// from one whose position would skip a contact.
    contact_list: Revisions,
    /// The same for the list of message requests.
    message_requests: Revisions<Order>,
    /// The same for the list of contacts that have something to send.
    to_send: Revisions,
    /// The same for the list of conversations, whose order is the account bytes of the counters.
    conversations: Revisions<Order>,
    /// The number of this owner thread: the first half of the id of an own-device change.
    owner: u64,
    /// Whether contacts may be left whose rows of revoked keys this open did not sweep yet.
    contacts_to_sweep: bool,
}

impl<'messenger, 'profile, C> Session<'messenger, 'profile, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// A session over `messenger` and its `profile`, ending when the shutdown of `interrupts` fires
    /// or when one of its deletions is allowed. `connector` is the one `messenger` was built with.
    pub(super) fn new(
        messenger: &'messenger Messenger<'profile, C>,
        profile: &'profile Profile,
        connector: C,
        interrupts: Interrupts<'messenger>,
        usernames: UsernameConfig,
    ) -> Self {
        let ids = ReceiverIds::of_a_new_owner();
        let owner = ids.owner();
        Self {
            receivers: Receivers::new(ids),
            interrupts,
            messenger,
            profile,
            connector,
            offers: Offers::new(owner),
            usernames,
            contact_list: Revisions::new(owner),
            message_requests: Revisions::new(owner),
            to_send: Revisions::new(owner),
            conversations: Revisions::new(owner),
            owner,
            contacts_to_sweep: true,
        }
    }

    /// Serves `commands` until shutdown is requested, every handle is gone or a deletion of the
    /// profile was allowed, which it returns for the owner thread to run. A command that is still
    /// queued then never runs: its caller gets `Closed` as its reply drops with it. A request on an
    /// unsent text that is in its channel at a shutdown is served before this returns; after an
    /// allowed deletion it is dropped as a command is, for the profile goes.
    pub(super) async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut returned: mpsc::UnboundedReceiver<Returned>,
    ) -> Option<AllowedDeletion> {
        while let Some(command) = self.next_command(&mut commands, &mut returned).await {
            self.execute(command).await;
        }
        drop(commands);
        let allowed = self.interrupts.deletions.take_allowed();
        if allowed.is_none() {
            self.interrupts.unsent.serve_the_last().await;
        }
        allowed
    }

    /// The next command, or `None` at shutdown and once a deletion was allowed. The shutdown comes
    /// first in the order of the branches, then a request on an unsent text, and a request to
    /// delete the profile comes before the queue, so a queued command never starts once a shutdown
    /// or such a request was seen. What callers left unread comes before the next command, so a
    /// call that read its answer has said so before its next call runs. With nothing to do, the
    /// rows that revoked keys of contacts left are swept, one contact at a time.
    async fn next_command(
        &mut self,
        commands: &mut mpsc::Receiver<Command>,
        returned: &mut mpsc::UnboundedReceiver<Returned>,
    ) -> Option<Command> {
        while !self.interrupts.deletions.is_allowed() {
            tokio::select! {
                biased;
                never = self.interrupts.recheck.advance() => match never {},
                () = self.interrupts.shutdown.fired() => return None,
                request = self.interrupts.unsent.asked() => {
                    self.interrupts.unsent.serve_one(request).await;
                }
                request = self.interrupts.deletions.asked() => self.interrupts.decide(request),
                Some(told) = returned.recv() => self.take_back(told),
                command = commands.recv() => return command,
                () = tokio::task::yield_now(), if self.contacts_to_sweep => self.sweep_one_contact(),
            }
        }
        None
    }

    /// Sweeps one contact more. A failure ends the idle sweep of this thread and nothing else: each
    /// use of a stored row sweeps before it and gives the failure to its caller.
    fn sweep_one_contact(&mut self) {
        self.contacts_to_sweep = self.profile.sweep_next_contact().unwrap_or_else(|error| {
            tracing::warn!(error = %chain_text(&error), "the rows of revoked keys were not swept");
            false
        });
    }

    /// Runs one command and gives its answer.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per command and no wildcard, so a command added to the closed set is not served until it is listed here"
    )]
    async fn execute(&mut self, command: Command) {
        let mode = command.care();
        match command {
            Command::ContactCard { roles, reply } => {
                apart(|| self.contact_card(mode, roles, reply)).await;
            }
            Command::PublishInbox {
                network,
                roles,
                reply,
            } => apart(|| self.publish_inbox(mode, network, roles, reply)).await,
            Command::AddContact { card, reply } => {
                apart(|| self.add_contact(mode, card, reply)).await;
            }
            Command::OwnProfile { reply } => self.own_profile(reply),
            Command::StoredNode { reply } => self.stored_node(reply),
            Command::KeepNode { node, reply } => self.keep_node(node, reply),
            Command::OwnDevices { reply } => self.own_devices(reply),
            Command::OwnDeviceNotices { reply } => self.own_device_notices(reply),
            Command::AnswerOwnDeviceChange {
                change,
                answer,
                reply,
            } => self.answer_own_device_change(change, answer, reply),
            Command::ContactDeviceChanges { account, reply } => {
                self.contact_device_changes(account, reply);
            }
            Command::AcknowledgeContactDeviceChange { change, reply } => {
                self.acknowledge_contact_device_change(change, reply);
            }
            Command::PublishOwnProfile { roles, edit, reply } => {
                apart(|| self.publish_own_profile(mode, roles, edit, reply)).await;
            }
            Command::FetchContactProfile { target, reply } => {
                apart(|| self.fetch_contact_profile(mode, target, reply)).await;
            }
            Command::ContactProfile { account, reply } => self.contact_profile(account, reply),
            Command::Username(command) => apart(|| self.username(mode, command)).await,
            Command::ContactList {
                cursor,
                size,
                reply,
            } => self.contact_list(cursor, size, reply),
            Command::ContactNames { reply } => self.contact_names(reply),
            Command::Conversations {
                cursor,
                size,
                preview,
                reply,
            } => self.conversations(cursor, size, preview, reply),
            Command::MessageRequests {
                cursor,
                size,
                reply,
            } => self.message_requests(cursor, size, reply),
            Command::MessageRequestTexts { account, reply } => {
                self.message_request_texts(account, reply);
            }
            Command::DeleteMessageRequest { account, reply } => {
                self.delete_message_request(account, reply);
            }
            Command::DeleteMessageRequests { requests, reply } => {
                self.delete_message_requests(requests, reply);
            }
            Command::RefusesStrangers { reply } => self.refuses_strangers(reply),
            Command::SetRefuseStrangers { refuse, reply } => {
                self.set_refuse_strangers(refuse, reply);
            }
            Command::HeldAccountOfClaim { claim, reply } => {
                self.held_account_of_claim(claim, reply);
            }
            Command::ContactTrust { peer, reply } => self.contact_trust(peer, reply),
            Command::ContactSafetyNumber { peer, reply } => self.safety_number(peer, reply),
            Command::VerifyContact { peer, typed, reply } => self.verify(peer, typed, reply),
            Command::ReconfirmContact { peer, typed, reply } => self.reconfirm(peer, typed, reply),
            Command::CheckPaperSeed { typed, reply } => self.check_paper_seed(typed, reply),
            Command::ChangePassword {
                current,
                new,
                reply,
            } => self.change_password(current, new, reply),
            Command::Send {
                receiver,
                target,
                network,
                text,
                reply,
            } => {
                apart(|| self.send(mode, receiver, target, network, text, reply)).await;
            }
            Command::SendUnsent {
                receiver,
                target,
                row,
                reply,
            } => apart(|| self.send_unsent(mode, receiver, target, row, reply)).await,
            Command::KeepText {
                account,
                row,
                reply,
            } => self.keep_text(account, row, reply),
            Command::Accept {
                receiver,
                target,
                network,
                reply,
            } => apart(|| self.accept(mode, receiver, target, network, reply)).await,
            Command::ConfirmSenders { target, reply } => {
                apart(|| self.confirm_senders(mode, target, reply)).await;
            }
            Command::TargetOfContact {
                account,
                roles,
                reply,
            } => self.target_of_contact(account, roles, reply),
            Command::RunDueRotations {
                network,
                roles,
                reply,
            } => apart(|| self.run_due_rotations(mode, network, roles, reply)).await,
            Command::RotationStatus { reply } => self.rotation_status(reply),
            Command::StartRecheck {
                networks,
                settings,
                reply,
            } => apart(|| self.start_recheck(networks, settings, reply)).await,
            Command::StopRecheck { reply } => self.stop_recheck(reply),
            Command::LinkOffer { code, reply } => {
                apart(|| self.link_offer(mode, code, reply)).await;
            }
            Command::LinkConfirm { offer, how, reply } => self.link_confirm(offer, how, reply),
            Command::LinkSend {
                offer,
                password,
                reply,
            } => apart(|| self.link_send(mode, offer, password, reply)).await,
            Command::LinkConfirmAccountNumber { offer, reply } => {
                apart(|| self.link_confirm_account_number(offer, reply)).await;
            }
            Command::LinkApplyReply {
                offer,
                roles,
                reply,
            } => {
                apart(|| self.link_apply_reply(mode, offer, roles, reply)).await;
            }
            Command::LinkingStatus { reply } => apart(|| self.linking_status(reply)).await,
            Command::CancelLinking { reply } => apart(|| self.cancel_linking(reply)).await,
            Command::Poll { receiver, reply } => apart(|| self.poll(mode, receiver, reply)).await,
            Command::PollLinking { receiver, reply } => {
                apart(|| self.poll_linking(mode, receiver, reply)).await;
            }
            Command::Receive {
                receiver,
                timeout,
                interval,
                reply,
            } => {
                apart(|| self.receive(mode, receiver, timeout, interval, reply)).await;
            }
            Command::ConfirmDelivered { receiver, reply } => {
                apart(|| self.confirm_delivered(mode, receiver, reply)).await;
            }
            Command::LastMailboxError { receiver, reply } => {
                self.last_mailbox_error(receiver, reply);
            }
            Command::LastIntroError { receiver, reply } => self.last_intro_error(receiver, reply),
            Command::InboxReads { receiver, reply } => self.inbox_reads(receiver, reply),
            Command::CloseReceiver { receiver, reply } => self.close_receiver(receiver, reply),
            Command::HistoryPage {
                account,
                cursor,
                size,
                reply,
            } => self.history_page(account, cursor, size, reply),
            Command::DeleteContact { account, reply } => self.delete_contact(account, reply),
            Command::SetContactLocalName {
                account,
                name,
                reply,
            } => self.set_contact_local_name(account, name, reply),
            Command::ContactLocalName { account, reply } => {
                self.contact_local_name(account, reply);
            }
            Command::ContactRow { account, reply } => self.contact_row(account, reply),
            Command::MarkConversationRead {
                account,
                place,
                reply,
            } => self.mark_conversation_read(account, place, reply),
            Command::DeleteConversation { account, reply } => {
                self.delete_conversation(account, reply);
            }
            Command::HistoryUsage { account, reply } => self.history_usage(account, reply),
            Command::SetHistoryRetention { retention, reply } => {
                self.set_history_retention(retention, reply);
            }
            Command::HistoryRetention { reply } => self.history_retention(reply),
            Command::OutboxState { id, reply } => self.outbox_state(id, reply),
            Command::OutboxStates { ids, reply } => self.outbox_states(ids, reply),
            Command::DeliveryOfRows { ids, reply } => self.delivery_of_rows(ids, reply),
            Command::ContactsToSend {
                cursor,
                size,
                reply,
            } => self.contacts_to_send(cursor, size, reply),
            Command::UnsentTexts { account, reply } => self.unsent_texts(account, reply),
            Command::AccountsWithUnsent { reply } => self.accounts_with_unsent(reply),
            Command::ResendQueued {
                receiver,
                account,
                target,
                network,
                reply,
            } => {
                apart(|| self.resend_queued(mode, receiver, account, target, network, reply)).await;
            }
        }
    }
}

/// The future that `make` builds, on the heap and built in a frame of its own. A build without
/// optimisation keeps room in one frame for every future a function makes, so
/// [`Session::execute`], which has one for each command, would hold the room of all of them on the
/// stack of the owner thread while one of them runs.
fn apart<F: Future>(make: impl FnOnce() -> F) -> Pin<Box<F>> {
    Box::pin(make())
}
