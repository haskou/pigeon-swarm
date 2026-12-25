// SPDX-License-Identifier: AGPL-3.0-only
//! The loop of the owner thread: one command at a time, in arrival order, and the reads of the
//! profile beside it (ADR 0028 section 2.9, "Thread" and "Reads beside every command").
//!
//! The commands are serial on purpose: one reader and one cursor of the own mailbox (rule A1 of ADR
//! 0025 section 2.8.4), one database connection, and `&mut` receivers. The fields drop in
//! declaration order, which is the order the claims need: receivers, re-check, the messenger of the
//! caller.

use std::{future::Future, pin::Pin};

use pigeon_platform::error_chain::chain_text;
use tokio::sync::mpsc;

use super::{
    command::Command,
    contact_list::Revisions,
    deletion::AllowedDeletion,
    delivery::Returned,
    interrupts::Interrupts,
    linking::offers::Offers,
    local_read::{LocalRead, LocalReads, Reader},
    receivers::{ReceiverIds, Receivers},
};
use crate::{
    messenger::Messenger,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{Profile, username::UsernameConfig},
};

mod contact_device_ops;
mod contact_ops;
mod history_ops;
mod linking_ops;
mod message_request_ops;
mod messenger_ops;
mod outbox_ops;
mod own_device_ops;
mod password_ops;
mod receiver_ops;
mod trust_ops;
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
    usernames: &'messenger UsernameConfig,
    /// The order of the list of contacts that have something to send this thread read last: what
    /// tells a cursor that still holds from one whose position would skip a contact.
    to_send: Revisions,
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
    /// The reads that arrive in `reads` are answered beside every command.
    pub(super) fn new(
        messenger: &'messenger Messenger<'profile, C>,
        profile: &'profile Profile,
        connector: C,
        interrupts: Interrupts<'messenger>,
        usernames: &'messenger UsernameConfig,
        reads: mpsc::Receiver<LocalRead>,
    ) -> Self {
        let ids = ReceiverIds::of_a_new_owner();
        let owner = ids.owner();
        // The number of this session: an answer to an own-device change compares it with the one
        // in the id that a read gave.
        let mut reader = Reader::new(messenger, profile, usernames, owner);
        let reads = LocalReads::new(reads, move |read| reader.serve(read));
        Self {
            receivers: Receivers::new(ids),
            interrupts: interrupts.answering(reads),
            messenger,
            profile,
            connector,
            offers: Offers::new(owner),
            usernames,
            to_send: Revisions::new(owner),
            owner,
            contacts_to_sweep: true,
        }
    }

    /// Serves `commands` until shutdown is requested, every handle is gone or a deletion of the
    /// profile was allowed, which it returns for the owner thread to run. A command that is still
    /// queued then never runs: its caller gets `Closed` as its reply drops with it, and so does the
    /// caller of a read that waits. After each command one waiting read is answered. A request on an
    /// unsent text that is in its channel at a shutdown is served before this returns; after an
    /// allowed deletion it is dropped as a command is, for the profile goes.
    pub(super) async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut returned: mpsc::UnboundedReceiver<Returned>,
    ) -> Option<AllowedDeletion> {
        while let Some(command) = self.next_command(&mut commands, &mut returned).await {
            self.execute(command).await;
            self.interrupts.serve_a_waiting_read().await;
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
    /// call that read its answer has said so before its next command runs. A waiting command goes
    /// before a waiting read. With nothing to do, the rows that revoked keys of contacts left are
    /// swept, one contact at a time.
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
                Some(read) = self.interrupts.reads.asked() => self.interrupts.serve(read).await,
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
            Command::KeepNode { node, reply } => self.keep_node(node, reply),
            Command::AnswerOwnDeviceChange {
                change,
                answer,
                reply,
            } => self.answer_own_device_change(change, answer, reply),
            Command::AcknowledgeContactDeviceChange { change, reply } => {
                self.acknowledge_contact_device_change(change, reply);
            }
            Command::PublishOwnProfile { roles, edit, reply } => {
                apart(|| self.publish_own_profile(mode, roles, edit, reply)).await;
            }
            Command::FetchContactProfile { target, reply } => {
                apart(|| self.fetch_contact_profile(mode, target, reply)).await;
            }
            Command::Username(command) => apart(|| self.username(mode, command)).await,
            Command::DeleteMessageRequest { account, reply } => {
                self.delete_message_request(account, reply);
            }
            Command::DeleteMessageRequests { requests, reply } => {
                self.delete_message_requests(requests, reply);
            }
            Command::SetRefuseStrangers { refuse, reply } => {
                self.set_refuse_strangers(refuse, reply);
            }
            Command::VerifyContact { peer, typed, reply } => self.verify(peer, typed, reply),
            Command::ReconfirmContact { peer, typed, reply } => self.reconfirm(peer, typed, reply),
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
            Command::DeleteContact { account, reply } => self.delete_contact(account, reply),
            Command::SetContactLocalName {
                account,
                name,
                reply,
            } => self.set_contact_local_name(account, name, reply),
            Command::MarkConversationRead {
                account,
                place,
                reply,
            } => self.mark_conversation_read(account, place, reply),
            Command::DeleteConversation { account, reply } => {
                self.delete_conversation(account, reply);
            }
            Command::SetHistoryRetention { retention, reply } => {
                self.set_history_retention(retention, reply);
            }
            Command::ContactsToSend {
                cursor,
                size,
                reply,
            } => self.contacts_to_send(cursor, size, reply),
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
