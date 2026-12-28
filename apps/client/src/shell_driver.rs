// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the shell: it performs an effect of the shell model with one
//! call of the chat port, turns the answer into an event, and hands it back to
//! the model; and it hands every event of the chat runtime to the model.
//!
//! The model decides and does no I/O; the port works and decides nothing; the
//! driver is the only code between them. It is plain Rust: the window runs it
//! as tasks of the shell root, and a test runs it on a double.
//!
//! A typed secret comes beside its effect, in [`Asked`], and only with the first
//! one: an effect that follows an answer carries none.

use std::collections::VecDeque;
use std::pin::Pin;
use std::rc::Rc;

use crate::model::shell::{
    HELD_FOR, Kept, Op, Outcome, Outgoing, PortAnswer, SETTLED_AFTER, SPOKEN_EVERY, SendTicket,
    ShellEffect, ShellEvent,
};
use crate::port::chat::{AccountKey, ChatBackend};
use crate::port::first_run::{
    NodeBackend, NodeEntry, NodeId, NodeRefusal, NotRemoved, ReachedNode, SavedNode,
};
use crate::port::paper::PaperFault;
use crate::port::password::PasswordChanged;
use crate::port::public_copy::{self, PublicPasteboard};
use crate::shell_secret::{Asked, ShellCarried};

/// Performs [`ShellEffect::CopyNodeId`] with [`public_copy::copy_node_id`],
/// hands the answer to `apply` with the number `op`, and performs what follows
/// it as [`run`] does.
///
/// The model refuses an answer that comes late. One it takes can ask for more:
/// a read of the chats that is due starts with the next event that asks for
/// nothing itself.
pub fn copy_node_id<Apply>(
    pasteboard: &dyn PublicPasteboard,
    op: Op,
    id: NodeId,
    mut apply: Apply,
    backend: Rc<dyn ChatBackend>,
    nodes: Rc<dyn NodeBackend>,
) -> impl Future<Output = ()> + use<Apply>
where
    Apply: FnMut(ShellEvent) -> Outcome,
{
    public_copy::copy_node_id(pasteboard, id, async move |answer| {
        let answer = PortAnswer::NodeIdCopied { op, answer };
        if let Outcome::Moved(next) = apply(ShellEvent::Port(answer)) {
            run(apply, backend, nodes, next).await;
        }
    })
}

/// The answers of the sends whose text is stored, in the order of the sends. Each
/// send goes on whether or not its answer is waited for.
type Sends = VecDeque<Pin<Box<dyn Future<Output = PortAnswer>>>>;

/// Performs `first` and every effect that follows it, until the model has
/// nothing more to do or refuses an answer. A typed text has two answers: the
/// first, that it is stored, and what follows from it are told before the one of
/// its send is waited for.
///
/// The effect and its secret are taken as a pair. A check without its seed asks
/// no port and is told as one that did not run, so the page never waits for it,
/// and a change of the password without its passwords as one that is not
/// confirmed. A secret beside any other effect is dropped, and nothing is
/// performed.
pub async fn run(
    mut apply: impl FnMut(ShellEvent) -> Outcome,
    backend: Rc<dyn ChatBackend>,
    nodes: Rc<dyn NodeBackend>,
    first: impl Into<Asked>,
) {
    let mut sends = Sends::new();
    follow(&mut apply, &*backend, &*nodes, first.into(), &mut sends).await;
    while let Some(send) = sends.pop_front() {
        let answer = send.await;
        if let Outcome::Moved(next) = apply(ShellEvent::Port(answer)) {
            follow(&mut apply, &*backend, &*nodes, next.into(), &mut sends).await;
        }
    }
}

/// Performs `asked` and every effect that follows it. A send whose text was stored
/// on the way is put last in `sends`.
async fn follow(
    apply: &mut impl FnMut(ShellEvent) -> Outcome,
    backend: &dyn ChatBackend,
    nodes: &dyn NodeBackend,
    mut asked: Asked,
    sends: &mut Sends,
) {
    while let Some(answer) = answer_to(backend, nodes, asked, sends).await {
        match apply(ShellEvent::Port(answer)) {
            Outcome::Moved(next) => asked = next.into(),
            Outcome::Refused(_) => return,
        }
    }
}

/// The answer to `asked`, or `None` when there is nothing to perform here.
async fn answer_to(
    backend: &dyn ChatBackend,
    nodes: &dyn NodeBackend,
    asked: Asked,
    sends: &mut Sends,
) -> Option<PortAnswer> {
    let answer = match (asked.effect, asked.carried) {
        (ShellEffect::CheckPaperCopy { op }, ShellCarried::Seed(seed)) => {
            PortAnswer::PaperChecked {
                op,
                answer: backend.check_paper_copy(seed).await,
            }
        }
        (ShellEffect::CheckPaperCopy { op }, ShellCarried::Nothing) => PortAnswer::PaperChecked {
            op,
            answer: Err(PaperFault::NotChecked),
        },
        (ShellEffect::ChangePassword { op }, ShellCarried::Passwords(entry)) => {
            PortAnswer::PasswordAnswered {
                op,
                answer: backend.change_password(entry).await,
            }
        }
        (ShellEffect::ChangePassword { op }, ShellCarried::Nothing) => {
            PortAnswer::PasswordAnswered {
                op,
                answer: Ok(PasswordChanged::NotConfirmed),
            }
        }
        (_, ShellCarried::Seed(_) | ShellCarried::Passwords(_) | ShellCarried::Deletion(_)) => {
            return None;
        }
        (ShellEffect::Send { to, what, ticket }, ShellCarried::Nothing) => {
            send_answer(backend, to, what, ticket, sends).await
        }
        (effect, ShellCarried::Nothing) => return plain_answer(backend, nodes, effect).await,
    };
    Some(answer)
}

/// The first answer to the send of `what` to `to`. For a typed text that is the
/// one of the store, and the send of a stored one is put last in `sends`.
async fn send_answer(
    backend: &dyn ChatBackend,
    to: AccountKey,
    what: Outgoing,
    ticket: SendTicket,
    sends: &mut Sends,
) -> PortAnswer {
    let answer = match what {
        Outgoing::Typed { text, replaces } => {
            let answer = backend.send(to, text, replaces).await.map(|stored| {
                let sent = stored.sent;
                sends.push_back(Box::pin(async move {
                    PortAnswer::Sent {
                        to,
                        ticket,
                        answer: sent.await,
                    }
                }));
                stored.row
            });
            return PortAnswer::TextStored { to, ticket, answer };
        }
        Outgoing::Unsent(row) => backend.send_unsent(to, row).await,
        Outgoing::Again(text) => backend.send_again(to, text).await,
    };
    PortAnswer::Sent { to, ticket, answer }
}

/// The answer to `effect`, which needs no secret, or `None` for one that the
/// driver does not perform here.
async fn plain_answer(
    backend: &dyn ChatBackend,
    nodes: &dyn NodeBackend,
    effect: ShellEffect,
) -> Option<PortAnswer> {
    let answer = match effect {
        // An ID is copied only by `copy_node_id`, from the press of its button.
        ShellEffect::None | ShellEffect::ReturnToUnlock { .. } | ShellEffect::CopyNodeId { .. } => {
            return None;
        }
        ShellEffect::ReadNode { op } => PortAnswer::NodeRead {
            op,
            answer: backend.kept_node().await,
            listed: nodes.saved_nodes().await,
        },
        ShellEffect::ProbeNode { op, node } => PortAnswer::NodeProbed {
            op,
            answer: nodes
                .reach_node(&NodeEntry::from(node.address()), Some(&node))
                .await,
        },
        ShellEffect::ReachNode { op, entry, kept } => PortAnswer::NodeReached {
            op,
            answer: nodes.reach_node(&entry, kept.as_ref()).await,
        },
        ShellEffect::AskAccount { op, node } => PortAnswer::AccountAsked {
            op,
            answer: backend.account_at(&node).await,
        },
        ShellEffect::SaveNode { op, node } => PortAnswer::NodeSaved {
            op,
            answer: save_node(backend, nodes, &node).await,
            listed: nodes.saved_nodes().await,
        },
        ShellEffect::RemoveNode { op, node } => PortAnswer::NodeRemoved {
            op,
            answer: remove_node(backend, nodes, &node).await,
            listed: nodes.saved_nodes().await,
        },
        other => return chat_answer(backend, other).await,
    };
    Some(answer)
}

/// Saves `node` in the settings file, then as the node of the open account. It
/// is saved only when both are done.
async fn save_node(
    backend: &dyn ChatBackend,
    nodes: &dyn NodeBackend,
    node: &ReachedNode,
) -> Result<(), NodeRefusal> {
    nodes.save_node(node).await?;
    backend.keep_node(node).await
}

/// Takes `node` off the list of the settings file. The node of the account is
/// read from its encrypted profile now, and not from what the page drew: with
/// none, or with one that cannot be read, nothing is removed.
async fn remove_node(
    backend: &dyn ChatBackend,
    nodes: &dyn NodeBackend,
    node: &SavedNode,
) -> Result<(), NotRemoved> {
    let Ok(Some(account)) = backend.kept_node().await else {
        return Err(NotRemoved::Refused);
    };
    nodes.remove_node(node, &account).await
}

/// The answer of the calls of the settings pages that the chat port serves, or
/// the effect itself when it is none of them.
async fn settings_answer(
    backend: &dyn ChatBackend,
    effect: ShellEffect,
) -> Result<PortAnswer, ShellEffect> {
    match effect {
        ShellEffect::LoadSpace { op } => Ok(PortAnswer::SpaceLoaded {
            op,
            answer: backend.history_space().await,
        }),
        ShellEffect::SetKeep { op, keep } => Ok(PortAnswer::KeepSet {
            op,
            keep,
            answer: backend.set_keep(keep).await,
        }),
        ShellEffect::LoadDevices { op } => Ok(PortAnswer::DevicesLoaded {
            op,
            answer: backend.own_devices().await,
        }),
        ShellEffect::NameOwnDevice { op, device, name } => Ok(PortAnswer::OwnDeviceNamed {
            op,
            answer: backend.name_own_device(device, name.clone()).await,
            name,
        }),
        ShellEffect::LoadProfile { op } => Ok(PortAnswer::ProfileLoaded {
            op,
            answer: backend.own_profile().await,
        }),
        ShellEffect::PublishProfile { op, entry } => Ok(PortAnswer::ProfilePublished {
            op,
            answer: backend.publish_profile(&entry).await,
        }),
        ShellEffect::LoadUsername { op } => Ok(PortAnswer::UsernameLoaded {
            op,
            answer: backend.own_username().await,
        }),
        ShellEffect::WriteUsername { op, write } => Ok(PortAnswer::UsernameWritten {
            op,
            answer: backend.write_username(&write).await,
        }),
        ShellEffect::LoadContactProfile { op, account } => Ok(PortAnswer::ContactProfileLoaded {
            op,
            account,
            answer: backend.contact_profile(account).await,
        }),
        other => Err(other),
    }
}

/// The answer of the calls that name, compare or delete one contact, or that are
/// about its devices, or the effect itself when it is none of them.
async fn contact_answer(
    backend: &dyn ChatBackend,
    effect: ShellEffect,
) -> Result<PortAnswer, ShellEffect> {
    match effect {
        ShellEffect::DeleteContact { op, with } => Ok(PortAnswer::ContactDeleted {
            op,
            with,
            answer: backend.delete_contact(with).await,
        }),
        ShellEffect::SetAlias { op, with, name } => Ok(PortAnswer::AliasSet {
            op,
            with,
            answer: backend.set_alias(with, &name).await,
        }),
        ShellEffect::ClearAlias { op, with } => Ok(PortAnswer::AliasCleared {
            op,
            with,
            answer: backend.clear_alias(with).await,
        }),
        ShellEffect::LoadNumber { op, account } => Ok(PortAnswer::NumberLoaded {
            op,
            account,
            answer: backend.safety_number(account).await,
        }),
        ShellEffect::Verify { op, account, typed } => Ok(PortAnswer::Verified {
            op,
            account,
            answer: backend.verify(account, &typed).await,
        }),
        ShellEffect::ListContactDevices { op, with } => Ok(PortAnswer::ContactDevicesListed {
            op,
            answer: backend.contact_devices(with).await,
        }),
        ShellEffect::EndContactDevices { op, line } => Ok(PortAnswer::ContactDevicesEnded {
            op,
            answer: backend.end_contact_devices(line).await,
        }),
        other => Err(other),
    }
}

/// The answer of the calls on the message requests, or the effect itself when
/// it is none of them.
async fn requests_answer(
    backend: &dyn ChatBackend,
    effect: ShellEffect,
) -> Result<PortAnswer, ShellEffect> {
    match effect {
        ShellEffect::LoadRequests { op } => Ok(PortAnswer::RequestsLoaded {
            op,
            answer: backend.requests().await,
        }),
        ShellEffect::AcceptRequest { op, request } => Ok(PortAnswer::RequestAccepted {
            op,
            with: request.account,
            answer: backend.accept_request(request).await,
        }),
        ShellEffect::DeleteRequest { op, request } => Ok(PortAnswer::RequestDeleted {
            op,
            with: request.account,
            answer: backend.delete_request(request).await,
        }),
        ShellEffect::DeleteRequests { op, requests } => Ok(PortAnswer::RequestsDeleted {
            op,
            answer: backend.delete_requests(requests).await,
        }),
        ShellEffect::LoadRequestTexts { op, request } => Ok(PortAnswer::RequestTextsLoaded {
            op,
            answer: backend.request_texts(request).await,
        }),
        ShellEffect::ReadStrangers { op } => Ok(PortAnswer::StrangersRead {
            op,
            answer: backend.refuses_strangers().await,
        }),
        ShellEffect::SetStrangers { op, on } => Ok(PortAnswer::StrangersSet {
            op,
            answer: backend.set_refuse_strangers(on).await,
        }),
        other => Err(other),
    }
}

/// The answer of a read of what this device keeps, of the contacts or of the
/// chats, or the effect itself when it is none of them.
async fn list_answer(
    backend: &dyn ChatBackend,
    effect: ShellEffect,
) -> Result<PortAnswer, ShellEffect> {
    match effect {
        ShellEffect::ReadStored => {
            // First, so nothing the person can wait for stands before the mark of
            // a message that was not sent. The names come in the same answer, so no
            // row is drawn without them.
            let chats = backend.chats(None, 0).await;
            Ok(PortAnswer::StoredRead(Box::new(Kept {
                me: backend.own_person().await,
                names: backend.known_names().await,
                contacts: backend.contacts(None, 0).await,
                chats,
                requests: backend.requests().await,
            })))
        }
        ShellEffect::LoadContacts { keep } => Ok(PortAnswer::ContactsLoaded(
            backend.contacts(None, keep).await,
        )),
        ShellEffect::LoadMoreContacts(cursor) => Ok(PortAnswer::MoreContactsLoaded(
            backend.contacts(Some(cursor), 0).await,
        )),
        ShellEffect::LoadChats { keep } => {
            Ok(PortAnswer::ChatsLoaded(backend.chats(None, keep).await))
        }
        ShellEffect::LoadMoreChats(cursor) => Ok(PortAnswer::MoreChatsLoaded(
            backend.chats(Some(cursor), 0).await,
        )),
        other => Err(other),
    }
}

/// The answer of [`list_answer`] or of [`settings_answer`], or the effect
/// itself when neither has one.
async fn list_or_settings_answer(
    backend: &dyn ChatBackend,
    effect: ShellEffect,
) -> Result<PortAnswer, ShellEffect> {
    match list_answer(backend, effect).await {
        Ok(answer) => Ok(answer),
        Err(effect) => settings_answer(backend, effect).await,
    }
}

/// The answer of the chat port to `effect`, or `None` for an effect that the
/// chat port does not perform.
async fn chat_answer(backend: &dyn ChatBackend, effect: ShellEffect) -> Option<PortAnswer> {
    let effect = match list_or_settings_answer(backend, effect).await {
        Ok(answer) => return Some(answer),
        Err(effect) => effect,
    };
    let effect = match contact_answer(backend, effect).await {
        Ok(answer) => return Some(answer),
        Err(effect) => effect,
    };
    match requests_answer(backend, effect).await {
        Ok(answer) => Some(answer),
        Err(effect) => talk_answer(backend, effect).await,
    }
}

/// The answer of the other calls of the chat port: the account, the contacts
/// and the conversations.
async fn talk_answer(backend: &dyn ChatBackend, effect: ShellEffect) -> Option<PortAnswer> {
    let answer = match effect {
        ShellEffect::Start => PortAnswer::Started(backend.start().await),
        ShellEffect::LoadCard => PortAnswer::CardLoaded(backend.own_card().await),
        ShellEffect::Search { op, typed } => PortAnswer::Searched {
            op,
            answer: backend.search(&typed).await,
        },
        ShellEffect::ReadCard { op, pasted } => PortAnswer::CardRead {
            op,
            answer: backend.read_card(&pasted).await,
        },
        ShellEffect::AddFound { op, account } => PortAnswer::Added {
            op,
            answer: backend.add_found(account).await,
        },
        ShellEffect::AddCard { op, account } => PortAnswer::Added {
            op,
            answer: backend.add_card(account).await,
        },
        ShellEffect::LoadPage(read) => PortAnswer::PageLoaded {
            read,
            answer: backend.page(read.with, read.older).await,
        },
        ShellEffect::DeleteUnsent { with, row } => PortAnswer::UnsentDeleted {
            with,
            row,
            answer: backend.delete_unsent(row).await,
        },
        ShellEffect::ReadDelivery { with, rows } => PortAnswer::DeliveryRead {
            with,
            rows: backend.delivery(with, rows).await,
        },
        ShellEffect::MarkShown { with, row } => PortAnswer::MarkedShown {
            with,
            row,
            answer: backend.mark_shown(with, row).await,
        },
        ShellEffect::DeleteHistory { op, with } => PortAnswer::HistoryDeleted {
            op,
            with,
            answer: backend.delete_history(with).await,
        },
        ShellEffect::LeaveAdd => {
            backend.leave_add().await;
            return None;
        }
        ShellEffect::Lock => {
            backend.lock().await;
            PortAnswer::Locked
        }
        // Answered by `list_answer`, `contact_answer` and `settings_answer` above.
        ShellEffect::ReadStored
        | ShellEffect::LoadContacts { .. }
        | ShellEffect::LoadMoreContacts(_)
        | ShellEffect::LoadChats { .. }
        | ShellEffect::LoadMoreChats(_)
        | ShellEffect::DeleteContact { .. }
        | ShellEffect::SetAlias { .. }
        | ShellEffect::ClearAlias { .. }
        | ShellEffect::LoadNumber { .. }
        | ShellEffect::Verify { .. }
        | ShellEffect::ListContactDevices { .. }
        | ShellEffect::EndContactDevices { .. }
        | ShellEffect::LoadSpace { .. }
        | ShellEffect::SetKeep { .. }
        | ShellEffect::LoadDevices { .. }
        | ShellEffect::NameOwnDevice { .. }
        | ShellEffect::LoadProfile { .. }
        | ShellEffect::PublishProfile { .. }
        | ShellEffect::LoadUsername { .. }
        | ShellEffect::WriteUsername { .. }
        | ShellEffect::LoadContactProfile { .. }
        // Answered by `requests_answer`.
        | ShellEffect::LoadRequests { .. }
        | ShellEffect::AcceptRequest { .. }
        | ShellEffect::DeleteRequest { .. }
        | ShellEffect::DeleteRequests { .. }
        | ShellEffect::LoadRequestTexts { .. }
        | ShellEffect::ReadStrangers { .. }
        | ShellEffect::SetStrangers { .. }
        // Answered by `send_answer`.
        | ShellEffect::Send { .. }
        | ShellEffect::None
        | ShellEffect::ReturnToUnlock { .. }
        | ShellEffect::ReadNode { .. }
        | ShellEffect::ProbeNode { .. }
        | ShellEffect::ReachNode { .. }
        | ShellEffect::AskAccount { .. }
        | ShellEffect::SaveNode { .. }
        | ShellEffect::RemoveNode { .. }
        | ShellEffect::CheckPaperCopy { .. }
        | ShellEffect::ChangePassword { .. }
        | ShellEffect::CopyNodeId { .. } => return None,
    };
    Some(answer)
}

/// Hands every event of the chat runtime to the model, in order, and performs
/// what each one asks before the next is read. Ends when the runtime has
/// ended.
pub async fn pump(
    mut apply: impl FnMut(ShellEvent) -> Outcome,
    backend: Rc<dyn ChatBackend>,
    nodes: Rc<dyn NodeBackend>,
) {
    while let Some(event) = backend.next_event().await {
        if let Outcome::Moved(effect) = apply(ShellEvent::Runtime(event)) {
            run(&mut apply, Rc::clone(&backend), Rc::clone(&nodes), effect).await;
        }
    }
}

/// Ends the wait `op` of the open chat after [`SPOKEN_EVERY`], and performs what
/// the model asks then.
pub async fn end_the_wait(
    mut apply: impl FnMut(ShellEvent) -> Outcome,
    backend: Rc<dyn ChatBackend>,
    nodes: Rc<dyn NodeBackend>,
    op: Op,
) {
    backend.pause(SPOKEN_EVERY).await;
    if let Outcome::Moved(effect) = apply(ShellEvent::Port(PortAnswer::Waited { op })) {
        run(apply, backend, nodes, effect).await;
    }
}

/// Ends the wait `op` after a held press, [`HELD_FOR`] after it, and performs
/// what the model asks then.
pub async fn end_the_hold(
    mut apply: impl FnMut(ShellEvent) -> Outcome,
    backend: Rc<dyn ChatBackend>,
    nodes: Rc<dyn NodeBackend>,
    op: Op,
) {
    backend.pause(HELD_FOR).await;
    if let Outcome::Moved(effect) = apply(ShellEvent::Port(PortAnswer::HeldOver { op })) {
        run(apply, backend, nodes, effect).await;
    }
}

/// Ends the wait `op` of the lines about the devices of a contact,
/// [`SETTLED_AFTER`] after it began, and performs what the model asks then.
pub async fn end_the_settling(
    mut apply: impl FnMut(ShellEvent) -> Outcome,
    backend: Rc<dyn ChatBackend>,
    nodes: Rc<dyn NodeBackend>,
    op: Op,
) {
    backend.pause(SETTLED_AFTER).await;
    if let Outcome::Moved(effect) = apply(ShellEvent::Port(PortAnswer::DevicesSettled { op })) {
        run(apply, backend, nodes, effect).await;
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod history_bound;
