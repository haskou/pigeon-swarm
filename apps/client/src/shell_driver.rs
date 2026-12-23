// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the shell: it performs an effect of the shell model with one
//! call of the chat port, turns the answer into an event, and hands it back to
//! the model; and it hands every event of the chat runtime to the model.
//!
//! The model decides and does no I/O; the port works and decides nothing; the
//! driver is the only code between them. It is plain Rust: the window runs it
//! as tasks of the shell root, and a test runs it on a double.

use std::rc::Rc;

use crate::model::shell::{Kept, Op, Outcome, PortAnswer, ShellEffect, ShellEvent};
use crate::port::chat::ChatBackend;
use crate::port::first_run::{NodeBackend, NodeEntry, NodeId, NodeRefusal, ReachedNode};
use crate::port::public_copy::{self, PublicPasteboard};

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

/// Performs `first` and every effect that follows it, until the model has
/// nothing more to do or refuses an answer.
pub async fn run(
    mut apply: impl FnMut(ShellEvent) -> Outcome,
    backend: Rc<dyn ChatBackend>,
    nodes: Rc<dyn NodeBackend>,
    first: ShellEffect,
) {
    let mut effect = first;
    loop {
        let answer = match effect {
            // An ID is copied only by `copy_node_id`, from the press of its
            // button.
            ShellEffect::None
            | ShellEffect::ReturnToUnlock { .. }
            | ShellEffect::CopyNodeId { .. } => return,
            ShellEffect::ReadNode { op } => PortAnswer::NodeRead {
                op,
                answer: backend.kept_node().await,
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
            ShellEffect::SaveNode { op, node } => PortAnswer::NodeSaved {
                op,
                answer: save_node(&*backend, &*nodes, &node).await,
            },
            other => {
                let Some(answer) = chat_answer(&*backend, other).await else {
                    return;
                };
                answer
            }
        };
        match apply(ShellEvent::Port(answer)) {
            Outcome::Moved(next) => effect = next,
            Outcome::Refused(_) => return,
        }
    }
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
        ShellEffect::LoadContactProfile { op, account, fetch } => {
            let answer = if fetch {
                backend.refresh_contact_profile(account).await
            } else {
                backend.contact_profile(account).await
            };
            Ok(PortAnswer::ContactProfileLoaded {
                op,
                account,
                answer,
            })
        }
        other => Err(other),
    }
}

/// The answer of the calls that name or delete one contact, or the effect itself
/// when it is none of them.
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
        ShellEffect::DeleteAllRequests { op } => Ok(PortAnswer::AllRequestsDeleted {
            op,
            answer: backend.delete_all_requests().await,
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
        ShellEffect::ReadStored => Ok(PortAnswer::StoredRead(Box::new(Kept {
            me: backend.own_person().await,
            contacts: backend.contacts(None, 0).await,
            chats: backend.chats(None, 0).await,
            requests: backend.requests().await,
        }))),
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
        ShellEffect::LoadNumber { op, account } => PortAnswer::NumberLoaded {
            op,
            account,
            answer: backend.safety_number(account).await,
        },
        ShellEffect::Verify { op, account, typed } => PortAnswer::Verified {
            op,
            account,
            answer: backend.verify(account, &typed).await,
        },
        ShellEffect::LoadPage { with, older } => PortAnswer::PageLoaded {
            with,
            older,
            answer: backend.page(with, older).await,
        },
        ShellEffect::Send {
            to,
            text,
            origin,
            ticket,
        } => PortAnswer::Sent {
            to,
            answer: backend.send(to, text.clone()).await,
            text,
            origin,
            ticket,
        },
        ShellEffect::ReadDelivery { with, rows } => PortAnswer::DeliveryRead {
            with,
            rows: backend.delivery(with, rows).await,
        },
        ShellEffect::DeleteHistory { op, with } => PortAnswer::HistoryDeleted {
            op,
            with,
            answer: backend.delete_history(with).await,
        },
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
        | ShellEffect::LoadSpace { .. }
        | ShellEffect::SetKeep { .. }
        | ShellEffect::LoadDevices { .. }
        | ShellEffect::LoadProfile { .. }
        | ShellEffect::PublishProfile { .. }
        | ShellEffect::LoadUsername { .. }
        | ShellEffect::WriteUsername { .. }
        | ShellEffect::LoadContactProfile { .. }
        // Answered by `requests_answer`.
        | ShellEffect::LoadRequests { .. }
        | ShellEffect::AcceptRequest { .. }
        | ShellEffect::DeleteRequest { .. }
        | ShellEffect::DeleteAllRequests { .. }
        | ShellEffect::None
        | ShellEffect::ReturnToUnlock { .. }
        | ShellEffect::ReadNode { .. }
        | ShellEffect::ProbeNode { .. }
        | ShellEffect::ReachNode { .. }
        | ShellEffect::SaveNode { .. }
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

#[cfg(test)]
mod tests;

#[cfg(test)]
mod history_bound;
