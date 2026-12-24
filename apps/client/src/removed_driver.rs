// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the app of a removed device: it performs an effect of the
//! model with calls of [`StoredChats`], which can only read the profile, close
//! it and delete it, and hands the answer back as an event.

use crate::model::removed::{DeletionEvent, Outcome, RemovedEffect, RemovedEvent};
use crate::port::chat::StoredChats;
use crate::port::deletion::{DeletionFault, DeletionRefusal};
use crate::port::first_run::UnlockFault;
use crate::shell_secret::{Asked, ShellCarried};

/// Performs `first` and every effect that follows it, until the model has
/// nothing more to do or refuses an answer.
///
/// The effect and its secret are taken as a pair. A deletion without its
/// password asks no port and is told as one that was not confirmed. A secret
/// beside any other effect is dropped, and nothing is performed.
pub async fn run(
    mut apply: impl FnMut(RemovedEvent) -> Outcome,
    chats: StoredChats,
    first: impl Into<Asked<RemovedEffect>>,
) {
    let mut asked: Asked<RemovedEffect> = first.into();
    loop {
        let event = match (asked.effect, asked.carried) {
            (RemovedEffect::DeleteProfile, ShellCarried::Deletion(password)) => {
                let answer = chats.delete_profile(password).await;
                RemovedEvent::Deletion(DeletionEvent::Answered(answer))
            }
            (RemovedEffect::DeleteProfile, ShellCarried::Nothing) => {
                let refusal = DeletionRefusal::Password(UnlockFault::WrongPasswordOrFactor);
                let answer = Err(DeletionFault::Refused(refusal));
                RemovedEvent::Deletion(DeletionEvent::Answered(answer))
            }
            (_, ShellCarried::Seed(_) | ShellCarried::Passwords(_) | ShellCarried::Deletion(_)) => {
                return;
            }
            (effect, ShellCarried::Nothing) => {
                let Some(event) = plain_answer(&chats, effect).await else {
                    return;
                };
                event
            }
        };
        match apply(event) {
            Outcome::Moved(next) => asked = next.into(),
            Outcome::Refused(_) => return,
        }
    }
}

/// The answer to `effect`, which needs no secret, or `None` for one that the
/// window performs or that asks for nothing.
async fn plain_answer(chats: &StoredChats, effect: RemovedEffect) -> Option<RemovedEvent> {
    let event = match effect {
        RemovedEffect::None
        | RemovedEffect::ReturnToUnlock
        | RemovedEffect::DeleteProfile
        | RemovedEffect::AccountClosed
        | RemovedEffect::ReturnToStart
        | RemovedEffect::ReadFolderAgain
        | RemovedEffect::CloseApp => return None,
        RemovedEffect::Open => {
            // First, so nothing the person can wait for stands before the mark of
            // a message that was not sent. The names come in the same answer, so no
            // row is drawn without them.
            let list = chats.chats(None, 0).await;
            RemovedEvent::Opened {
                me: chats.own_person().await,
                names: chats.known_names().await,
                requests: chats.stored_requests().await,
                chats: list,
                contacts: chats.contacts(None, 0).await,
            }
        }
        RemovedEffect::LoadChats { keep } => {
            RemovedEvent::ChatsLoaded(chats.chats(None, keep).await)
        }
        RemovedEffect::LoadMoreChats(cursor) => {
            RemovedEvent::MoreChatsLoaded(chats.chats(Some(cursor), 0).await)
        }
        RemovedEffect::LoadContacts { keep } => {
            RemovedEvent::ContactsLoaded(chats.contacts(None, keep).await)
        }
        RemovedEffect::LoadMore(cursor) => {
            RemovedEvent::MoreLoaded(chats.contacts(Some(cursor), 0).await)
        }
        RemovedEffect::LoadPage { with, older } => RemovedEvent::PageLoaded {
            with,
            older,
            answer: chats.page(with, older).await,
        },
        RemovedEffect::Lock => {
            chats.lock().await;
            RemovedEvent::Locked
        }
    };
    Some(event)
}
