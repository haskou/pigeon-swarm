// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the app of a removed device: it performs an effect of the
//! model with calls of [`StoredChats`], which can only read the profile and
//! close it, and hands the answer back as an event.

use crate::model::removed::{Outcome, RemovedEffect, RemovedEvent};
use crate::port::chat::StoredChats;

/// Performs `first` and every effect that follows it, until the model has
/// nothing more to do or refuses an answer.
pub async fn run(
    mut apply: impl FnMut(RemovedEvent) -> Outcome,
    chats: StoredChats,
    first: RemovedEffect,
) {
    let mut effect = first;
    loop {
        let event = match effect {
            RemovedEffect::None | RemovedEffect::ReturnToUnlock => return,
            RemovedEffect::Open => RemovedEvent::Opened {
                me: chats.own_person().await,
                requests: chats.stored_requests().await,
                contacts: chats.contacts(None, 0).await,
            },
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
        match apply(event) {
            Outcome::Moved(next) => effect = next,
            Outcome::Refused(_) => return,
        }
    }
}
