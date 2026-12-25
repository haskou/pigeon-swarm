// SPDX-License-Identifier: AGPL-3.0-only
//! The open tried again by itself, while the own node is away.
//!
//! An account opens on its node: until the inbox is open the runtime sends
//! nothing and reads no inbox; the lists come from the store, and a text that the
//! person writes waits there. When the node did not answer the start, this task tries the
//! open again after the pauses the inbox loop has for a silent node
//! ([`next_backoff`]): the pause between two tries is at most
//! [`BACKOFF_MAX`](super::timing::BACKOFF_MAX). A press of the person is a start of its own
//! and waits for no pause; whichever opens the inbox first ends the other.
//!
//! Only a node that is away is asked again. Any other fault, of a try or of a
//! start of the person, is told and ends the task: the person decides.

use std::rc::Rc;

use pigeon_sdk::{NetworkId, NodeRoles};

use super::account::Account;
use super::account_at;
use super::open::begin;
use super::session::{SharedState, Trying};
use super::timing::{BACKOFF_START, next_backoff};
use crate::port::chat::{ChatEvent, StartFault};

/// Where an account opens.
#[derive(Clone)]
pub(super) struct Place {
    /// The network of the inbox.
    pub(super) network: NetworkId,
    /// The roles of the node.
    pub(super) roles: NodeRoles,
    /// The node of the account.
    pub(super) node: String,
}

/// A start of the person at `place`: `start`, and what its answer means for the
/// tries by itself. `opened` runs with the inbox when they open it.
pub(super) async fn press<A: Account, T>(
    shared: &SharedState<A>,
    account: &A,
    place: Place,
    opened: impl FnOnce(A::Inbox) + 'static,
    start: impl Future<Output = Result<T, StartFault>>,
) -> Result<T, StartFault> {
    shared.borrow_mut().open_came_to(None);
    let answer = start.await;
    let fault = answer.as_ref().err().copied();
    shared.borrow_mut().open_came_to(fault);
    account_at::watch(shared, account, fault);
    match answer {
        Ok(_) => {}
        Err(StartFault::Unreachable) => keep_trying(shared, account, place, opened),
        Err(_) => stop_trying(shared),
    }
    answer
}

/// Ends the tries: the page says that only the person asks the node again. The
/// task ends when its pause does.
fn stop_trying<A: Account>(shared: &SharedState<A>) {
    if let Some(session) = shared.borrow_mut().session.as_mut()
        && session.trying == Trying::Yes
    {
        session.trying = Trying::Ended;
    }
}

/// Starts the task, unless one runs: that one goes on. `opened` runs with the
/// inbox once the open worked.
fn keep_trying<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    place: Place,
    opened: impl FnOnce(A::Inbox) + 'static,
) {
    let runs = match shared.borrow_mut().session.as_mut() {
        Some(session) => std::mem::replace(&mut session.trying, Trying::Yes),
        None => return,
    };
    if runs != Trying::No {
        return;
    }
    let (state, account) = (Rc::clone(shared), account.clone());
    let task = tokio::task::spawn_local(async move {
        let done = try_until_open(&state, &account, &place).await;
        if let Some(session) = state.borrow_mut().session.as_mut() {
            session.trying = Trying::No;
        }
        match done {
            Some(Ok(rid)) => {
                state.borrow().emit(ChatEvent::Opened(Ok(())));
                opened(rid);
                account_at::watch(&state, &account, None);
            }
            Some(Err(fault)) => {
                state.borrow_mut().open_came_to(Some(fault));
                state.borrow().emit(ChatEvent::Opened(Err(fault)));
                account_at::watch(&state, &account, Some(fault));
            }
            None => {}
        }
    });
    shared.borrow_mut().track(task);
}

/// Tries until the node answers. `None` when a start of the person opened the
/// account meanwhile, or the account is gone.
async fn try_until_open<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    place: &Place,
) -> Option<Result<A::Inbox, StartFault>> {
    let mut pause = BACKOFF_START;
    loop {
        tokio::time::sleep(pause).await;
        pause = next_backoff(pause);
        if over(shared) {
            return None;
        }
        let tried = begin(shared, account, place).await;
        if over(shared) {
            return None;
        }
        match tried {
            Err(StartFault::Unreachable) => {}
            tried => return Some(tried),
        }
    }
}

/// Whether the tries are over: the inbox is read already, no account is held, it
/// is gone (device removed or closed), or a start of the person ended them.
fn over<A: Account>(shared: &SharedState<A>) -> bool {
    shared.borrow().session.as_ref().is_none_or(|session| {
        session.loop_running || session.loop_ended || session.trying == Trying::Ended
    })
}
