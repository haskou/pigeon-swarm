// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a node has the own account: the question before that node becomes
//! the entry node ([`account_at`]), and the one to the node of the session
//! after an open ([`watch`]).
//!
//! Every question runs beside the account library and holds no gate, so the
//! inbox is read on while a node is silent. Nothing is written here.

use pigeon_sdk::node_address::KnownNode;
use tokio::time::{Instant, timeout};

use super::super::account_at::{ANSWER_LIMIT, NodeSays};
use super::super::sdk_first_run::node::saved_of;
use super::account::Account;
use super::session::{ChatSession, SharedState, key_of};
use super::timing::ACCOUNT_ASK_AGAIN;
use crate::port::account_at::{AccountAt, Elsewhere, OwnNodeSays};
use crate::port::chat::{ChatEvent, LinkState, StartFault};
use crate::port::first_run::{ReachedNode, SavedNode};

/// Whether another node of the account still serves it, as far as this device
/// can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Other {
    /// It serves.
    Serves,
    /// It said that it does not have the account.
    HasNot,
    /// It does not answer, or the account did not open on it.
    NotServing,
    /// The account is still being opened on it.
    Unsettled,
}

/// Where the open account stands with the node of its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// The inbox was read there last time.
    Reads,
    /// The open failed, or the node does not answer now.
    NotWorking,
    /// The open runs.
    Opening,
}

impl<H: Account> ChatSession<H> {
    /// Where this account stands with the node it is open on. The loop knows
    /// better than the last open, which can have failed before a later one
    /// worked.
    const fn standing(&self) -> Standing {
        match (self.link, self.open_fault) {
            (Some(LinkState::Unreachable), _) | (None, Some(_)) => Standing::NotWorking,
            // The last two came from the node or after it was read.
            (
                Some(
                    LinkState::Connected
                    | LinkState::Partly
                    | LinkState::DeviceRemoved
                    | LinkState::Closed,
                ),
                _,
            ) => Standing::Reads,
            (None, None) => Standing::Opening,
        }
    }

    /// The node of this session, `None` when there is none or its address is not
    /// in the stored form: such an address names no node to ask.
    fn own_node(&self) -> Option<SavedNode> {
        let known = KnownNode::parse(self.node.as_deref()?).ok()?;
        Some(saved_of(&known))
    }
}

/// The port call `account_at`: whether `node` has the account, asked before it
/// becomes the entry node. The node that the account keeps already is not
/// asked, whatever its address. The other nodes of the account are asked only
/// when `node` said that it does not have it.
///
/// The read of the kept node and the first ask have one limit together: the
/// read waits behind every other call of the library, and one of those can take
/// as long as a node that does not answer.
pub(super) async fn account_at<A: Account>(
    shared: &SharedState<A>,
    node: &ReachedNode,
) -> AccountAt {
    let Some(account) = shared.borrow().session.as_ref().map(|s| s.handle.clone()) else {
        return AccountAt::NotChecked;
    };
    let first = async {
        let kept = kept(shared, &account).await;
        let says = if kept.as_ref().is_some_and(|kept| kept.id() == node.id()) {
            NodeSays::Held
        } else {
            says(shared, &account, node.address().text()).await
        };
        (says, kept)
    };
    let Ok((says, kept)) = timeout(ANSWER_LIMIT, first).await else {
        return AccountAt::NotChecked;
    };
    match says {
        NodeSays::Held => AccountAt::Held,
        NodeSays::NoAnswer => AccountAt::NotChecked,
        NodeSays::NotHeld => elsewhere(shared, &account, kept.as_ref()).await,
    }
}

/// The node that the account keeps; `None` also when it cannot be read. It is a
/// short read of the store, so it is counted as a command: no quiet read of the
/// inbox holds it up. The questions to the nodes are not counted.
async fn kept<A: Account>(shared: &SharedState<A>, account: &A) -> Option<SavedNode> {
    let _counted = shared.borrow().commands.begin();
    account.kept_node().await.ok().flatten()
}

/// What `node` says about the own account.
async fn says<A: Account>(shared: &SharedState<A>, account: &A, node: &str) -> NodeSays {
    let own = shared.borrow().session.as_ref().map(|session| session.own);
    match own {
        Some(own) => account.says_of_account(node, key_of(&own)).await,
        None => NodeSays::NoAnswer,
    }
}

/// The answer for a node that does not have the account, from the node of the
/// session and `kept`, the one the account keeps when that is another address.
async fn elsewhere<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    kept: Option<&SavedNode>,
) -> AccountAt {
    let session = shared
        .borrow()
        .session
        .as_ref()
        .and_then(ChatSession::own_node);
    let other = kept.filter(|kept| {
        session
            .as_ref()
            .is_none_or(|session| session.address() != kept.address())
    });
    let (session, other) = tokio::join!(
        async {
            match &session {
                Some(node) => Some(of_session(shared, account, node).await),
                None => None,
            }
        },
        async {
            match other {
                Some(node) => Some(of_kept(says(shared, account, node.address().text()).await)),
                None => None,
            }
        }
    );
    decide([session, other])
}

/// What the node of the session counts as. It is not asked while the account
/// is still being opened: no answer could settle that.
async fn of_session<A: Account>(shared: &SharedState<A>, account: &A, node: &SavedNode) -> Other {
    if standing(shared) == Standing::Opening {
        return Other::Unsettled;
    }
    let now = says(shared, account, node.address().text()).await;
    let told = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.node_says);
    session_counts_as(standing(shared), now, told)
}

/// Where the open account stands now. With no account there is nothing left to
/// settle for: nothing is said of its node.
fn standing<A: Account>(shared: &SharedState<A>) -> Standing {
    shared
        .borrow()
        .session
        .as_ref()
        .map_or(Standing::Opening, ChatSession::standing)
}

/// What the node of the session counts as: `standing` is where the account
/// stands with it, `now` its answer, and `told` what it said after an open.
///
/// A silent node that the inbox was read on last time still serves: a slow
/// answer opens no way past the refusal. An answer says more than the silence
/// after it, so a node that said that it does not have the account keeps that
/// word.
const fn session_counts_as(standing: Standing, now: NodeSays, told: Option<OwnNodeSays>) -> Other {
    match (standing, now, told) {
        (Standing::Opening, _, _) => Other::Unsettled,
        (_, NodeSays::NotHeld, _) | (_, NodeSays::NoAnswer, Some(OwnNodeSays::NotHeld)) => {
            Other::HasNot
        }
        (
            Standing::Reads,
            NodeSays::Held | NodeSays::NoAnswer,
            Some(OwnNodeSays::Held | OwnNodeSays::NotHeld) | None,
        ) => Other::Serves,
        (
            Standing::NotWorking,
            NodeSays::Held | NodeSays::NoAnswer,
            Some(OwnNodeSays::Held | OwnNodeSays::NotHeld) | None,
        ) => Other::NotServing,
    }
}

/// What the node the account keeps counts as, when the account is open on
/// another one: only its own answer speaks for it.
const fn of_kept(now: NodeSays) -> Other {
    match now {
        NodeSays::Held => Other::Serves,
        NodeSays::NotHeld => Other::HasNot,
        NodeSays::NoAnswer => Other::NotServing,
    }
}

/// The answer for a node that does not have the account, from what each known
/// `other` node counts as.
///
/// The refusal while one serves is a bound: an account cannot be published on a
/// second node yet, so a person who left a node that works would get no more
/// messages. It goes, with the question, once that can be done (see
/// `port::account_at`).
fn decide(others: [Option<Other>; 2]) -> AccountAt {
    let is = |wanted| others.contains(&Some(wanted));
    if is(Other::Serves) {
        AccountAt::NotHeld(Elsewhere::Serves)
    } else if is(Other::Unsettled) {
        AccountAt::NotChecked
    } else if is(Other::NotServing) {
        AccountAt::NotHeld(Elsewhere::NotServing)
    } else if is(Other::HasNot) {
        AccountAt::NotHeld(Elsewhere::NeitherHas)
    } else {
        AccountAt::NotHeld(Elsewhere::NoneKnown)
    }
}

/// How an open ended, for the question that follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Asked {
    /// Nothing was asked yet.
    Never,
    /// After an open that failed.
    AfterFault,
    /// After the inbox opened.
    AfterOpen,
}

/// Asks the node of the session whether it has the account, now that an open
/// ended: with the inbox, or with `fault`. An account asks once for the first
/// open that failed and once when its inbox opens. After that it asks again at
/// most once in [`ACCOUNT_ASK_AGAIN`]: when there was no usable answer, or when
/// the node began to hand over only a part of the messages.
///
/// A node that is away, a removed device and a closed account are not asked
/// about: no answer would say more. The refusal of the queue for first messages
/// alone starts nothing here and says nothing about the account.
pub(super) fn watch<A: Account>(shared: &SharedState<A>, account: &A, fault: Option<StartFault>) {
    let after = match fault {
        None => Asked::AfterOpen,
        Some(StartFault::Refused | StartFault::RegistrationClosed | StartFault::Unclassified) => {
            Asked::AfterFault
        }
        Some(
            StartFault::NotOpen
            | StartFault::Unreachable
            | StartFault::DeviceRemoved
            | StartFault::Closed,
        ) => return,
    };
    {
        let mut state = shared.borrow_mut();
        let Some(session) = state.session.as_mut() else {
            return;
        };
        if session.asked_node >= after {
            return;
        }
        session.asked_node = after;
        if let Some(earlier) = session.asking.take() {
            earlier.abort();
        }
    }
    let (state, account) = (std::rc::Rc::clone(shared), account.clone());
    let task = tokio::task::spawn_local(async move { keep_asking(&state, &account).await });
    let mut state = shared.borrow_mut();
    if let Some(session) = state.session.as_mut() {
        session.asking = Some(task.abort_handle());
    }
    state.track(task);
}

/// Asks, and asks again as [`watch`] says, until the account is gone.
async fn keep_asking<A: Account>(shared: &SharedState<A>, account: &A) {
    let Some((node, partly)) = shared.borrow().session.as_ref().and_then(|session| {
        Some((
            session.own_node()?,
            std::rc::Rc::clone(&session.partly_began),
        ))
    }) else {
        return;
    };
    while !shared.borrow().ticks_over() {
        let asked = Instant::now();
        let answered = match says(shared, account, node.address().text()).await {
            NodeSays::Held => Some(OwnNodeSays::Held),
            NodeSays::NotHeld => Some(OwnNodeSays::NotHeld),
            NodeSays::NoAnswer => None,
        };
        if let Some(says) = answered {
            tell(shared, &node, says);
        }
        tokio::time::sleep_until(asked + ACCOUNT_ASK_AGAIN).await;
        while answered.is_some() {
            partly.notified().await;
            if now_partly(shared) {
                break;
            }
        }
    }
}

/// Whether the node hands over only a part of the messages now.
fn now_partly<A: Account>(shared: &SharedState<A>) -> bool {
    shared
        .borrow()
        .session
        .as_ref()
        .is_some_and(|session| session.link == Some(LinkState::Partly))
}

/// Keeps what the node of the session said, in memory only, and tells the UI,
/// with the node it is about.
fn tell<A: Account>(shared: &SharedState<A>, node: &SavedNode, says: OwnNodeSays) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.node_says = Some(says);
    }
    shared.borrow().emit(ChatEvent::AccountAtOwnNode {
        node: node.address().clone(),
        says,
    });
}

#[cfg(test)]
mod tests;
