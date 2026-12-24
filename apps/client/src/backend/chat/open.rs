// SPDX-License-Identifier: AGPL-3.0-only
//! The open of the chat runtime, in the order of the command-line client:
//!
//! 1. the re-check of the own device list starts, once (rule 34);
//! 2. the own node is asked whether it answers, so a node that is away holds up
//!    no other call of the library; one that goes away between the question and
//!    step 4 still does;
//! 3. the rotation rounds that are due run to their end, before the inbox:
//!    a round makes the new write key of the mailbox first (rule 35);
//! 4. the inbox opens, once; a retried open keeps the inbox it has;
//! 5. the person and the first pages of the contact list and of the chats are
//!    read;
//! 6. the inbox loop, the two ticks and the daily renewal of the own username
//!    start, once.
//!
//! Steps 1 to 4 can be run again: a start that found no node is tried again
//! from the top by itself (`reopen`), and by the UI at any time.

use std::time::Duration;

use pigeon_sdk::{
    Handle, HandleError, NetworkId, NetworkNodes, NodeRoles, ReceiverId, lowercase_hex,
};

use super::super::connector;
use super::account::Account;
use super::calls::{base, roles_of};
use super::chats::read_chats;
use super::list::read_contacts;
use super::mapping::start_fault;
use super::own_node::NotItself;
use super::reopen::{Place, press};
use super::retry::Outbox;
use super::session::{LastRenewal, SharedState, key_of};
use super::timing::RENEWAL_CHECK;
use super::{inbox, own_node, tick, username};
use crate::port::chat::{
    AccountHex, AccountKey, LinkState, ListFault, Me, NodeAnswer, StartFault, StartReport,
    drawn_name,
};
use crate::port::username::OwnName;

/// The port call `start`.
pub(super) async fn start(shared: &SharedState) -> Result<StartReport, StartFault> {
    let (handle, node) = base(shared).ok_or(StartFault::NotOpen)?;
    let Some(place) = place_of(node) else {
        let fault = StartFault::Unclassified;
        shared.borrow_mut().open_came_to(Some(fault));
        return Err(fault);
    };
    let (state, account, at) = (std::rc::Rc::clone(shared), handle.clone(), place.clone());
    let opened = move |rid| go_on(&state, &account, &at, rid);
    let start = start_at(shared, &handle, &place);
    press(shared, &handle, place.clone(), opened, start).await
}

/// Where the account of the node `node` opens.
fn place_of(node: String) -> Option<Place> {
    Some(Place {
        network: connector::public_network()?,
        roles: roles_of(&node)?,
        node,
    })
}

/// The start of the account `handle` at `place`. A device that was removed from
/// the account does not start, also when the open itself found the removal.
pub(super) async fn start_at(
    shared: &SharedState,
    handle: &Handle,
    place: &Place,
) -> Result<StartReport, StartFault> {
    let rid = begin(shared, handle, place).await?;
    let own = shared
        .borrow()
        .session
        .as_ref()
        .map(|session| key_of(&session.own))
        .ok_or(StartFault::NotOpen)?;
    let me = me(handle, &place.network, own).await?;
    let contacts = read_contacts(shared, handle, None, 0)
        .await
        .map_err(start_fault_of_list)?;
    let chats = read_chats(shared, handle, None, 0).await.map(Box::new);
    go_on(shared, handle, place, rid);
    // The answer itself says the link is up; the loop reports each change.
    Ok(StartReport {
        me,
        contacts,
        chats,
    })
}

/// Step 6, once: `rid` is the inbox that opened.
fn go_on(shared: &SharedState, handle: &Handle, place: &Place, rid: ReceiverId) {
    let Place { network, roles, .. } = place;
    if spawn_once(shared, handle, network, roles, rid, tick::PERIOD) {
        spawn_retries(shared, handle);
        spawn_renewals(shared, handle, network, roles, RENEWAL_CHECK);
    }
}

/// Steps 1 to 4: the re-check, the question to the node, the due rotation
/// rounds and the inbox. Gives the inbox.
pub(super) async fn begin<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    place: &Place,
) -> Result<A::Inbox, StartFault> {
    let Place {
        network,
        roles,
        node,
    } = place;
    recheck(shared, account, network, node).await?;
    if let Err(why) = account.node_answers(node).await {
        if why == NotItself::Another {
            own_node::tell(shared, NodeAnswer::Another);
        }
        return Err(why.fault());
    }
    let opening = shared
        .borrow()
        .session
        .as_ref()
        .map(|session| std::rc::Rc::clone(&session.opening))
        .ok_or(StartFault::NotOpen)?;
    let _one_at_a_time = opening.lock().await;
    // A round that fails leaves its state for the next tick; the open goes on.
    let _ = account.run_due_rotations(network, roles).await;
    open_inbox(shared, account, network, roles).await
}

/// Starts the re-check of the own device list, once per open account.
async fn recheck<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    network: &NetworkId,
    node: &str,
) -> Result<(), StartFault> {
    if shared
        .borrow()
        .session
        .as_ref()
        .is_some_and(|session| session.recheck_started)
    {
        return Ok(());
    }
    let networks = vec![NetworkNodes::new(network.clone(), vec![node.to_owned()])];
    let settings = shared.borrow().library.recheck;
    match account.start_own_list_recheck(networks, settings).await {
        Ok(()) | Err(HandleError::RecheckRunning) => {}
        Err(error) => return Err(start_fault(&error)),
    }
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.recheck_started = true;
    }
    Ok(())
}

/// The inbox: the one this account opened already, or a new one. A new one
/// tells the UI which node answered.
async fn open_inbox<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    network: &NetworkId,
    roles: &NodeRoles,
) -> Result<A::Inbox, StartFault> {
    let held = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.rid);
    if let Some(rid) = held {
        return Ok(rid);
    }
    let rid = match account.publish_inbox(network, roles).await {
        Ok(rid) => rid,
        Err(error) => {
            if own_node::another_answered(&error) {
                own_node::tell(shared, NodeAnswer::Another);
            }
            return Err(start_fault(&error));
        }
    };
    own_node::tell(shared, NodeAnswer::Itself);
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.rid = Some(rid);
    }
    Ok(rid)
}

/// The person who uses this device, whose account is `own`, from the store. The
/// library gives a removed device no username, and that ends the start: without
/// it the app would say that nothing is published while a node may hold the name.
async fn me(handle: &Handle, network: &NetworkId, own: AccountKey) -> Result<Me, StartFault> {
    let username = username::read(handle, network, LastRenewal::KeysKept)
        .await
        .map_err(|error| start_fault(&error))?;
    person(handle, own, username).await
}

/// The person whose account is `own`, from the store, shown with `username`.
pub(super) async fn person(
    handle: &Handle,
    own: AccountKey,
    username: Option<OwnName>,
) -> Result<Me, StartFault> {
    let profile = handle
        .own_profile()
        .await
        .map_err(|error| start_fault(&error))?;
    let name = profile.and_then(|own| drawn_name(own.profile().display_name()));
    Ok(Me {
        account: own,
        hex: AccountHex::new(lowercase_hex(own.bytes())),
        name,
        username,
    })
}

/// The start fault of a contact list that could not be read.
const fn start_fault_of_list(fault: ListFault) -> StartFault {
    match fault {
        ListFault::Closed => StartFault::Closed,
        ListFault::Changed | ListFault::Store | ListFault::Unclassified => StartFault::Unclassified,
    }
}

/// Starts the inbox loop and the rotation tick of `period`, unless they run
/// already. `false` when they did.
pub(super) fn spawn_once<A: Outbox>(
    shared: &SharedState<A>,
    account: &A,
    network: &NetworkId,
    roles: &NodeRoles,
    rid: A::Inbox,
    period: Duration,
) -> bool {
    let gate = {
        let mut state = shared.borrow_mut();
        let Some(session) = state.session.as_mut() else {
            return false;
        };
        if session.loop_running {
            return false;
        }
        session.loop_running = true;
        // The answer of the open tells the UI the same.
        session.link_is(LinkState::Connected);
        std::rc::Rc::clone(&session.loop_gate)
    };
    let reading = inbox::Reading {
        shared: std::rc::Rc::clone(shared),
        account: account.clone(),
        rid,
        gate,
    };
    let loop_task = tokio::task::spawn_local(inbox::run(reading));
    let rotation_task = tokio::task::spawn_local(tick::rotations(
        std::rc::Rc::clone(shared),
        account.clone(),
        network.clone(),
        roles.clone(),
        period,
    ));
    let mut state = shared.borrow_mut();
    state.track(loop_task);
    state.track(rotation_task);
    true
}

/// Starts the renewal of the own username, at once and then every `period`.
pub(super) fn spawn_renewals<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    network: &NetworkId,
    roles: &NodeRoles,
    period: Duration,
) {
    let task = tokio::task::spawn_local(tick::renewals(
        std::rc::Rc::clone(shared),
        account.clone(),
        network.clone(),
        roles.clone(),
        period,
    ));
    shared.borrow_mut().track(task);
}

/// Starts the tick of the retries.
fn spawn_retries(shared: &SharedState, handle: &Handle) {
    let task = tokio::task::spawn_local(tick::retries(std::rc::Rc::clone(shared), handle.clone()));
    shared.borrow_mut().track(task);
}
