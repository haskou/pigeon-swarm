// SPDX-License-Identifier: AGPL-3.0-only
//! The open of the chat runtime, in the order of the command-line client:
//!
//! 1. the re-check of the own device list starts, once (rule 34);
//! 2. the rotation rounds that are due run to their end, before the inbox:
//!    a round makes the new write key of the mailbox first (rule 35);
//! 3. the inbox opens, once; a retried open keeps the inbox it has;
//! 4. the person and the first page of the contact list are read;
//! 5. the inbox loop and the tick start, once.
//!
//! Steps 1 and 2 can be run again: a start that failed at step 3 is tried
//! again from the top by the UI.

use pigeon_sdk::{Handle, HandleError, NetworkId, NetworkNodes, NodeRoles, RecheckSettings};

use super::super::connector;
use super::calls::{base, roles_of};
use super::list::read_contacts;
use super::mapping::{findable, start_fault};
use super::session::SharedState;
use super::{inbox, tick};
use crate::port::chat::{AccountKey, ContactName, ListFault, Me, StartFault, StartReport};

/// The port call `start`.
pub(super) async fn start(shared: &SharedState) -> Result<StartReport, StartFault> {
    let (handle, node) = base(shared).ok_or(StartFault::NotOpen)?;
    let network = connector::public_network().ok_or(StartFault::Unclassified)?;
    let roles = roles_of(&node).ok_or(StartFault::Unclassified)?;
    recheck(shared, &handle, &network, &node).await?;
    // A round that fails leaves its state for the next tick; the open goes on.
    let _ = handle.run_due_rotations(&network, &roles).await;
    let rid = open_inbox(shared, &handle, &network, &roles).await?;
    let own = shared
        .borrow()
        .session
        .as_ref()
        .map(|session| session.own)
        .ok_or(StartFault::NotOpen)?;
    let me = me(&handle, &network, own).await?;
    let contacts = read_contacts(shared, &handle, None, 0)
        .await
        .map_err(start_fault_of_list)?;
    spawn_once(shared, &handle, &network, &roles, rid);
    // The answer itself says the link is up; the loop reports each change.
    Ok(StartReport { me, contacts })
}

/// Starts the re-check of the own device list, once per open account.
async fn recheck(
    shared: &SharedState,
    handle: &Handle,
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
    match handle
        .start_own_list_recheck(networks, RecheckSettings::default())
        .await
    {
        Ok(()) | Err(HandleError::RecheckRunning) => {}
        Err(error) => return Err(start_fault(&error)),
    }
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.recheck_started = true;
    }
    Ok(())
}

/// The inbox: the one this account opened already, or a new one.
async fn open_inbox(
    shared: &SharedState,
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
) -> Result<pigeon_sdk::ReceiverId, StartFault> {
    let held = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.rid);
    if let Some(rid) = held {
        return Ok(rid);
    }
    let rid = handle
        .publish_inbox(network, roles)
        .await
        .map_err(|error| start_fault(&error))?;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.rid = Some(rid);
    }
    Ok(rid)
}

/// The person who uses this device, whose account is `own`, from the store.
async fn me(handle: &Handle, network: &NetworkId, own: AccountKey) -> Result<Me, StartFault> {
    let profile = handle
        .own_profile()
        .await
        .map_err(|error| start_fault(&error))?;
    let status = handle
        .username_status(network)
        .await
        .map_err(|error| start_fault(&error))?;
    let name = profile
        .map(|own| own.profile().display_name().to_owned())
        .filter(|name| !name.is_empty())
        .map(ContactName::chosen);
    let (username, state) = status.map_or((None, None), |status| {
        (Some(status.name.as_str().to_owned()), Some(status.state))
    });
    Ok(Me {
        account: own,
        name,
        username,
        findable: findable(state),
    })
}

/// The start fault of a contact list that could not be read.
const fn start_fault_of_list(fault: ListFault) -> StartFault {
    match fault {
        ListFault::Closed => StartFault::Closed,
        ListFault::Changed | ListFault::Store | ListFault::Unclassified => StartFault::Unclassified,
    }
}

/// Starts the inbox loop and the tick, unless they run already.
fn spawn_once(
    shared: &SharedState,
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
    rid: pigeon_sdk::ReceiverId,
) {
    let gate = {
        let mut state = shared.borrow_mut();
        let Some(session) = state.session.as_mut() else {
            return;
        };
        if session.loop_running {
            return;
        }
        session.loop_running = true;
        std::rc::Rc::clone(&session.loop_gate)
    };
    let reading = inbox::Reading {
        shared: std::rc::Rc::clone(shared),
        handle: handle.clone(),
        network: network.clone(),
        roles: roles.clone(),
        rid,
        gate,
    };
    let loop_task = tokio::task::spawn_local(inbox::run(reading));
    let tick_task = tokio::task::spawn_local(tick::run(
        std::rc::Rc::clone(shared),
        handle.clone(),
        network.clone(),
        roles.clone(),
    ));
    let mut state = shared.borrow_mut();
    state.track(loop_task);
    state.track(tick_task);
}
