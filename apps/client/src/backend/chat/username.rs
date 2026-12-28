// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port about the own username, and its renewal.
//!
//! The account library decides everything about a username: what is a name,
//! which second part it has, what is signed and when it can change. This
//! module hands it the text as typed and turns its answers into the types of
//! the port. The status is read after every change, a refused one too, since
//! a refused change can have changed what is held.
//!
//! One change or one renewal runs at a time, so the username a renewal finds
//! before and after its call differs by that call alone.
//!
//! What becomes of a step that a node refused or did not answer is a rule of
//! the library: a name that the person withdrew is never published again, and a
//! withdrawal stays kept until it is settled. This module only asks for the
//! renewal once a day, and tells a way to be found that a renewal lost.
//!
//! The mapping of the refusals of a name, of a publication and of a node names
//! every variant, so a new one does not compile until it has a fault. It is the
//! only one: the first run, which publishes the first username on the thread of
//! its worker, takes [`change_refused`] from here.

use std::rc::Rc;
use std::time::{Duration, UNIX_EPOCH};

use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_sdk::error::{SdkError, TransportError};
use pigeon_sdk::handle::{
    HandleNameError, HandlePublishOutcome, HandleRefusedStep, PublicationRefusal, UsernameStatus,
};
use pigeon_sdk::profile::username::{UsernameError, UsernameOutcome};
use pigeon_sdk::{Handle, HandleError, NetworkId, NodeRoles};
use tokio::sync::Mutex;

use super::super::connector;
use super::super::mapping::{Reach, publication_state, reach};
use super::account::Account;
use super::mapping::findable;
use super::session::{LastRenewal, SharedState};
use crate::port::chat::{ChatEvent, Findable};
use crate::port::username::{
    FullNameText, HeldNow, KeptStep, NameCheck, NameRefused, NodeFault, OwnName, Standing,
    TypedName, UsernameFault, UsernameWrite, Written,
};

/// The seconds of an hour.
const HOUR_S: u64 = 60 * 60;

/// The time now, in Unix seconds; 0 on a clock before 1970, where the account
/// library signs nothing.
pub(in crate::backend) fn now_s() -> u64 {
    SystemClock
        .now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// The hours from `now_s` to `from_s`, rounded up, and at least one: a wait
/// that is over is refused no more.
const fn hours_until(from_s: u64, now_s: u64) -> u64 {
    let hours = from_s.saturating_sub(now_s).div_ceil(HOUR_S);
    if hours == 0 { 1 } else { hours }
}

/// The rule of a username that a typed name breaks.
const fn name_fault(error: HandleNameError) -> UsernameFault {
    match error {
        HandleNameError::TooShort => UsernameFault::TooShort,
        HandleNameError::TooLong => UsernameFault::TooLong,
        HandleNameError::EmailShape => UsernameFault::Email,
        HandleNameError::InvalidCharacter => UsernameFault::Character,
        HandleNameError::MustStartWithLetter => UsernameFault::FirstLetter,
        HandleNameError::EndsWithSeparator => UsernameFault::EndsWithSeparator,
        HandleNameError::ConsecutiveSeparators => UsernameFault::TwoSeparators,
        HandleNameError::PhoneShape => UsernameFault::Phone,
        HandleNameError::Reserved => UsernameFault::Reserved,
    }
}

/// Why the account library signed nothing, at the time `now_s`.
const fn refusal_fault(refusal: PublicationRefusal, now_s: u64) -> UsernameFault {
    match refusal {
        PublicationRefusal::ReservedName => UsernameFault::Reserved,
        PublicationRefusal::RenameTooSoon { available_at } => UsernameFault::TooSoon {
            hours: hours_until(available_at, now_s),
        },
    }
}

/// Why the node refused a record at its check `step`. Only the time is told as a
/// fault of the clock.
const fn step_fault(step: HandleRefusedStep) -> NodeFault {
    match step {
        HandleRefusedStep::Time => NodeFault::TimeRefused,
        HandleRefusedStep::NotAdmitted => NodeFault::NotAdmitted,
        HandleRefusedStep::Name => NodeFault::NameKept,
        HandleRefusedStep::Encoding
        | HandleRefusedStep::Network
        | HandleRefusedStep::Keys
        | HandleRefusedStep::Account
        | HandleRefusedStep::IndexKey
        | HandleRefusedStep::Signature => NodeFault::NotAccepted,
    }
}

/// Why the node did not take one record, or `None` when it holds it.
const fn node_fault(outcome: HandlePublishOutcome) -> Option<NodeFault> {
    match outcome {
        HandlePublishOutcome::Stored { .. } | HandlePublishOutcome::AlreadyHeld { .. } => None,
        HandlePublishOutcome::Stale { .. } => Some(NodeFault::NewerHeld),
        HandlePublishOutcome::Refused(step) => Some(step_fault(step)),
        HandlePublishOutcome::AccountCapReached => Some(NodeFault::AccountCap),
        HandlePublishOutcome::IdentityLimitReached => Some(NodeFault::NodeLimit),
        HandlePublishOutcome::ShareFull => Some(NodeFault::NetworkFull),
        HandlePublishOutcome::KeyFull => Some(NodeFault::KeyFull),
    }
}

/// The one fault of the answers of a node: the first in the order of
/// [`NodeFault`], told as `told` says. A list with no refusal in it is not
/// understood.
fn first_fault(
    outcomes: impl IntoIterator<Item = HandlePublishOutcome>,
    told: fn(NodeFault) -> UsernameFault,
) -> UsernameFault {
    outcomes
        .into_iter()
        .filter_map(node_fault)
        .min()
        .map_or(UsernameFault::Unclassified, told)
}

/// Why the request to the node did not complete.
const fn transport_fault(error: &TransportError) -> UsernameFault {
    match reach(error) {
        Reach::Unreachable => UsernameFault::Unreachable,
        Reach::Refused | Reach::AddressRefused => UsernameFault::Unclassified,
    }
}

/// Why a change of the username did not finish, at the time `now_s`. Only here is
/// a library that was busy told as one: it did not take the change, so nothing
/// was changed. A busy read says nothing of a change that was made before it.
fn change_fault(error: &HandleError, now_s: u64) -> UsernameFault {
    match error {
        HandleError::Busy => UsernameFault::Busy,
        other => username_fault(other, now_s),
    }
}

/// [`change_fault`], with the name of the step that the node refused. No answer
/// of a node is in that name: it is the one just typed, or the one of the own
/// signed record.
pub(in crate::backend) fn change_refused(
    error: &HandleError,
    now_s: u64,
) -> NameRefused<UsernameFault> {
    let name = match error {
        HandleError::Username(UsernameError::NodeRefused { name, .. }) => {
            Some(TypedName::new(name.as_str().to_owned()))
        }
        _ => None,
    };
    NameRefused {
        fault: change_fault(error, now_s),
        name,
    }
}

/// Why a username was not read, or not changed by a library that was not busy,
/// at the time `now_s`.
fn username_fault(error: &HandleError, now_s: u64) -> UsernameFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => UsernameFault::Closed,
        HandleError::UsernameName(refused) => name_fault(*refused),
        HandleError::NoUsername => UsernameFault::NoUsername,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => UsernameFault::DeviceRemoved,
        HandleError::Sdk(SdkError::Store(_)) | HandleError::Username(UsernameError::Store(_)) => {
            UsernameFault::Store
        }
        HandleError::Sdk(SdkError::Transport(transport))
        | HandleError::Username(UsernameError::Transport(transport)) => transport_fault(transport),
        HandleError::Username(UsernameError::Refused(refusal)) => refusal_fault(*refusal, now_s),
        HandleError::Username(UsernameError::NodeRefused { refused, .. }) => first_fault(
            refused.iter().map(|answer| answer.outcome),
            UsernameFault::Node,
        ),
        HandleError::Username(UsernameError::RenameIncomplete { refused, .. }) => first_fault(
            refused.iter().map(|answer| answer.outcome),
            UsernameFault::RenameStopped,
        ),
        _ => UsernameFault::Unclassified,
    }
}

/// How far the node confirmed the username. `due_at` is the time its renewal
/// is due, `pending` whether a signed change waits, and `last` what the last renewal
/// of this run came to. A renewal that is due is tried again by
/// itself, so it comes before a key that is lost.
fn standing(due_at: Option<u64>, now_s: u64, pending: bool, last: LastRenewal) -> Standing {
    if due_at.is_some_and(|due| due <= now_s) {
        Standing::Renewing
    } else if pending {
        Standing::Waiting
    } else if last == LastRenewal::KeyLost {
        Standing::RenewalRefused
    } else {
        Standing::Confirmed
    }
}

/// Whether another username can be published at `now_s`, when the library
/// allows it from `from_s`.
fn allowed(from_s: Option<u64>, now_s: u64) -> bool {
    from_s.is_none_or(|from| from <= now_s)
}

/// The step that is kept: none when nothing is `pending`, else a renewal or a
/// change.
const fn kept_step(pending: bool, renewal: bool) -> Option<KeptStep> {
    match (pending, renewal) {
        (false, _) => None,
        (true, true) => Some(KeptStep::Renewal),
        (true, false) => Some(KeptStep::Change),
    }
}

/// The username of the port for `status`, at the time `now_s`. `last`
/// is what the last renewal of this run came to.
fn own_name(status: UsernameStatus, now_s: u64, last: LastRenewal) -> OwnName {
    OwnName {
        name: status.name.as_str().to_owned(),
        full: status
            .full_username
            .as_ref()
            .map(|full| FullNameText::new(full.to_string())),
        findable: findable(Some(status.state)),
        standing: standing(status.renewal_due_at, now_s, status.send_pending, last),
        rename_allowed: allowed(status.rename_available_at, now_s),
        kept: kept_step(status.send_pending, status.pending_renewal),
        check: NameCheck::new(move |typed| status.names(typed)),
    }
}

/// The username the store holds. `last` is what the last renewal of this run came
/// to.
pub(super) async fn read(
    handle: &Handle,
    network: &NetworkId,
    last: LastRenewal,
) -> Result<Option<OwnName>, HandleError> {
    let status = handle.username_status(network).await?;
    Ok(status.map(|status| own_name(status, now_s(), last)))
}

/// The username the store holds after the first run published it, or `None`
/// where there is none or the store did not answer: the name is published then
/// all the same.
pub(in crate::backend) async fn held_after_the_first(
    handle: &Handle,
    network: &NetworkId,
) -> Option<OwnName> {
    read(handle, network, LastRenewal::KeysKept)
        .await
        .ok()
        .flatten()
}

/// The handle, the public network, and the roles of the node of the account.
fn base(shared: &SharedState) -> Result<(Handle, NetworkId, NodeRoles), UsernameFault> {
    let (handle, node) = super::calls::base(shared).ok_or(UsernameFault::Closed)?;
    let network = connector::public_network().ok_or(UsernameFault::Unclassified)?;
    let roles = super::calls::roles_of(&node).ok_or(UsernameFault::Unclassified)?;
    Ok((handle, network, roles))
}

/// What the last renewal of this run came to.
fn last_renewal<A: Account>(shared: &SharedState<A>) -> LastRenewal {
    shared
        .borrow()
        .session
        .as_ref()
        .map_or(LastRenewal::KeysKept, |session| session.last_renewal)
}

/// Remembers that the last renewal came to `last`.
fn remember<A: Account>(shared: &SharedState<A>, last: LastRenewal) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.last_renewal = last;
    }
}

/// The port call `own_username`.
pub(super) async fn own_username(shared: &SharedState) -> Result<Option<OwnName>, UsernameFault> {
    let (handle, network, _) = base(shared)?;
    read(&handle, &network, last_renewal(shared))
        .await
        .map_err(|error| username_fault(&error, now_s()))
}

/// The port call `write_username`. What is held is read after the change, a
/// refused one too. A change that finished ends the notice of a renewal that
/// lost a key; one whose result cannot be read back is not reported as done.
pub(super) async fn write_username(shared: &SharedState, write: &UsernameWrite) -> Written {
    let (handle, network, roles) = match base(shared) {
        Ok(base) => base,
        Err(fault) => {
            return Written {
                outcome: Err(fault.into()),
                held: HeldNow::NotRead,
            };
        }
    };
    write_on(shared, &handle, &network, &roles, write).await
}

/// [`write_username`] on the account `account`.
pub(super) async fn write_on<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    network: &NetworkId,
    roles: &NodeRoles,
    write: &UsernameWrite,
) -> Written {
    let Some(turns) = turns(shared) else {
        return Written::CLOSED;
    };
    let _one_at_a_time = turns.lock().await;
    let outcome = account
        .change_username(network, roles, write)
        .await
        .map_err(|error| change_refused(&error, now_s()));
    if outcome.is_ok() {
        remember(shared, LastRenewal::KeysKept);
    }
    match account.own_username(network, last_renewal(shared)).await {
        Ok(held) => Written {
            outcome,
            held: HeldNow::Read(held),
        },
        Err(error) => Written {
            outcome: outcome.and(Err(username_fault(&error, now_s()).into())),
            held: HeldNow::NotRead,
        },
    }
}

/// The call of the library for `write`. A choice that the library holds already
/// signs nothing; when its renewal is due it is renewed instead, so publishing
/// the same name again puts it back on the node. A library that is busy at either
/// call changed nothing: the renewal is asked for only when the first call found
/// nothing to change.
pub(super) async fn change(
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
    write: &UsernameWrite,
) -> Result<UsernameOutcome, HandleError> {
    match write {
        UsernameWrite::Publish { typed, findable } => {
            let state = publication_state(*findable);
            match handle
                .publish_username(network, roles, typed.text(), state)
                .await?
            {
                UsernameOutcome::Unchanged => handle.renew_username_if_due(network, roles).await,
                published => Ok(published),
            }
        }
        UsernameWrite::Withdraw => handle.withdraw_username(network, roles).await,
    }
}

/// What came of one call that sends the username of this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Renewal {
    /// There was nothing to send.
    NotDue,
    /// The node took what was sent.
    Sent,
    /// It did not finish: a later call tries again.
    NotFinished,
}

/// Asks the library to renew the username when that is due.
pub(super) async fn renew_if_due(
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
) -> Renewal {
    match handle.renew_username_if_due(network, roles).await {
        Ok(UsernameOutcome::Unchanged) => Renewal::NotDue,
        Ok(_) => Renewal::Sent,
        Err(_) => Renewal::NotFinished,
    }
}

/// The two ways the username `held` is found: by the full username, and by the
/// name alone.
fn found_by(held: &OwnName) -> [bool; 2] {
    [held.full.is_some(), held.findable == Findable::ByName]
}

/// Whether a renewal that found `before` and left `now` lost a way in which the
/// username is found. The library sends a kept step first, so a way that is
/// gone after a kept change is one that this change took away.
fn lost_a_way(before: Option<&OwnName>, now: Option<&OwnName>) -> bool {
    let Some(before) = before.filter(|before| before.kept != Some(KeptStep::Change)) else {
        return false;
    };
    let now = now.map_or([false; 2], found_by);
    found_by(before)
        .into_iter()
        .zip(now)
        .any(|(before, now)| before && !now)
}

/// The lock that a change and a renewal of the username hold while they run.
/// `None` when no account is held.
fn turns<A: Account>(shared: &SharedState<A>) -> Option<Rc<Mutex<()>>> {
    shared
        .borrow()
        .session
        .as_ref()
        .map(|session| Rc::clone(&session.username_turns))
}

/// One renewal of the username when it is due. What did not finish waits for the
/// next period.
///
/// What came of it only changes what is shown: the UI is told to read the
/// username again, and only when there was something to send.
pub(super) async fn renew<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    network: &NetworkId,
    roles: &NodeRoles,
) {
    let Some(turns) = turns(shared) else {
        return;
    };
    let _one_at_a_time = turns.lock().await;
    // Only the ways to be found are read here, and `last` changes none.
    let kept = LastRenewal::KeysKept;
    let Ok(before) = account.own_username(network, kept).await else {
        return;
    };
    let answer = account.renew_username(network, roles).await;
    if answer == Renewal::NotDue {
        return;
    }
    let now = account.own_username(network, kept).await;
    if now.is_ok_and(|now| lost_a_way(before.as_ref(), now.as_ref())) {
        remember(shared, LastRenewal::KeyLost);
    } else if answer == Renewal::Sent {
        remember(shared, LastRenewal::KeysKept);
    }
    shared.borrow().emit(ChatEvent::UsernameChanged);
}

#[cfg(test)]
mod tests;
