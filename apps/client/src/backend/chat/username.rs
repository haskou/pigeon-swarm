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
//! When a node refuses a withdrawal, the account library counts the name as
//! published again, with a renewal that is due at once. This module asks for a
//! withdrawal that expired once more ([`renew`]). After any other refusal of a
//! withdrawal, and when that second call is refused too, nothing that is held
//! says that the person withdrew the name: the renewal of the next day
//! publishes it again. Only the library can end that.
//!
//! A renewal that no node answered is kept, and a way to be found that its
//! next send loses is told as one that a renewal lost. That the kept step is a
//! renewal is remembered for this run only: after a restart the library does
//! not say it, and such a loss shows only as the state that is held.
//!
//! The mapping of the refusals of a name, of a publication and of a node names
//! every variant, so a new one does not compile until it has a fault.

use std::rc::Rc;
use std::time::{Duration, UNIX_EPOCH};

use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_sdk::error::{SdkError, TransportError};
use pigeon_sdk::handle::{
    HandleNameError, HandlePublishOutcome, HandleRefusedStep, PublicationRefusal, PublicationState,
    UsernameStatus,
};
use pigeon_sdk::profile::username::{UsernameError, UsernameOutcome};
use pigeon_sdk::{Handle, HandleError, NetworkId, NodeRoles};
use tokio::sync::Mutex;

use super::super::connector;
use super::super::mapping::{Reach, reach};
use super::account::Account;
use super::mapping::findable;
use super::session::{LastRenewal, RenewalMemory, SharedState};
use crate::port::chat::{ChatEvent, Findable};
use crate::port::username::{
    FullNameText, HeldNow, NodeFault, OwnName, Standing, TypedName, UsernameFault, UsernameWrite,
    Written,
};

/// The seconds of an hour.
const HOUR_S: u64 = 60 * 60;

/// The time now, in Unix seconds; 0 on a clock before 1970, where the account
/// library signs nothing.
fn now_s() -> u64 {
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

/// Why the node did not take one record, or `None` when it holds it.
const fn node_fault(outcome: HandlePublishOutcome) -> Option<NodeFault> {
    match outcome {
        HandlePublishOutcome::Stored { .. } | HandlePublishOutcome::AlreadyHeld { .. } => None,
        HandlePublishOutcome::Stale { .. } => Some(NodeFault::NewerHeld),
        HandlePublishOutcome::Refused(_) => Some(NodeFault::NotAccepted),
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

/// Why a username was not read or not changed, at the time `now_s`.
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

/// The username of the port for `status`, at the time `now_s`. `last`
/// is what the last renewal of this run came to.
fn own_name(status: &UsernameStatus, now_s: u64, last: LastRenewal) -> OwnName {
    OwnName {
        name: status.name.as_str().to_owned(),
        full: status
            .full_username
            .as_ref()
            .map(|full| FullNameText::new(full.to_string())),
        findable: findable(Some(status.state)),
        standing: standing(status.renewal_due_at, now_s, status.send_pending, last),
        rename_allowed: allowed(status.rename_available_at, now_s),
        kept: status.send_pending,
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
    Ok(status.map(|status| own_name(&status, now_s(), last)))
}

/// The publication state of the library for the choice of the person.
const fn state_of(findable: Findable) -> PublicationState {
    match findable {
        Findable::NotPublished => PublicationState::NotPublished,
        Findable::FullUsernameOnly => PublicationState::FullHandleOnly,
        Findable::ByName => PublicationState::FindableByName,
    }
}

/// The handle, the public network, and the roles of the node of the account.
fn base(shared: &SharedState) -> Result<(Handle, NetworkId, NodeRoles), UsernameFault> {
    let (handle, node) = super::calls::base(shared).ok_or(UsernameFault::Closed)?;
    let network = connector::public_network().ok_or(UsernameFault::Unclassified)?;
    let roles = super::calls::roles_of(&node).ok_or(UsernameFault::Unclassified)?;
    Ok((handle, network, roles))
}

/// What the renewals of this run left to remember.
fn memory<A: Account>(shared: &SharedState<A>) -> RenewalMemory {
    shared
        .borrow()
        .session
        .as_ref()
        .map_or(RenewalMemory::NONE, |session| session.renewals)
}

/// Remembers `renewals` in the place of what was.
fn remember<A: Account>(shared: &SharedState<A>, renewals: RenewalMemory) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.renewals = renewals;
    }
}

/// The port call `own_username`.
pub(super) async fn own_username(shared: &SharedState) -> Result<Option<OwnName>, UsernameFault> {
    let (handle, network, _) = base(shared)?;
    read(&handle, &network, memory(shared).last)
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
                outcome: Err(fault),
                held: HeldNow::NotRead,
            };
        }
    };
    let Some(turns) = turns(shared) else {
        return Written::CLOSED;
    };
    let _one_at_a_time = turns.lock().await;
    let known = memory(shared);
    let before = read(&handle, &network, known.last).await;
    let outcome = change(&handle, &network, &roles, write)
        .await
        .map(|_| ())
        .map_err(|error| username_fault(&error, now_s()));
    let last = if outcome.is_ok() {
        LastRenewal::KeysKept
    } else {
        known.last
    };
    let held = read(&handle, &network, last).await;
    let kept = match (before, &held) {
        (Ok(before), Ok(held)) => {
            let before = Moment {
                held: before,
                renewal_kept: known.kept,
                key_lost: false,
            };
            before.after(held.clone()).renewal_kept
        }
        (Err(_), _) | (_, Err(_)) => false,
    };
    remember(shared, RenewalMemory { last, kept });
    match held {
        Ok(held) => Written {
            outcome,
            held: HeldNow::Read(held),
        },
        Err(error) => Written {
            outcome: outcome.and(Err(username_fault(&error, now_s()))),
            held: HeldNow::NotRead,
        },
    }
}

/// The call of the library for `write`. A choice that the library holds already
/// signs nothing; when its renewal is due it is renewed instead, so publishing
/// the same name again puts it back on the node.
async fn change(
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
    write: &UsernameWrite,
) -> Result<UsernameOutcome, HandleError> {
    match write {
        UsernameWrite::Publish { typed, findable } => {
            let state = state_of(*findable);
            match handle
                .publish_username(network, roles, typed.text(), state)
                .await?
            {
                UsernameOutcome::Unchanged => handle.renew_username_if_due(network, roles).await,
                published => Ok(published),
            }
        }
        UsernameWrite::Rename(typed) => handle.rename_username(network, roles, typed.text()).await,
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
    /// The node refused a signed step because its time is over: the next call
    /// signs a new one.
    Expired,
    /// It did not finish: a later call tries again.
    NotFinished,
}

/// Whether the node refused one of its answers `refused` because the time of
/// the signed step is over. What any other refusal took away is read from what
/// is held before and after the call.
fn time_is_over(refused: impl IntoIterator<Item = HandlePublishOutcome>) -> bool {
    refused
        .into_iter()
        .any(|answer| answer == HandlePublishOutcome::Refused(HandleRefusedStep::Time))
}

/// What came of a call of the library that ended with `answer`.
fn came_to(answer: Result<UsernameOutcome, HandleError>) -> Renewal {
    match answer {
        Ok(UsernameOutcome::Unchanged) => Renewal::NotDue,
        Ok(_) => Renewal::Sent,
        Err(HandleError::Username(
            UsernameError::NodeRefused { refused, .. }
            | UsernameError::RenameIncomplete { refused, .. },
        )) if time_is_over(refused.iter().map(|answer| answer.outcome)) => Renewal::Expired,
        Err(_) => Renewal::NotFinished,
    }
}

/// Asks the library to renew the username when that is due.
pub(super) async fn renew_if_due(
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
) -> Renewal {
    came_to(handle.renew_username_if_due(network, roles).await)
}

/// Asks the library for `write` in the place of a renewal.
pub(super) async fn ask_again(
    handle: &Handle,
    network: &NetworkId,
    roles: &NodeRoles,
    write: &UsernameWrite,
) -> Renewal {
    came_to(change(handle, network, roles, write).await)
}

/// The two ways a username is found: by the full username, and by the name
/// alone.
const fn found_by(findable: Findable) -> [bool; 2] {
    match findable {
        Findable::NotPublished => [false, false],
        Findable::FullUsernameOnly => [true, false],
        Findable::ByName => [true, true],
    }
}

/// Who can find the person by the username `held`.
fn findable_of(held: Option<&OwnName>) -> Findable {
    held.map_or(Findable::NotPublished, |held| held.findable)
}

/// Whether `now` is found in a way that `before` is not.
fn found_wider(before: Option<&OwnName>, now: Option<&OwnName>) -> bool {
    let before = found_by(findable_of(before));
    let now = found_by(findable_of(now));
    now.into_iter()
        .zip(before)
        .any(|(now, before)| now && !before)
}

/// The change that asks again for what the person chose, when an expired step
/// left the username found in more ways than `before` it: the library puts
/// back what a refused withdrawal had taken away. `None` when nothing came
/// back.
fn undone(before: Option<&OwnName>, now: Option<&OwnName>) -> Option<UsernameWrite> {
    if !found_wider(before, now) {
        return None;
    }
    Some(match before {
        Some(before) if before.is_published() => UsernameWrite::Publish {
            typed: TypedName::new(before.name.clone()),
            findable: before.findable,
        },
        Some(_) | None => UsernameWrite::Withdraw,
    })
}

/// What this device holds between two calls of a renewal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Moment {
    /// The username that is held.
    held: Option<OwnName>,
    /// The step that is kept is known to be a renewal.
    renewal_kept: bool,
    /// A renewal lost a way in which the username is found.
    key_lost: bool,
}

impl Moment {
    /// The moment after a call that found `self` and left `held`.
    ///
    /// The library sends a kept step first. So a way that is gone is one that
    /// a renewal lost only when nothing was kept, or a renewal was: after any
    /// other kept step it can be the one of a first publication. In the same
    /// way a step that is kept now is a renewal when the name and who can find
    /// it are the ones of before.
    fn after(&self, held: Option<OwnName>) -> Self {
        let renews = self.renewal_kept || !self.held.as_ref().is_some_and(|held| held.kept);
        let same = matches!(
            (&self.held, &held),
            (Some(before), Some(now))
                if now.kept && now.name == before.name && now.findable == before.findable
        );
        let lost = renews && found_wider(held.as_ref(), self.held.as_ref());
        Self {
            renewal_kept: renews && same,
            key_lost: self.key_lost || lost,
            held,
        }
    }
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

/// One renewal of the username when it is due.
///
/// After a step that expired before a node took it, one more call is made at
/// once, and only one: what follows waits for the next period. It asks for the
/// renewal, unless the username is now found in more ways than before the
/// first call. Then a withdrawal expired, and the call asks for that
/// withdrawal. When what is held cannot be read, no second call is made.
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
    let Ok(held) = account.own_username(network).await else {
        return;
    };
    let before = Moment {
        held,
        renewal_kept: memory(shared).kept,
        key_lost: false,
    };
    let mut answer = account.renew_username(network, roles).await;
    if answer == Renewal::NotDue {
        return;
    }
    let mut now = match account.own_username(network).await {
        Ok(held) => Some(before.after(held)),
        Err(_) => None,
    };
    if answer == Renewal::Expired
        && let Some(found) = &now
    {
        let undone = undone(before.held.as_ref(), found.held.as_ref());
        answer = match &undone {
            Some(write) => account.ask_again(network, roles, write).await,
            None => account.renew_username(network, roles).await,
        };
        now = match account.own_username(network).await {
            Ok(held) if undone.is_none() => Some(found.after(held)),
            // The step is the change of the person, and what it takes away is
            // no loss.
            Ok(_) | Err(_) => Some(Moment {
                renewal_kept: false,
                ..found.clone()
            }),
        };
    }
    let last = if now.as_ref().is_some_and(|now| now.key_lost) {
        LastRenewal::KeyLost
    } else if answer == Renewal::Sent {
        LastRenewal::KeysKept
    } else {
        memory(shared).last
    };
    let kept = now.is_some_and(|now| now.renewal_kept);
    remember(shared, RenewalMemory { last, kept });
    shared.borrow().emit(ChatEvent::UsernameChanged);
}

#[cfg(test)]
mod tests;
