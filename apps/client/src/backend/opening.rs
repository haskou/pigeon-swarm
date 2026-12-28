// SPDX-License-Identifier: AGPL-3.0-only
//! The one place of the client that opens a profile and starts a session.
//!
//! An account that no node confirmed never opens as a normal account
//! (`docs/security/desktop-client.md`, rule 23a). The account library holds
//! the rule in its types: it reads the state of the first publication at every
//! open and after every send, and only a [`ConfirmedProfile`] starts a
//! session. This module translates its answers and decides nothing. Every
//! other call of the library that opens a profile or starts a session is
//! banned in `clippy.toml`.
//!
//! An open runs on the thread of the worker, and a confirmed profile moves
//! once, into the owner thread of its session. A profile holds the lock of the
//! folder until it, its session or its send is dropped.

use std::path::Path;

use pigeon_platform::clock::Clock;
use pigeon_sdk::{
    AccountId, ConfirmedProfile, Handle, OpenedAccount, ProfileError, ResendOutcome,
    UnfinishedProfile, UnfinishedState, linking_code::CheckCode,
    new_device_draft::ProfileEnvironment, port::DirectoryConnector, profile::TryAnyway,
};
use tokio::runtime::Runtime;

use super::chat::reserved::{Own, Reserved};
use super::connector::{self, Connector};
use super::mapping;
use super::sdk_first_run::node::stored_node;
use crate::port::first_run::{
    AccountNumber, OpenStop, SendAgainFault, SessionFault, Tier, Unfinished, UnlockFault,
};
use crate::secret::SecretText;

/// What an open found in the folder.
pub(super) enum Found {
    /// A node confirmed the account: [`start`] takes it.
    Confirmed(ConfirmedProfile),
    /// No node confirmed the account, or nothing was ever signed for it.
    Unfinished {
        /// The account, held with the lock of the folder. It starts no
        /// session.
        profile: UnfinishedProfile,
        /// What the screen shows of it.
        state: Unfinished,
        /// The protection the account names.
        tier: Tier,
    },
}

/// Why nothing was opened. The lock of the folder is free.
pub(super) enum NotOpened {
    /// The account library refused, or could not read the state.
    Refused(ProfileError),
    /// The kept records name a node address this client cannot show.
    NodeNotReadable,
    /// The restore of an account that stopped half way, and the call that goes
    /// on with it.
    RestoreStopped(NextCall),
}

/// The call of the account library that goes on with a restore that stopped, as
/// the open of its profile told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NextCall {
    /// No node is known to list this device: `finish`.
    Finish,
    /// The device is listed, and its keys are not known to be published:
    /// `resume`.
    Resume,
}

impl NotOpened {
    /// What an unlock says about it.
    pub(super) const fn unlock_fault(&self) -> UnlockFault {
        match self {
            Self::Refused(error) => mapping::unlock_fault(error),
            Self::NodeNotReadable => UnlockFault::Stopped(OpenStop::NodeAddress),
            Self::RestoreStopped(_) => UnlockFault::Unclassified,
        }
    }

    /// What the last step of a creation says about it.
    pub(super) const fn session_fault(&self) -> SessionFault {
        match self {
            Self::Refused(error) => mapping::session_fault(error),
            Self::NodeNotReadable | Self::RestoreStopped(_) => SessionFault::Unclassified,
        }
    }

    /// The one-use choice of "Try anyway", which only a refusal for memory
    /// gives.
    pub(super) fn try_anyway(self) -> Option<TryAnyway> {
        match self {
            Self::Refused(error) => error.try_anyway(),
            Self::NodeNotReadable | Self::RestoreStopped(_) => None,
        }
    }
}

/// Opens the profile at `database`. Every error of the open or of the read of
/// its state opens nothing.
pub(super) fn open(
    database: &Path,
    password: &SecretText,
    environment: &ProfileEnvironment,
    try_anyway: Option<TryAnyway>,
) -> Result<Found, NotOpened> {
    let opened = OpenedAccount::open_in(database, password.as_bytes(), environment, try_anyway)
        .map_err(|error| match error {
            ProfileError::ListingUnconfirmed => NotOpened::RestoreStopped(NextCall::Finish),
            other => NotOpened::Refused(other),
        })?;
    match opened {
        OpenedAccount::Confirmed(profile) => Ok(Found::Confirmed(profile)),
        OpenedAccount::Unfinished(profile) => {
            let state = unfinished(profile.state()).ok_or(NotOpened::NodeNotReadable)?;
            let tier = mapping::tier(profile.protection().level());
            Ok(Found::Unfinished {
                profile,
                state,
                tier,
            })
        }
        OpenedAccount::RestoreKeysNotPublished => Err(NotOpened::RestoreStopped(NextCall::Resume)),
    }
}

/// What the screen shows of an account in `state`; `None` for a node address
/// this client cannot show.
fn unfinished(state: &UnfinishedState) -> Option<Unfinished> {
    match state {
        UnfinishedState::NotSigned => Some(Unfinished::NeverSigned),
        UnfinishedState::Unconfirmed { node_address } => stored_node(node_address)
            .ok()
            .map(|node| Unfinished::NotConfirmed { node }),
    }
}

/// An account with a session, and what the app shows of it.
pub(super) struct Started {
    /// The session. It holds the lock of the folder.
    pub handle: Handle,
    /// The account number, as the library writes it.
    pub number: AccountNumber,
    /// The account.
    pub own: Own,
    /// The protection the account names.
    pub tier: Tier,
}

/// The session did not start. The profile is closed: only the password opens
/// it again.
pub(super) struct NotStarted;

/// Starts the session of a confirmed account. An account whose number cannot
/// be read starts none: no number is made up. Neither does a client whose list of
/// reserved names is not valid.
pub(super) fn start(
    runtime: &Runtime,
    connector: &Connector,
    profile: ConfirmedProfile,
) -> Result<Started, NotStarted> {
    let (number, id) = account_read(&profile).ok_or(NotStarted)?;
    let reserved = Reserved::standard().map_err(|_| NotStarted)?;
    let tier = tier_of(&profile);
    // The open is over, so no failure here is one the person can act on.
    let Ok(handle) = runtime.block_on(Handle::spawn_confirmed(
        reserved.limits(),
        connector::clock(),
        connector.clone(),
        profile,
    )) else {
        return Err(NotStarted);
    };
    Ok(Started {
        handle,
        number,
        own: Own { id, reserved },
        tier,
    })
}

/// What a send of the kept first records left.
pub(super) enum Sent {
    /// The node confirmed them: [`start`] takes the account.
    Confirmed {
        /// The account.
        profile: ConfirmedProfile,
        /// The protection the account names.
        tier: Tier,
    },
    /// The account is as it was, still held.
    Unfinished {
        /// The account.
        profile: UnfinishedProfile,
        /// Why it is not confirmed.
        fault: SendAgainFault,
    },
}

/// Sends the kept first records of `profile` to the node at `node`. The
/// library signs nothing and refuses every node but the one they are signed
/// for.
pub(super) async fn send_again<D: DirectoryConnector>(
    directories: &D,
    clock: &dyn Clock,
    profile: UnfinishedProfile,
    node: &str,
) -> Sent {
    match profile.resend(directories, node, clock).await {
        ResendOutcome::Confirmed(profile) => Sent::Confirmed {
            tier: tier_of(&profile),
            profile,
        },
        ResendOutcome::StillUnfinished { profile, error } => Sent::Unfinished {
            fault: mapping::send_again_fault(profile.state(), &error),
            profile,
        },
    }
}

/// The protection `profile` names.
fn tier_of(profile: &ConfirmedProfile) -> Tier {
    mapping::tier(profile.protection().level())
}

/// The account number of `profile`, as the library writes it, and its account,
/// or `None` when the profile cannot give its account.
fn account_read(profile: &ConfirmedProfile) -> Option<(AccountNumber, AccountId)> {
    let account = profile.device_account().ok()?;
    let id = account.account_id().ok()?;
    Some((AccountNumber::new(CheckCode::of(&id).to_display_text()), id))
}

/// The account of `profile`, or `None` when the profile cannot give it.
pub(super) fn account_of(profile: &ConfirmedProfile) -> Option<AccountId> {
    account_read(profile).map(|(_, own)| own)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_this_client_cannot_show_opens_nothing_and_offers_no_other_try() {
        let address = UnlockFault::Stopped(OpenStop::NodeAddress);
        for (refused, fault) in [
            (NotOpened::NodeNotReadable, address),
            (
                NotOpened::RestoreStopped(NextCall::Finish),
                UnlockFault::Unclassified,
            ),
            (
                NotOpened::RestoreStopped(NextCall::Resume),
                UnlockFault::Unclassified,
            ),
        ] {
            assert_eq!(refused.unlock_fault(), fault);
            assert_eq!(refused.session_fault(), SessionFault::Unclassified);
            assert!(refused.try_anyway().is_none());
        }
    }

    #[test]
    fn a_kept_address_this_client_cannot_show_is_no_state() {
        let state = UnfinishedState::Unconfirmed {
            node_address: "not a node address".to_owned(),
        };
        assert_eq!(unfinished(&state), None);
        assert_eq!(
            unfinished(&UnfinishedState::NotSigned),
            Some(Unfinished::NeverSigned)
        );
    }
}
