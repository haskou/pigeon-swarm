// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `opened_account_*` cases: the same calls, with the permitted types, compile.
//! An open answers by type, a resend turns an unfinished profile into a confirmed one or gives it
//! back, and only the confirmed one starts a session.
use std::{path::Path, sync::Arc};

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    ConfirmedProfile, Handle, HandleError, HandleLimits, OpenedAccount, ProfileError,
    ResendOutcome, UnfinishedProfile, UnfinishedState,
    error::SdkError,
    new_device_draft::ProfileEnvironment,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

fn open(path: &Path, password: &[u8]) -> Result<OpenedAccount, ProfileError> {
    OpenedAccount::open_in(path, password, &ProfileEnvironment::for_open(), None)
}

async fn start<C>(
    clock: Arc<dyn Clock>,
    connector: C,
    opened: OpenedAccount,
) -> Option<Result<Handle, HandleError>>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    match opened {
        OpenedAccount::Confirmed(confirmed) => Some(
            Handle::spawn_confirmed(HandleLimits::default(), clock, connector, confirmed).await,
        ),
        OpenedAccount::Unfinished(_) | OpenedAccount::RestoreKeysNotPublished => None,
    }
}

async fn finish<C: DirectoryConnector>(
    unfinished: UnfinishedProfile,
    connector: &C,
    clock: &dyn Clock,
) -> Result<ConfirmedProfile, (UnfinishedProfile, SdkError)> {
    let address = match unfinished.state() {
        UnfinishedState::Unconfirmed { node_address } => node_address.clone(),
        UnfinishedState::NotSigned => String::new(),
    };
    match unfinished.resend(connector, &address, clock).await {
        ResendOutcome::Confirmed(confirmed) => Ok(confirmed),
        ResendOutcome::StillUnfinished { profile, error } => Err((profile, error)),
    }
}

fn main() {}
