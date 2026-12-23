// SPDX-License-Identifier: AGPL-3.0-only
//! The owner thread: it opens the profile, builds the messenger over it and serves commands until
//! shutdown, so the `Messenger` never has to be `Send`, and the `Profile` only for the one move of
//! `spawn_confirmed` (ADR 0028 section 2.9, "Thread").
//!
//! The profile opens here: the closure of [`Handle::spawn`](crate::Handle::spawn) builds it on
//! this thread. [`Handle::spawn_confirmed`](crate::Handle::spawn_confirmed) hands over a profile
//! opened elsewhere, which moves into this thread once and is a local of it from then on. The
//! locals drop in the order the claims need: the session (receivers, re-check), the messenger with
//! its connector, the profile with its key and file lock, then the runtime. A session that ended
//! for a deletion gives the profile, after the messenger dropped, to the deletion, which removes
//! the files under the lock the profile holds (module `deletion`). A panic unwinds through the
//! same order; its payload is neither logged nor returned (the process hook belongs to the
//! binary). The end of the thread is signalled by the reaper that joins it (module `lifecycle`),
//! never from inside.

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use tokio::sync::{mpsc, oneshot, watch};

use super::{
    command::Command,
    deletion::{AllowedDeletion, DeletionRequest, Deletions},
    delivery::Returned,
    error::HandleError,
    lifecycle::Shutdown,
    session::Session,
    shared::SharedConnector,
};
use crate::{
    messenger::Messenger,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{Profile, ProfileError, username::UsernameConfig},
};

/// What the caller of `spawn` hands to the owner thread besides the opener of the profile.
pub(super) struct OwnerParts<C> {
    pub(super) connector: C,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) commands: mpsc::Receiver<Command>,
    /// What callers left unread, told to the owner before every command.
    pub(super) returned: mpsc::UnboundedReceiver<Returned>,
    pub(super) shutdown: Shutdown,
    /// The requests to delete the profile, which do not wait behind the commands.
    pub(super) deletions: mpsc::Receiver<DeletionRequest>,
    /// Told once whether the profile opened.
    pub(super) opened: oneshot::Sender<Result<watch::Receiver<()>, HandleError>>,
    /// The username configuration of the username commands, validated at spawn.
    pub(super) usernames: UsernameConfig,
}

/// The body of the owner thread. `runtime` is the builder of the one runtime it blocks on.
pub(super) fn run<C, F>(parts: OwnerParts<C>, open: F, mut runtime: tokio::runtime::Builder)
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
    F: FnOnce() -> Result<Profile, ProfileError>,
{
    let OwnerParts {
        connector,
        clock,
        commands,
        returned,
        shutdown,
        deletions,
        opened,
        usernames,
    } = parts;
    let runtime = match runtime.build() {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = opened.send(Err(HandleError::Spawn(error)));
            return;
        }
    };
    let profile = match open() {
        Ok(profile) => profile,
        Err(error) => {
            let _ = opened.send(Err(HandleError::OpenFailed(error)));
            return;
        }
    };
    let serving = Serving {
        commands,
        returned,
        shutdown,
        deletions,
        usernames,
    };
    let allowed = runtime.block_on(serve(&profile, connector, clock, serving, opened));
    if let Some(deletion) = allowed {
        deletion.run(profile);
    }
}

/// What the session serves with once the profile is open.
struct Serving {
    commands: mpsc::Receiver<Command>,
    returned: mpsc::UnboundedReceiver<Returned>,
    shutdown: Shutdown,
    deletions: mpsc::Receiver<DeletionRequest>,
    usernames: UsernameConfig,
}

/// Builds the messenger, reports the open and serves until the end: the deletion the session ended
/// for, if it did.
async fn serve<C>(
    profile: &Profile,
    connector: C,
    clock: Arc<dyn Clock>,
    serving: Serving,
    opened: oneshot::Sender<Result<watch::Receiver<()>, HandleError>>,
) -> Option<AllowedDeletion>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    let connector = SharedConnector::new(connector);
    let messenger = match Messenger::new(connector.clone(), profile, clock) {
        Ok(messenger) => messenger,
        Err(error) => {
            let _ = opened.send(Err(HandleError::Sdk(error)));
            return None;
        }
    };
    // A caller that stopped waiting for the open leaves nobody to serve.
    if opened.send(Ok(profile.own_device_notice_wake())).is_err() {
        return None;
    }
    let Serving {
        commands,
        returned,
        shutdown,
        deletions,
        usernames,
    } = serving;
    let deletions = Deletions::new(deletions, profile);
    Session::new(
        &messenger, profile, connector, shutdown, deletions, usernames,
    )
    .run(commands, returned)
    .await
}
