// SPDX-License-Identifier: AGPL-3.0-only
//! The owner thread: it opens the profile, builds the messenger over it and serves commands until
//! shutdown, so neither `Profile` nor `Messenger` ever has to be `Send` (ADR 0028 section 2.9,
//! "Thread").
//!
//! The profile opens here and never crosses a thread. The locals drop in the order the claims
//! need: the session (receivers, re-check), the messenger with its connector, the profile with its
//! key and file lock, the runtime, and last the end signal. A panic unwinds through the same order;
//! its payload is neither logged nor returned (the process hook belongs to the binary).

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use tokio::sync::{mpsc, oneshot};

use super::{
    command::Command,
    delivery::Returned,
    error::HandleError,
    lifecycle::{EndSignal, Shutdown},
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
    pub(super) end: EndSignal,
    /// Told once whether the profile opened.
    pub(super) opened: oneshot::Sender<Result<(), HandleError>>,
    /// The username configuration of the username commands, validated at spawn.
    pub(super) usernames: UsernameConfig,
}

/// The body of the owner thread. `runtime` is the builder of the one runtime it blocks on.
pub(super) fn run<C, F>(parts: OwnerParts<C>, open: F, mut runtime: tokio::runtime::Builder)
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
    F: FnOnce() -> Result<Profile, ProfileError>,
{
    // `end` is bound first, so it drops last on every path, the early returns included.
    let OwnerParts {
        end: _end,
        connector,
        clock,
        commands,
        returned,
        shutdown,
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
        usernames,
    };
    runtime.block_on(serve(&profile, connector, clock, serving, opened));
}

/// What the session serves with once the profile is open.
struct Serving {
    commands: mpsc::Receiver<Command>,
    returned: mpsc::UnboundedReceiver<Returned>,
    shutdown: Shutdown,
    usernames: UsernameConfig,
}

/// Builds the messenger, reports the open and serves until the end.
async fn serve<C>(
    profile: &Profile,
    connector: C,
    clock: Arc<dyn Clock>,
    serving: Serving,
    opened: oneshot::Sender<Result<(), HandleError>>,
) where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    let connector = SharedConnector::new(connector);
    let messenger = match Messenger::new(connector.clone(), profile, clock) {
        Ok(messenger) => messenger,
        Err(error) => {
            let _ = opened.send(Err(HandleError::Sdk(error)));
            return;
        }
    };
    // A caller that stopped waiting for the open leaves nobody to serve.
    if opened.send(Ok(())).is_err() {
        return;
    }
    let Serving {
        commands,
        returned,
        shutdown,
        usernames,
    } = serving;
    Session::new(&messenger, profile, connector, shutdown, usernames)
        .run(commands, returned)
        .await;
}
