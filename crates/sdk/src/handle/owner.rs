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
use tokio::{
    runtime::Runtime,
    sync::{broadcast, mpsc, oneshot, watch},
};

use super::{
    command::Command,
    deletion::{AllowedDeletion, DeletionRequest, Deletions},
    delivery::Returned,
    error::HandleError,
    interrupts::Interrupts,
    local_read::LocalRead,
    session::Session,
    shared::SharedConnector,
    unsent::{UnsentRequest, UnsentServer},
};
use crate::{
    closing::Closing,
    identifiers::AccountId,
    messenger::Messenger,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{Profile, ProfileError, username::UsernameConfig},
};

/// What the profile tells the handle beside the answers of the commands. Each ends when the owner
/// thread drops the profile.
pub(super) struct Signals {
    /// The own-device notices changed.
    pub(super) own_device_notices: watch::Receiver<()>,
    /// The notices about the devices of a contact changed.
    pub(super) contact_device_notices: watch::Receiver<()>,
    /// The names of the contact with this account may have changed.
    pub(super) name_changes: broadcast::Receiver<AccountId>,
}

/// What the caller of `spawn` hands to the owner thread besides the opener of the profile.
pub(super) struct OwnerParts<C> {
    pub(super) connector: C,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) commands: mpsc::Receiver<Command>,
    /// What callers left unread, told to the owner before every command.
    pub(super) returned: mpsc::UnboundedReceiver<Returned>,
    pub(super) shutdown: Closing,
    /// The requests to delete the profile, which do not wait behind the commands.
    pub(super) deletions: mpsc::Receiver<DeletionRequest>,
    /// The requests to store and to delete an unsent text, which wait behind no command.
    pub(super) unsent: mpsc::Receiver<UnsentRequest>,
    /// The reads of the profile, which wait behind no command that waits for a node.
    pub(super) reads: mpsc::Receiver<LocalRead>,
    /// Told once whether the profile opened.
    pub(super) opened: oneshot::Sender<Result<Signals, HandleError>>,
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
        unsent,
        reads,
        opened,
        usernames,
    } = parts;
    let runtime = match runtime.build() {
        Ok(runtime) => OwnerRuntime(Some(runtime)),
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
        unsent,
        reads,
        usernames,
    };
    let allowed = runtime.block_on(serve(&profile, connector, clock, serving, opened));
    if let Some(deletion) = allowed {
        deletion.run(profile);
    }
}

/// The runtime the owner thread blocks on. Its end waits for no blocking thread: the one blocking
/// task of our code there is the lookup of a node name, which nothing can cancel and which holds
/// no key and no connection (ADR 0028 section 2.9, "Shutdown and drop order"). The profile, a local
/// declared after it, is gone by then.
struct OwnerRuntime(Option<Runtime>);

impl OwnerRuntime {
    /// Runs `serving` to its end: the deletion it ended for, if it did.
    fn block_on(
        &self,
        serving: impl Future<Output = Option<AllowedDeletion>>,
    ) -> Option<AllowedDeletion> {
        self.0.as_ref()?.block_on(serving)
    }
}

impl Drop for OwnerRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// What the session serves with once the profile is open.
struct Serving {
    commands: mpsc::Receiver<Command>,
    returned: mpsc::UnboundedReceiver<Returned>,
    shutdown: Closing,
    deletions: mpsc::Receiver<DeletionRequest>,
    unsent: mpsc::Receiver<UnsentRequest>,
    reads: mpsc::Receiver<LocalRead>,
    usernames: UsernameConfig,
}

/// Builds the messenger, reports the open and serves until the end: the deletion the session ended
/// for, if it did.
async fn serve<C>(
    profile: &Profile,
    connector: C,
    clock: Arc<dyn Clock>,
    serving: Serving,
    opened: oneshot::Sender<Result<Signals, HandleError>>,
) -> Option<AllowedDeletion>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    let connector = SharedConnector::new(connector, serving.shutdown.clone());
    let messenger = match Messenger::new(connector.clone(), profile, clock) {
        Ok(messenger) => messenger.ending_at(serving.shutdown.clone()),
        Err(error) => {
            let _ = opened.send(Err(HandleError::Sdk(error)));
            return None;
        }
    };
    // A caller that stopped waiting for the open leaves nobody to serve.
    let signals = Signals {
        own_device_notices: profile.own_device_notice_wake(),
        contact_device_notices: profile.contact_device_notice_wake(),
        name_changes: profile.contact_name_changes(),
    };
    if opened.send(Ok(signals)).is_err() {
        return None;
    }
    let Serving {
        commands,
        returned,
        shutdown,
        deletions,
        unsent,
        reads,
        usernames,
    } = serving;
    let interrupts = Interrupts::new(
        shutdown,
        Deletions::new(deletions, profile),
        UnsentServer::new(unsent, profile),
    );
    Session::new(
        &messenger, profile, connector, interrupts, &usernames, reads,
    )
    .run(commands, returned)
    .await
}
