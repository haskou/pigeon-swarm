// SPDX-License-Identifier: AGPL-3.0-only
//! The calls on the open account and on its own person.

use super::{CardFault, CardText, ChatEvent, LocalNameText, PortFuture, StartFault, StartReport};
use crate::port::account_at::AccountAt;
use crate::port::devices::{DeviceNameFault, DevicesFault, OwnDeviceId, OwnDevices};
use crate::port::first_run::{NodeRefusal, ReachedNode, SavedNode};
use crate::port::paper::{PaperCopy, PaperFault};
use crate::port::password::{ChangeFault, PasswordChanged};
use crate::port::pasted_seed::PastedCopy;
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};
use crate::port::username::{OwnName, UsernameFault, UsernameWrite, Written};
use crate::secret::{ChangeEntry, SecretText};

/// What the shell asks of the open account itself: its opening, its events and
/// its lock, the card, the devices, the profile and the username of its own
/// person, and the check of the paper copy of its seed.
pub trait SessionPort {
    /// Opens the inbox of the account the first run handed over, reads the
    /// person, the contacts and the chats, and starts the loop that reads the
    /// inbox. A second call after a fault tries again; one after success starts
    /// nothing twice and answers from fresh reads.
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>>;

    /// The next event of the runtime, or `None` once the runtime ended. One
    /// caller only.
    fn next_event(&self) -> PortFuture<Option<ChatEvent>>;

    /// The own contact card as text, to copy and send to someone.
    fn own_card(&self) -> PortFuture<Result<CardText, CardFault>>;

    /// The devices of the own account, one row for each device key the account
    /// library lists, with the state of each, and why the removal of a device
    /// is not finished. Nothing is asked of the network.
    fn own_devices(&self) -> PortFuture<Result<OwnDevices, DevicesFault>>;

    /// Gives the own device `device` the name `name`, or with `None` removes the
    /// one it has. Only this device keeps the name: it is never published or
    /// sent, so no other device and no contact learns it. After an error the
    /// name is as it was.
    fn name_own_device(
        &self,
        device: OwnDeviceId,
        name: Option<LocalNameText>,
    ) -> PortFuture<Result<(), DeviceNameFault>>;

    /// The node of the own account, as its encrypted profile holds it: the one
    /// the next unlock opens on. `None` when it holds none. No node is asked.
    ///
    /// # Errors
    /// [`NodeRefusal::Malformed`] when it could not be read, and when no
    /// account is open.
    fn kept_node(&self) -> PortFuture<Result<Option<SavedNode>, NodeRefusal>>;

    /// Makes `node`, which a handshake proved, the node of the own account from
    /// the next unlock on. The open account stays on the node it opened with.
    ///
    /// # Errors
    /// [`NodeRefusal::NotSaved`] when it was not written, and when no account
    /// is open. The node of the account is unchanged then.
    fn keep_node(&self, node: &ReachedNode) -> PortFuture<Result<(), NodeRefusal>>;

    /// Whether `node`, which a handshake proved, has the own account: asked
    /// before it becomes the entry node, and before anything is written. The
    /// node that the account keeps already is not asked, whatever its address.
    /// When `node` does not have the account, the node of the session and the
    /// one the account keeps are asked whether they still do. Each of the two
    /// steps ends after a fixed time, and nothing is written.
    fn account_at(&self, node: &ReachedNode) -> PortFuture<AccountAt>;

    /// The own profile this device signed last, or `None` before the first
    /// one. Reads the store only: no node is asked.
    fn own_profile(&self) -> PortFuture<Result<Option<ProfileView>, ProfileFault>>;

    /// Signs `entry` as the next version of the own profile and publishes it.
    /// The pictures another device set stay in the new version. The answer is
    /// the profile as the account library keeps it now.
    fn publish_profile(
        &self,
        entry: &ProfileEntry,
    ) -> PortFuture<Result<ProfileView, ProfileFault>>;

    /// The username this device holds for the public network, or `None` before
    /// the first one. Reads the store only: no node is asked.
    fn own_username(&self) -> PortFuture<Result<Option<OwnName>, UsernameFault>>;

    /// Asks the node for the change `write` of the own username. A typed name
    /// goes to the account library as it was typed. The answer says what came
    /// of the change and what is held after it.
    fn write_username(&self, write: &UsernameWrite) -> PortFuture<Written>;

    /// Whether [`SessionPort::check_paper_copy`] tries to clear a pasted copy of
    /// a seed that matched. The page says what this says: the call and the
    /// words come from the one value.
    fn pasted_copy(&self) -> PastedCopy;

    /// Compares `typed`, the whole seed from the paper of the person, with the
    /// open account. Nothing is written and no node is asked. After a match the
    /// text is handed over once to be cleared from the pasteboard where
    /// [`SessionPort::pasted_copy`] says so; any other text is wiped with the
    /// answer.
    fn check_paper_copy(&self, typed: SecretText) -> PortFuture<Result<PaperCopy, PaperFault>>;

    /// Changes the password of the open account, which stays open. The change
    /// waits for the send that runs. A lock stops one that did not start and
    /// waits for the end of one that did; neither is told, so an answer that
    /// never came says nothing about the password.
    fn change_password(
        &self,
        entry: ChangeEntry,
    ) -> PortFuture<Result<PasswordChanged, ChangeFault>>;

    /// Locks the app: every call in flight is stopped, the loop that reads
    /// the inbox and the re-check of the own device list stop, and the account
    /// is closed and its lock on the profile is free when the answer comes.
    /// The runtime stays, and holds no account until the first run hands one
    /// over again. Events the old account queued and nobody read are dropped,
    /// so none reaches the next one. A runtime that holds no account has
    /// nothing to lock.
    fn lock(&self) -> PortFuture<()>;
}
