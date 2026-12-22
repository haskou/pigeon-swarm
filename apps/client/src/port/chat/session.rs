// SPDX-License-Identifier: AGPL-3.0-only
//! The calls on the open account and on its own person.

use super::{CardFault, CardText, ChatEvent, PortFuture, StartFault, StartReport};
use crate::port::devices::{DeviceRow, DevicesFault};
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};

/// What the shell asks of the open account itself: its opening, its events and
/// its lock, and the card, the devices and the profile of its own person.
pub trait SessionPort {
    /// Opens the inbox of the account the first run handed over, reads the
    /// person and the contacts, and starts the loop that reads the inbox. A
    /// second call after a fault tries again; one after success starts nothing
    /// twice and answers from fresh reads.
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>>;

    /// The next event of the runtime, or `None` once the runtime ended. One
    /// caller only.
    fn next_event(&self) -> PortFuture<Option<ChatEvent>>;

    /// The own contact card as text, to copy and send to someone.
    fn own_card(&self) -> PortFuture<Result<CardText, CardFault>>;

    /// The devices of the own account, one row for each device key the account
    /// library lists, with the state of each. Nothing is asked of the network.
    fn own_devices(&self) -> PortFuture<Result<Vec<DeviceRow>, DevicesFault>>;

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

    /// Locks the app: every call in flight is stopped, the loop that reads
    /// the inbox and the re-check of the own device list stop, and the account
    /// is closed and its lock on the profile is free when the answer comes.
    /// The runtime stays, and holds no account until the first run hands one
    /// over again. Events the old account queued and nobody read are dropped,
    /// so none reaches the next one. A runtime that holds no account has
    /// nothing to lock.
    fn lock(&self) -> PortFuture<()>;
}
