// SPDX-License-Identifier: AGPL-3.0-only
//! What the new device makes before it is activated, and where it is made
//! (ADR 0025 section 2.8.5, "Wipe").
//!
//! The linking module takes no disk and no store (ADR 0025 section 2.1), so the
//! profile, the root key, the permanent device key and the keys of the mailboxes
//! the new device registers for the reply are behind two ports. The caller
//! implements them over whatever holds those keys until activation; the linking
//! module only asks for them, uses them for the reply and gives the order to
//! erase them. A [`DeviceDraft`] that is dropped erases itself too: the order
//! is the explicit statement of the rule, the drop is the safety net.

use pigeon_crypto::{device_auth::DeviceAuthPublicKey, seed::Seed};
use tokio::runtime::{Handle, RuntimeFlavor};

use crate::mailbox_vault::SharedVault;

/// The keys and the profile of a new device that is not active yet. It is a
/// secret holder: no `Debug`, `Clone`, `Display` or `Serialize`.
///
/// It is `Sync` as well as `Send`: the steps of a reply borrow it across
/// awaits (to register the mailboxes of the draft at the node), and a future
/// that holds a shared borrow is `Send` (so `tokio::spawn` accepts it) only
/// when the borrowed type is `Sync` (card PS-711; the test
/// `send_reply_and_wait_step_futures_are_send`).
pub trait DeviceDraft: Send + Sync {
    /// The permanent device authentication key the reply offers (never the
    /// temporary one).
    fn device_key(&self) -> &DeviceAuthPublicKey;

    /// The vault that holds, creates and registers the new device's own
    /// mailboxes. Nothing in it may reach the disk before activation.
    fn mailboxes(&self) -> &SharedVault;

    /// Erases the profile, the root key, the device key and the mailbox keys
    /// now. After this call the draft holds nothing of the account.
    fn erase(&mut self);
}

/// Why a draft could not be made. It names no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the keys of the new device could not be prepared")]
pub struct DraftError;

/// The seed of the account a new device is linked to, lent to a
/// [`DeviceDrafter`] for the length of one call.
///
/// A handle and not the seed itself: a [`DeviceDrafter`] of a front end is
/// given the account's secret exactly when the linking accepted it, and what it
/// does with it must not be to read the seed, so the handle gives no key and no
/// seed out. It hands itself on to [`crate::new_device_draft::MemoryDrafter`],
/// which is the SDK's own drafter and reads it inside this crate (spec section
/// 3.2; ADR 0025 section 2.8.5). No `Debug`, `Clone`, `Display` or
/// `Serialize`, and no conversion to the seed.
pub struct ProvisionedSeed<'a> {
    seed: &'a Seed,
}

impl<'a> ProvisionedSeed<'a> {
    /// Lends `seed` as the seed of a provisioning. The handle only takes a
    /// seed in; no method of it gives one out.
    #[must_use]
    pub const fn new(seed: &'a Seed) -> Self {
        Self { seed }
    }

    /// The seed, borrowed, for the drafter of this crate that derives the keys
    /// of the new device from it.
    pub(crate) const fn seed(&self) -> &Seed {
        self.seed
    }
}

/// Makes the [`DeviceDraft`] of an account from its seed, once the
/// provisioning is accepted and the safety number confirmed.
pub trait DeviceDrafter: Send + Sync {
    /// Derives and holds, in memory, the profile, the root key and the device
    /// key of the account of `seed`.
    ///
    /// **Blocking.** An implementation may run a password hash for about a
    /// second ([`MemoryDrafter`](crate::new_device_draft::MemoryDrafter) runs
    /// Argon2id at 256 MiB), so it is a plain function and does not ask the
    /// caller for an async runtime. The linking calls it through
    /// `draft_off_the_worker`, so the worker thread that runs the reply does
    /// not stall its other tasks while it runs; any other caller on an async
    /// runtime does the same or calls it from a blocking task.
    ///
    /// # Errors
    ///
    /// [`DraftError`] when any of them cannot be made.
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError>;
}

/// Runs `drafter.draft(seed)` without stalling the other tasks of the runtime
/// worker that polls the caller (card PS-740, review SL-PS711 F7).
///
/// On a multi-thread runtime the call goes through
/// [`tokio::task::block_in_place`]: the worker hands its queued tasks to
/// another worker before it blocks, so a second task keeps running during the
/// derivation. `spawn_blocking` would need `'static` inputs, and the seed lives
/// borrowed inside the provisioning and has no `Clone` (a copy of it would
/// be a second place that holds the account's secret), so the borrowed call is
/// the one that keeps the seed where it is.
///
/// **Two limits.** On a current-thread runtime there is no other worker to
/// hand tasks to, so the call runs inline and the runtime does nothing else
/// for the second the derivation takes; a caller that needs more runs the
/// linking on a multi-thread runtime. And the other branches of a `join!` or
/// `select!` that polls the same future share its task and wait with it, so the
/// reply is better spawned as a task of its own.
pub(super) fn draft_off_the_worker(
    drafter: &dyn DeviceDrafter,
    seed: &ProvisionedSeed<'_>,
) -> Result<Box<dyn DeviceDraft>, DraftError> {
    let multi_thread = Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread);
    if multi_thread {
        tokio::task::block_in_place(|| drafter.draft(seed))
    } else {
        drafter.draft(seed)
    }
}

/// The nodes the new device talks to after the provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAddresses {
    /// The node that registers the new device's own mailboxes (class U).
    pub own_node: String,
    /// The node that holds the mailbox of the existing device the reply is
    /// written to.
    pub reply_node: String,
    /// The nodes that serve the account's `DeviceList`; each fetch uses a
    /// different one than the fetch before when there are several.
    pub directory_nodes: Vec<String>,
}
