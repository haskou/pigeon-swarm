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

/// Makes the [`DeviceDraft`] of an account from its seed, once the
/// provisioning is accepted and the safety number confirmed.
pub trait DeviceDrafter: Send + Sync {
    /// Derives and holds, in memory, the profile, the root key and the device
    /// key of the account of `seed`.
    ///
    /// # Errors
    ///
    /// [`DraftError`] when any of them cannot be made.
    fn draft(&self, seed: &Seed) -> Result<Box<dyn DeviceDraft>, DraftError>;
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
