// SPDX-License-Identifier: AGPL-3.0-only
//! What the new device makes before it is activated, and where it is made
//! (ADR 0025 section 2.8.5, "Wipe").
//!
//! The new device creates no file, no directory and no database row before it
//! is activated (ADR 0025 section 2.8.5; the linking module as a whole does
//! reach the store: the existing device writes it). The profile, the root key,
//! the permanent device key and the keys of the mailboxes the new device
//! registers for the reply are therefore behind two ports. The caller
//! implements them over whatever holds those keys until activation (the SDK's
//! own drafter keeps them in memory, and its mailbox vault opens no database,
//! though its interface names `pigeon-store` types); the linking module only
//! asks for them, uses them for the reply and gives the order to erase them. A
//! [`DeviceDraft`] that is dropped erases itself too: the order is the
//! explicit statement of the rule, the drop is the safety net.

use pigeon_crypto::{device_auth::DeviceAuthPublicKey as CryptoDeviceAuthPublicKey, seed::Seed};
pub use pigeon_new_device::{DraftError, NodeAddresses};
use pigeon_new_device::{NewDeviceDraft, SeedDraft};

use crate::{
    identifiers::DeviceAuthPublicKey, linking::AcceptedProvisioning, mailbox_vault::SharedVault,
};

/// The mailboxes of a [`DeviceDraft`], as a handle that gives out nothing.
///
/// A draft of a front end passes on the handle of the draft it wraps; only this
/// crate makes one and only this crate reads the keys behind it (ADR 0021
/// section 2.2). No `Debug`, `Clone`, `Display` or `Serialize`.
pub struct DraftMailboxes(SharedVault);

impl DraftMailboxes {
    /// The handle on `vault`, the mailboxes of a draft of this crate.
    pub(crate) const fn new(vault: SharedVault) -> Self {
        Self(vault)
    }

    /// The vault behind the handle, for the registrar of the reply.
    pub(crate) const fn vault(&self) -> &SharedVault {
        &self.0
    }
}

/// The keys and the profile of a new device that is not active yet. It is a
/// secret holder: no `Debug`, `Clone`, `Display` or `Serialize`.
///
/// It is `Sync` as well as `Send`: the steps of a reply borrow it across
/// awaits (to register the mailboxes of the draft at the node), and a future
/// that holds a shared borrow is `Send` (so `tokio::spawn` accepts it) only
/// when the borrowed type is `Sync` (the test
/// `send_reply_and_wait_step_futures_are_send`).
pub trait DeviceDraft: Send + Sync {
    /// The permanent device authentication key the reply offers (never the
    /// temporary one).
    fn device_key(&self) -> DeviceAuthPublicKey;

    /// The handle on the vault that holds, creates and registers the new
    /// device's own mailboxes. Nothing in it may reach the disk before
    /// activation.
    fn mailboxes(&self) -> &DraftMailboxes;

    /// Erases the profile, the root key, the device key and the mailbox keys
    /// now. After this call the draft holds nothing of the account.
    ///
    /// **Blocking.** An implementation may remove files (the leftover of an
    /// earlier activation) and call a key store: a caller on an async runtime
    /// does not call it on a worker that other tasks need.
    fn erase(&mut self);
}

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
    pub(crate) const fn new(seed: &'a Seed) -> Self {
        Self { seed }
    }

    /// The seed, borrowed, for the drafter of this crate that derives the keys
    /// of the new device from it.
    pub(crate) const fn seed(&self) -> &Seed {
        self.seed
    }
}

/// Makes the [`DeviceDraft`] of an account from its seed, once the
/// provisioning is accepted and the account number confirmed.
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

/// The seed holder of an accepted provisioning, as the linking hands it to
/// `pigeon_new_device::draft_off_the_worker`. It is the one place besides
/// [`ProvisionedSeed`] that reads the seed of the provisioning: the crate that
/// calls it names no seed, and the drafter it passes the seed to sees only the
/// [`ProvisionedSeed`] handle.
pub(super) struct HeldSeed<'a>(&'a AcceptedProvisioning);

impl<'a> HeldSeed<'a> {
    /// The holder of the seed of `provisioning`, borrowed.
    pub(super) const fn new(provisioning: &'a AcceptedProvisioning) -> Self {
        Self(provisioning)
    }
}

impl<'d> SeedDraft<dyn DeviceDrafter + 'd> for HeldSeed<'_> {
    type Draft = SdkDraft;

    fn draft(&self, drafter: &(dyn DeviceDrafter + 'd)) -> Result<SdkDraft, DraftError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one lend of the accepted seed to the drafter handle"
        )]
        let seed = self.0.seed();
        drafter
            .draft(&ProvisionedSeed::new(seed))
            .map(SdkDraft::new)
    }
}

/// A [`DeviceDraft`] as the crate of the ports sees it: the device key and the
/// erase order, and nothing else.
pub(super) struct SdkDraft {
    draft: Box<dyn DeviceDraft>,
    /// The key of `draft` as the port of the lower crate borrows it.
    device_key: CryptoDeviceAuthPublicKey,
}

impl SdkDraft {
    /// Hands `draft` to the ports.
    pub(super) fn new(draft: Box<dyn DeviceDraft>) -> Self {
        let device_key = draft.device_key().to_crypto();
        Self { draft, device_key }
    }

    /// The draft the drafter made, for the SDK's own steps.
    pub(super) fn into_inner(self) -> Box<dyn DeviceDraft> {
        self.draft
    }

    /// The vault of the draft's own mailboxes, for the registrar of the
    /// reply.
    pub(super) fn mailboxes(&self) -> &SharedVault {
        self.draft.mailboxes().vault()
    }
}

impl NewDeviceDraft for SdkDraft {
    fn device_key(&self) -> &CryptoDeviceAuthPublicKey {
        &self.device_key
    }

    fn erase(&mut self) {
        self.draft.erase();
    }
}

#[cfg(test)]
mod tests;
