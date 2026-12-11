// SPDX-License-Identifier: AGPL-3.0-only
//! [`MemoryDrafter`] makes the draft of a new device; [`MemoryDraft`] is the
//! draft the linking holds (the ports of `linking::new_device_side::new_device::draft`).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
};

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{
    device_auth::DeviceAuthKey, local_protection::database_key::create_database_key,
    password::Password, registration_id::RegistrationId, seed::Seed,
};
use pigeon_platform::clock::SystemClock;
use zeroize::Zeroizing;

use super::leftovers::{LeftoverRecord, LeftoverReport, clear_recorded, log_not_cleared};
use super::secrets::{Secrets, Shared, locked};
use super::vault::MemoryVault;
use crate::{
    identifiers::DeviceAuthPublicKey,
    linking::{DeviceDraft, DeviceDrafter, DraftError, DraftMailboxes, ProvisionedSeed},
    mailbox_vault::SharedVault,
    profile::{
        environment::{Environment, ProfileEnvironment},
        key_protection::draft_root_key,
    },
};

/// Makes the [`MemoryDraft`] of a new device, and activates it.
///
/// It holds the password the user typed for the new device's profile (checked
/// with the set-time rules of ADR 0002 section 2.2 when the drafter is made,
/// so a password that cannot be set fails before a linking starts). One draft
/// is live at a time: a second [`DeviceDrafter::draft`] erases the first.
pub struct MemoryDrafter {
    slots: Arc<Slots>,
}

/// What the drafter keeps between drafts, shared with its live draft so the
/// draft's erase can empty it (ADR 0025 section 2.8.5, "Wipe": a wipe leaves
/// nothing of the account in memory, the typed password included).
pub(super) struct Slots {
    /// The typed password. Taken by a successful activation and dropped by the
    /// erase of the live draft, so a drafter that outlives a wipe holds no
    /// secret and cannot make another draft.
    password: Mutex<Option<Zeroizing<String>>>,
    /// The items of the live draft, shared with it. Emptied by the draft's
    /// erase, so this reference never keeps a secret alive.
    live: Mutex<Option<Shared>>,
    /// The environment of the activations, shared with the drafts so every wipe clears in the
    /// environment (and the one T1 store) that the activation used.
    environment: ProfileEnvironment,
    /// The paths of the activations that did not finish, cleared at every wipe (ADR 0025 R19).
    pub(super) leftovers: LeftoverRecord,
}

impl Slots {
    pub(super) const fn environment(&self) -> &Environment {
        self.environment.environment()
    }

    fn live_items(&self) -> Option<Shared> {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn typed_password(&self) -> Option<Zeroizing<String>> {
        self.password
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Forgets the password and the live draft, when `ended` is the live one.
    /// A draft that a newer draft replaced does not forget them: they belong
    /// to the newer one.
    pub(super) fn release(&self, ended: &Shared) {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        if live.as_ref().is_some_and(|held| Arc::ptr_eq(held, ended)) {
            *live = None;
            *self.password.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
    }

    /// Clears the recorded leftovers and logs, by class, what could not be cleared: the exits
    /// of a wipe that return nothing (the memory wipe has run before and never waits on this).
    fn clear_after_a_wipe(&self) {
        log_not_cleared(&clear_recorded(self));
    }
}

impl MemoryDrafter {
    /// A drafter for a profile protected by `password` (the typed text).
    ///
    /// # Errors
    ///
    /// [`DraftError`] when the password cannot be set (empty, too long, or a
    /// code point that is not assigned).
    pub fn new(password: &str, environment: ProfileEnvironment) -> Result<Self, DraftError> {
        Password::for_set(password).map_err(|_| DraftError)?;
        Ok(Self {
            slots: Arc::new(Slots {
                password: Mutex::new(Some(Zeroizing::new(password.to_owned()))),
                live: Mutex::new(None),
                environment,
                leftovers: LeftoverRecord::default(),
            }),
        })
    }

    /// Erases `draft`, then clears the files that the activations of this drafter could not
    /// remove at the paths they recorded (ADR 0025 R19), under the profile lock of each path.
    /// Returns, by class, what is still there.
    ///
    /// **Blocking.** It may remove files and call the key store, so a caller on an async
    /// runtime does not call it on a worker that other tasks need.
    #[must_use]
    pub fn wipe(&self, draft: Box<dyn DeviceDraft>) -> LeftoverReport {
        drop(draft);
        clear_recorded(&self.slots)
    }

    /// The items of the live draft, or `None` when there is none.
    pub(super) fn live_items(&self) -> Option<Shared> {
        self.slots.live_items()
    }

    /// Whether the drafter still holds the typed password.
    #[cfg(test)]
    pub(super) fn holds_password(&self) -> bool {
        self.slots.typed_password().is_some()
    }

    /// The slots, for activation to release the live draft from.
    pub(super) fn slots(&self) -> &Slots {
        &self.slots
    }

    /// The environment of this drafter: its activation runs the set-up, the
    /// clean-up and the first open of the profile in it (one T1 store).
    pub(super) fn environment(&self) -> &Environment {
        self.slots.environment()
    }

    fn make(&self, seed: &Seed) -> Result<Secrets, DraftError> {
        let typed = self.slots.typed_password().ok_or(DraftError)?;
        let password = Password::for_set(&typed).map_err(|_| DraftError)?;
        // Argon2id at the spec floor: about a second and 256 MiB (ADR 0002).
        // Password only: a draft holds no item of the credential store; a link
        // on T1 re-wraps this root key at its activation.
        #[expect(
            clippy::disallowed_methods,
            reason = "the password-only root key of a draft, re-wrapped onto T1 at its activation when the store answers"
        )]
        let made = draft_root_key(&password, seed, self.environment());
        // The draft's protection is not kept: the activation opens the
        // profile through an unlock, whose token gives it.
        let (root_key, wrapped_root_key, _protection) = made.map_err(|_| DraftError)?;
        let (database_key, wrapped_database_key) =
            create_database_key(&root_key).map_err(|_| DraftError)?;
        // Hedged: the profile is unlocked here, so `HK` is in hand, and the
        // process context keeps a second draft's key distinct from the first
        // one's under the same seed (ADR 0013 row 9, AUD-CRY L5).
        // The system clock, not the environment's: the environment's clock is
        // the one the root key hedge reads, and a test that makes it fail must
        // see the root key's refusal, not this key's.
        let device_key =
            DeviceAuthKey::generate_hedged(&root_key, &SystemClock).map_err(|_| DraftError)?;
        let account_id = *seed_account_keys(seed)
            .map_err(|_| DraftError)?
            .account_id();
        Ok(Secrets {
            password: Some(typed),
            root_key: Some(root_key),
            wrapped_root_key: Some(wrapped_root_key),
            database_key: Some(database_key),
            wrapped_database_key: Some(wrapped_database_key),
            device_key: Some(device_key),
            registration_id: RegistrationId::generate(),
            account_id,
            mailboxes: BTreeMap::new(),
            registrations: BTreeMap::new(),
        })
    }
}

impl DeviceDrafter for MemoryDrafter {
    /// Derives and holds, in memory, the root key, the database key, the device
    /// key and the registration id of the account of `seed`. Runs Argon2id for
    /// about a second and uses 256 MiB, and blocks the thread that calls it.
    /// The linking calls it through `draft_off_the_worker` (a multi-thread
    /// runtime keeps its other tasks running); any other caller on an async
    /// runtime does the same or calls it from a blocking task.
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one read of the provisioned seed, for the derivation of the device keys"
        )]
        let held = seed.seed();
        let secrets = self.make(held)?;
        let device_key = DeviceAuthPublicKey::from_crypto(
            secrets
                .device_key
                .as_ref()
                .ok_or(DraftError)?
                .public_key()
                .map_err(|_| DraftError)?,
        );
        let shared: Shared = Arc::new(Mutex::new(secrets));
        let previous = self
            .slots
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(Arc::clone(&shared));
        if let Some(previous) = previous {
            locked(&previous).erase();
            self.slots.clear_after_a_wipe();
        }
        let mailboxes =
            DraftMailboxes::new(SharedVault::new(MemoryVault::new(Arc::clone(&shared))));
        Ok(Box::new(MemoryDraft {
            shared,
            slots: Arc::clone(&self.slots),
            device_key,
            mailboxes,
            erased: false,
        }))
    }
}

/// The keys and the profile of a new device that is not active yet, in
/// memory. A secret holder: no `Debug`, `Clone`, `Display` or `Serialize`.
pub struct MemoryDraft {
    shared: Shared,
    slots: Arc<Slots>,
    device_key: DeviceAuthPublicKey,
    mailboxes: DraftMailboxes,
    /// Whether `erase` ran: the drop then clears nothing again, so no second clearing runs on
    /// the thread that drops the draft after the wipe handed the erase off the runtime worker.
    erased: bool,
}

impl DeviceDraft for MemoryDraft {
    fn device_key(&self) -> DeviceAuthPublicKey {
        self.device_key
    }

    fn mailboxes(&self) -> &DraftMailboxes {
        &self.mailboxes
    }

    /// Erases the memory of the draft, then clears the recorded leftovers: it may remove files
    /// (blocking, as [`DeviceDraft::erase`]).
    fn erase(&mut self) {
        locked(&self.shared).erase();
        self.slots.release(&self.shared);
        self.slots.clear_after_a_wipe();
        self.erased = true;
    }
}

impl Drop for MemoryDraft {
    /// The safety net: a draft that was not erased erases itself. A path that an erase could not
    /// clear stays recorded for the next exit.
    fn drop(&mut self) {
        if !self.erased {
            self.erase();
        }
    }
}

impl Drop for Slots {
    /// The backstop exit: the drafter and every draft are gone.
    fn drop(&mut self) {
        self.clear_after_a_wipe();
    }
}
