// SPDX-License-Identifier: AGPL-3.0-only
//! [`MemoryDrafter`] makes the draft of a new device; [`MemoryDraft`] is the
//! draft the linking holds (the ports of `linking::new_device::draft`).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
};

use pigeon_crypto::{
    account::AccountId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    kdf::UnlockBudget,
    local_protection::{
        MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate,
        create_password_only_with_seed, database_key::create_database_key,
    },
    password::Password,
    registration_id::RegistrationId,
    seed::Seed,
};
use pigeon_platform::{
    memory::{MemoryProbe, SystemMemoryProbe},
    monotonic::SuspendCountingClock,
};
use zeroize::Zeroizing;

use super::secrets::{Secrets, Shared, locked};
use super::vault::MemoryVault;
use crate::{
    linking::{DeviceDraft, DeviceDrafter, DraftError},
    mailbox_vault::SharedVault,
};

/// The platform side of the key derivation of a draft: the memory reading, the
/// monotonic clock and the one raise attempt (ADR 0002 section 2.5). The
/// password rule is [`PasswordRule::Mandatory`]: this client only writes
/// password-only profiles.
pub struct DraftEnvironment {
    memory: Box<dyn MemoryProbe>,
    clock: Box<dyn MonotonicClock>,
    gate: UpgradeGate,
}

impl DraftEnvironment {
    /// The real memory reading and the suspend-counting clock of this process.
    #[must_use]
    pub fn system() -> Self {
        Self::with_ports(
            Box::new(SystemMemoryProbe),
            Box::new(SuspendCountingClock::start()),
        )
    }

    /// An environment over the given ports, with a raise attempt not yet taken
    /// (a test passes a memory reading that never allows a raise).
    #[must_use]
    pub fn with_ports(memory: Box<dyn MemoryProbe>, clock: Box<dyn MonotonicClock>) -> Self {
        Self {
            memory,
            clock,
            gate: UpgradeGate::new(),
        }
    }

    fn with<T>(&self, operation: impl FnOnce(&UnlockEnvironment<'_>) -> T) -> T {
        operation(&UnlockEnvironment {
            password_rule: PasswordRule::Mandatory,
            memory: self.memory.as_ref(),
            clock: self.clock.as_ref(),
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &self.gate,
        })
    }
}

/// Makes the [`MemoryDraft`] of a new device, and activates it.
///
/// It holds the password the user typed for the new device's profile (checked
/// with the set-time rules of ADR 0002 section 2.2 when the drafter is made,
/// so a password that cannot be set fails before a linking starts). One draft
/// is live at a time: a second [`DeviceDrafter::draft`] erases the first.
pub struct MemoryDrafter {
    environment: DraftEnvironment,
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
}

impl Slots {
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
}

impl MemoryDrafter {
    /// A drafter for a profile protected by `password` (the typed text).
    ///
    /// # Errors
    ///
    /// [`DraftError`] when the password cannot be set (empty, too long, or a
    /// code point that is not assigned).
    pub fn new(password: &str, environment: DraftEnvironment) -> Result<Self, DraftError> {
        Password::for_set(password).map_err(|_| DraftError)?;
        Ok(Self {
            environment,
            slots: Arc::new(Slots {
                password: Mutex::new(Some(Zeroizing::new(password.to_owned()))),
                live: Mutex::new(None),
            }),
        })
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

    fn make(&self, seed: &Seed) -> Result<Secrets, DraftError> {
        let typed = self.slots.typed_password().ok_or(DraftError)?;
        let password = Password::for_set(&typed).map_err(|_| DraftError)?;
        // Argon2id at the spec floor: about a second and 256 MiB (ADR 0002).
        let (root_key, wrapped_root_key) = self
            .environment
            .with(|environment| create_password_only_with_seed(&password, seed, environment))
            .map_err(|_| DraftError)?;
        let (database_key, wrapped_database_key) =
            create_database_key(&root_key).map_err(|_| DraftError)?;
        // Hedged: the profile is unlocked here, so `HK` is in hand (ADR 0013
        // row 9).
        let device_key = DeviceAuthKey::generate_hedged(&root_key).map_err(|_| DraftError)?;
        let identity = seed.identity().map_err(|_| DraftError)?;
        let account_id = AccountId::of(&identity.public_key().map_err(|_| DraftError)?);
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
    /// about a second and uses 256 MiB, so a caller on an async runtime calls
    /// it from a blocking task.
    fn draft(&self, seed: &Seed) -> Result<Box<dyn DeviceDraft>, DraftError> {
        let secrets = self.make(seed)?;
        let device_key = secrets
            .device_key
            .as_ref()
            .ok_or(DraftError)?
            .public_key()
            .map_err(|_| DraftError)?;
        let shared: Shared = Arc::new(Mutex::new(secrets));
        let previous = self
            .slots
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(Arc::clone(&shared));
        if let Some(previous) = previous {
            locked(&previous).erase();
        }
        let vault = SharedVault::new(MemoryVault::new(Arc::clone(&shared)));
        Ok(Box::new(MemoryDraft {
            shared,
            slots: Arc::clone(&self.slots),
            device_key,
            vault,
        }))
    }
}

/// The keys and the profile of a new device that is not active yet, in
/// memory. A secret holder: no `Debug`, `Clone`, `Display` or `Serialize`.
pub struct MemoryDraft {
    shared: Shared,
    slots: Arc<Slots>,
    device_key: DeviceAuthPublicKey,
    vault: SharedVault,
}

impl DeviceDraft for MemoryDraft {
    fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.device_key
    }

    fn mailboxes(&self) -> &SharedVault {
        &self.vault
    }

    fn erase(&mut self) {
        locked(&self.shared).erase();
        self.slots.release(&self.shared);
    }
}

impl Drop for MemoryDraft {
    fn drop(&mut self) {
        self.erase();
    }
}
