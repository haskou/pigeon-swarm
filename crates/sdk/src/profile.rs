// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a device on disk: a `SQLCipher` database and the key file
//! next to it, opened with the local password (spec §3.3, ADR 0002, ADR 0008).
//! It also keeps the mailbox keys of its device, sealed under the root key: it
//! is the [`MailboxVault`](crate::mailbox_vault::MailboxVault) of the
//! [`Messenger`](crate::Messenger) (ADR 0021 section 2.1).
//!
//! [`Profile::open_or_create`] runs the four steps of the open chain in a fixed
//! order: root key and key file, unlock, binding to the account, device state.
//! The steps and their reasons, the folder map and the groups of root files
//! are in ADR 0028 section 2.5.8. The domains, lowest first: `directory`,
//! `devices`, `sessions`; a module imports its own domain and those below it,
//! never one above. `key_protection` and `pending_publication` stand outside
//! that order: they import no domain and no domain imports them. The password
//! goes straight into the zeroizing `Password` type and is never copied, logged
//! or stored; a wrong password and an edited key file are one error (ADR 0002).

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use pigeon_core::{inbox::intro_answers::IntroAnswers, send::fetched_lists::ListsFetched};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey, kdf::cost::KdfCost,
    local_protection::RootKey,
};
use pigeon_platform::clock::Clock;
use pigeon_store::{
    database::Database, device_state::DeviceState, error::StoreError, prekey_ids::UsedPrekeyIds,
    received_grants::SenderDeviceAddress,
};

// The unit tests of this crate reach these through `use super::*` (the open chain
// that uses them moved to `open/`).
#[cfg(test)]
use pigeon_crypto::seed::Seed;
#[cfg(test)]
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

pub use self::activation_records::GrantsPending;
pub(crate) use self::authorization::SpentAuthorization;
pub use self::authorization::{AuthorizationError, AuthorizationMethod, UserAuthorization};
pub(crate) use self::devices::grants::receive::Received;
pub use self::devices::removal_preview::RemovalPreview;
pub use self::devices::rotation_schedule::{RotationDelay, RotationDelayError};
pub use self::devices::{own_exit, own_observation, own_records};
pub use self::directory::contact_device_notices;
pub use self::directory::trust::ContactTrust;
pub use self::error::{NodeFaultCause, ProfileError, StoredRecord};
pub use self::key_protection::{
    FirstRunChoice, ForgetError, ForgetOutcome, ForgetReport, KeyProtection, KeyStoreClass,
    SetUpRefusal, forget_key_store_attempts,
};
pub use self::linking_route::InboxError;
pub(crate) use self::open_mode::OpenMode;
#[cfg(test)]
pub(crate) use self::sessions::device_send::test_hook;
pub use self::sessions::device_send::{FetchedDeviceList, VerifiedListFetch};
pub use self::sessions::first_message::{ProfileInbox, ReceiveError};
pub use self::sibling_grant_send::SiblingReport;
use self::{
    claims::PrekeyIdClaims, devices::own_observation::EventHub,
    directory::contact_device_notices::ContactEventHub, environment::Environment,
    held_lock::HeldLock,
};
pub use crate::linking::{InboxOutcome, MessageSender};
use crate::{error::SdkError, linking::OwnLinking};

/// A device's profile, open: what the device keeps between runs.
///
/// Holds a secret (the device authentication key), so it has no `Debug`,
/// `Clone` or `Serialize`.
pub struct Profile {
    device: Arc<DeviceState>,
    /// The one linking state of this profile file (rule A1 of ADR 0025 section
    /// 2.8.4). Made when the profile opens; handed out only as
    /// clones of this handle. It is one per file, not only per object, because
    /// `_lock` keeps every other open of the file out.
    linking: OwnLinking,
    /// The id of this device in its account, fixed when the profile was made.
    device_id: DeviceId,
    /// The account this profile is bound to, derived once from the seed at
    /// open: the removed-state check before every send reads the observed set
    /// under it without unsealing the seed again (ADR 0027 section 2.4).
    account_id: AccountId,
    /// Where the database and its key file are, for the confirmation by
    /// password ([`Profile::authorize`]), which reads the key file again.
    database_path: PathBuf,
    /// The Argon2id cost policy of the environment this profile was opened or
    /// created in (ADR 0002 section 2.3, amendment 2026-11-10): every later
    /// read and write of its key files (the confirmation by password, the
    /// password change, the protection read, the removal) runs under it, so
    /// the cost never changes while the profile is open. Always
    /// [`KdfCost::PRODUCTION`] in a product build.
    kdf_cost: KdfCost,
    /// The wall clock of the environment this profile was opened or created in,
    /// kept for its whole life: the rotation schedule reads its deadlines from
    /// it (ADR 0021 section 2.6; `rotation_schedule`). The real clock in a
    /// product build.
    wall_clock: Arc<dyn Clock>,
    /// The delay before a rotation that new draws use: the default at every
    /// open, changed by [`Profile::set_rotation_delay`] (spec section 4.5.7).
    rotation_delay: Mutex<RotationDelay>,
    database: Database,
    /// The device addresses of contacts whose `DeviceList` this open already
    /// fetched on a send (spec section 3.11.4, rule R4; `pigeon_core::send::fetched_lists`).
    /// In memory only and empty at every open: a restart always fetches again.
    lists_fetched: ListsFetched<VerifiedListFetch>,
    /// Bound B1 of the answers to accepted correspondents' intro messages
    /// (`pigeon_core::inbox::intro_answers`): in memory only and empty at every
    /// open, shared by every receiver of this open.
    intro_answers: IntroAnswers<SenderDeviceAddress>,
    /// The events of the own-device notice (ADR 0027 section 2.5): queued
    /// after each commit that raised notices, and with the pending ones at
    /// every unlock.
    events: EventHub,
    /// The events of the notice of a removed contact device (ADR 0011 section
    /// 2.6, merge list, point 6.6): queued after each commit that raised
    /// notices, and with the pending ones at every unlock.
    contact_events: ContactEventHub,
    /// Seals the private prekeys the profile keeps (spec section 3.13.10, "Records
    /// sealed under the root key"). Zeroizes on drop.
    root_key: RootKey,
    /// The single-open lock of the profile file. Declared last so it is
    /// released after the database is closed. A product build has only the
    /// held form (`held_lock`, pinned there).
    _lock: HeldLock,
}

impl Profile {
    /// The one-time prekey ids this device has used (ADR 0014 section 2.6
    /// rule 4), read from the profile.
    ///
    /// # Errors
    /// [`PrekeyError::PrekeyIdsMalformed`](pigeon_store::error::PrekeyError::PrekeyIdsMalformed) and [`StoreError::Sqlite`].
    pub(crate) fn used_prekey_ids(&self) -> Result<UsedPrekeyIds, StoreError> {
        UsedPrekeyIds::load(&self.database)
    }

    /// Starts drawing one-time prekey ids that no other handle or process of
    /// this profile has taken (see [`PrekeyIdClaims`]).
    ///
    /// # Errors
    /// [`PrekeyError::PrekeyIdsMalformed`](pigeon_store::error::PrekeyError::PrekeyIdsMalformed) and [`StoreError::Sqlite`].
    pub(crate) fn prekey_id_claims(&self) -> Result<PrekeyIdClaims<'_>, StoreError> {
        Ok(PrekeyIdClaims::new(&self.database, self.used_prekey_ids()?))
    }

    /// The state of this device: its registration id and authentication key.
    ///
    /// Crate-private on purpose: the device signing key is reachable only
    /// inside this crate, so every signature goes through a call that takes a
    /// `SendPermit` (ADR 0027 section 2.4).
    #[must_use]
    pub(crate) const fn device(&self) -> &Arc<DeviceState> {
        &self.device
    }

    /// The public half of this device's authentication key: what the device
    /// lists are checked against, and the only part a front end may read.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] when the derived key is not canonical, which an
    /// honest key never produces.
    pub fn device_public_key(&self) -> Result<DeviceAuthPublicKey, SdkError> {
        Ok(self.device.auth_key().public_key()?)
    }

    /// The state of this device, for the integration tests that play a device
    /// signing with its own key. Exists only with the `test-support` feature,
    /// which a product build never enables (ADR 0004 section 9, rule
    /// `sdk-test-support`).
    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn device_for_test(&self) -> &Arc<DeviceState> {
        &self.device
    }

    /// Replaces the linking state of this profile with `linking`, for the unit
    /// tests that build a scene around a device with manual clocks and a
    /// linking already pending. The product has no such call: a profile keeps
    /// the state it made when it opened.
    #[cfg(test)]
    pub(crate) fn install_linking(&mut self, linking: OwnLinking) {
        self.linking = linking;
    }

    /// The one linking state of this profile: what `offer`, `send` and
    /// `apply_reply` run on, and what every reader of the own mailbox asks
    /// first (rule A1 of ADR 0025 section 2.8.4).
    ///
    /// A profile file has exactly one, for as long as the profile is open: the
    /// single-open lock refuses any second `Profile` on the file
    /// ([`ProfileError::AlreadyOpen`]). This handle, its clones, the
    /// [`ProfileInbox`] of [`Profile::inbox`] and the [`Receiver`](crate::Receiver)
    /// of a [`Messenger`](crate::Messenger) built over this profile as its vault
    /// all share it. There is no way to give a reader another one.
    #[must_use]
    pub const fn linking(&self) -> &OwnLinking {
        &self.linking
    }
}

pub(crate) mod activation_records;
mod authorization;
mod claims;
mod create;
pub(crate) mod devices;
pub(crate) mod directory;
pub(crate) mod environment;
mod error;
mod exists;
mod held_lock;
mod held_prekeys;
pub(crate) mod key_protection;
mod key_unlock;
mod linking_route;
mod linking_send;
mod open;
mod open_mode;
pub mod own_recheck;
mod password_change;
pub(crate) mod pending_publication;
mod removal;
mod sessions;
#[cfg(test)]
mod sharing;
mod sibling_grant_send;
pub(crate) mod stored_seed;
#[cfg(test)]
pub(crate) mod test_environment;
#[cfg(test)]
pub(crate) mod test_mailboxes;
#[cfg(test)]
pub(crate) mod tests;
mod transaction;
mod vault;
mod wall_clock;
