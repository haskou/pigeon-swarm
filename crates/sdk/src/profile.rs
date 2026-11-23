// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a device on disk: a `SQLCipher` database and the key file
//! next to it, opened with the local password (spec §3.3, ADR 0002, ADR 0008).
//!
//! [`Profile::open_or_create`] runs the whole chain:
//!
//! 1. no `<db>.rootkey` yet: a new root key is made under the password, hedged
//!    with the account's seed (ADR 0013 row 3), at the tier of the first-run
//!    selection (ADR 0008 section 2.3 rule 3, `key_protection`): T1 through the
//!    attempt list and the OS credential store when it answers, else T2; the
//!    database key is made and wrapped under it, the key file is written, and
//!    only then the database file is created (a database without its key file
//!    could never be opened again);
//! 2. a key file exists: the root key is unlocked by the kind of the key file
//!    (the password, Argon2id, ADR 0002, and on T1 the factor of the store),
//!    the parameters are raised and the key file rewritten when the machine
//!    allows it (ADR 0002 section 2.5), the database is opened with the
//!    database key that the root key opens, and once the open is decided the
//!    attempt list of the path is cleaned up (ADR 0008 section 2.10);
//! 3. the profile is bound to the account of the seed (ADR 0001, the sealed seed): a new profile
//!    holds the account id and the seed sealed under the root key from its
//!    first moment (one transaction, ADR 0001), every open after it checks them.
//!    A seed of another account is [`ProfileError::AccountMismatch`], before
//!    anything is sent to a node, so the device key and the published prekeys
//!    of one account never run under the identity of another. [`Profile::open`]
//!    takes the password only and opens the sealed seed instead
//!    (`stored_seed`);
//! 4. only then is the [`DeviceState`] read from the database, or drawn and
//!    written on the first use (spec §3.2): the registration id and the device
//!    authentication key of the bundles. The binding comes first, so a
//!    refused seed leaves no device state behind.
//!
//! The profile also keeps the mailbox keys of its device, sealed under the root
//! key: it is the [`MailboxVault`](crate::mailbox_vault::MailboxVault) of the
//! [`Messenger`](crate::Messenger) (ADR 0021 section 2.1).
//!
//! **The domains of the profile.** Beside the life of the profile file (open,
//! create, the key files, the password, the key protection, the pending
//! publication, the removal), which stays in this module, the profile is split
//! by domain (spec section 3.2.2 maps each row of the state tables to its
//! function):
//!
//! - `directory`: the contacts, the accepted correspondents, their trust, the
//!   notice of a removed contact device and the deletion of the session rows
//!   and grants of a revoked contact key;
//! - `devices`: the devices of the own account, their observed set, standing
//!   and exits, and the write grants with the one grant gate
//!   (`devices/grants/gate.rs`);
//! - `sessions`: the session rows, the send path (`device_send`), the receive
//!   path (`first_message`) and the answer to an intro message
//!   (`intro_answer.rs`).
//!
//! **The dependency order of the domains**, lowest first: `directory`, then
//! `devices`, then `sessions`. A module of a domain imports its own domain and
//! the domains below it, never one above: `directory` imports neither `devices`
//! nor `sessions`, and `devices` does not import `sessions`. What two domains
//! share lives in the lowest domain that needs it (the sender address of a
//! grant in `directory/address.rs`; the set of fetched lists and the confirmed
//! sender in `devices/lists_fetched.rs`), and a rule that reads a higher domain
//! is in that domain (the own half of the deletion of revoked rows,
//! `devices/own_revoked_rows.rs`; the answer to an intro message,
//! `sessions/intro_answer.rs`). Test support that more than one domain needs is
//! at the profile level (`test_mailboxes.rs`).
//!
//! The key files go through the store's `FileSystem` port and the memory
//! reading and the clock through the crypto crate's ports, so a test can make
//! a write fail or force a raise (`Profile::open_in`).
//!
//! The password arrives as bytes and goes straight into the zeroizing
//! `Password` type; this module never copies, logs or stores it. A wrong
//! password and an edited key file are one error on purpose (ADR 0002).

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use pigeon_crypto::{
    account::AccountId, device::DeviceId, kdf::cost::KdfCost, local_protection::RootKey,
};
use pigeon_platform::clock::Clock;
use pigeon_store::{
    database::Database, device_state::DeviceState, error::StoreError, prekey_ids::UsedPrekeyIds,
};

// The unit tests of this crate reach these through `use super::*` (the open chain
// that uses them moved to `open.rs`).
#[cfg(test)]
use pigeon_crypto::seed::Seed;
#[cfg(test)]
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

pub use self::activation_records::GrantsPending;
pub(crate) use self::authorization::SpentAuthorization;
pub use self::authorization::{AuthorizationError, AuthorizationMethod, UserAuthorization};
pub(crate) use self::devices::grants::receive::Received;
pub(crate) use self::devices::lists_fetched::ConfirmedSender;
use self::devices::lists_fetched::ListsFetched;
pub use self::devices::removal_preview::RemovalPreview;
pub use self::devices::rotation_schedule::{RotationDelay, RotationDelayError};
pub use self::devices::{own_exit, own_observation, own_records};
pub use self::directory::contact_device_notices;
pub use self::directory::trust::ContactTrust;
pub use self::error::{NodeFaultCause, ProfileError};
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
use self::sessions::intro_answer::IntroAnswers;
pub use self::sibling_grant_send::SiblingReport;
use self::{
    claims::PrekeyIdClaims, devices::own_observation::EventHub,
    directory::contact_device_notices::ContactEventHub, environment::Environment,
    held_lock::HeldLock,
};
use crate::linking::OwnLinking;
pub use crate::linking::{InboxOutcome, MessageSender};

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
    /// fetched on a send (spec section 3.11.4, rule R4; `devices/lists_fetched.rs`).
    /// In memory only and empty at every open: a restart always fetches again.
    lists_fetched: ListsFetched<VerifiedListFetch>,
    /// Bound B1 of the answers to accepted correspondents' intro messages
    /// (`sessions/intro_answer.rs`): in memory only and empty at every
    /// open, shared by every receiver of this open.
    intro_answers: IntroAnswers,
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
    /// Checks, before anything is made, that a new profile can be created at
    /// `database_path` with `password`: no profile or database file is there
    /// yet and the password passes the set-time checks of ADR 0002 section 2.2.
    ///
    /// A client calls this before it shows a new seed, so the user does not
    /// write down a seed that no profile can then hold. It derives no key, and
    /// asks the OS credential store only whether it answers (ADR 0008 section
    /// 2.3 rule 3): one that cannot answer now refuses, as the creation would
    /// ([`Profile::check_new_with_choice`] takes the password-only choice).
    ///
    /// # Errors
    /// [`ProfileError::AlreadyExists`] when a key file or a database file is
    /// there; [`ProfileError::Password`] and [`ProfileError::PasswordEncoding`]
    /// for a password that cannot be set; [`ProfileError::Store`] for a path
    /// without a file name or an unreadable key file; [`ProfileError::Protection`]
    /// with a temporary factor error for a store that cannot answer now.
    pub fn check_new(database_path: &Path, password: &[u8]) -> Result<(), ProfileError> {
        Self::check_new_with_choice(database_path, password, FirstRunChoice::FollowSelection)
    }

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
    #[must_use]
    pub const fn device(&self) -> &Arc<DeviceState> {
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
mod tests;
mod transaction;
mod vault;
mod wall_clock;
