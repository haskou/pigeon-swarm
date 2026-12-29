// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a device on disk: a `SQLCipher` database and the key file
//! next to it, opened with the local password (spec §3.3, ADR 0002, ADR 0008).
//! It also keeps the mailbox keys of its device, sealed under the root key: it
//! is the `MailboxVault` of the
//! [`Messenger`](crate::Messenger) (ADR 0021 section 2.1).
//!
//! [`Profile::open_or_create`] runs the open chain in a fixed order: root key
//! and key file, unlock, account binding, device state (ADR 0028 section
//! 2.5.8). A module imports its own domain (`directory`, `devices`, `sessions`,
//! lowest first) and those below; `key_protection`, `pending_publication` and
//! `prekeys` stand outside. The password goes into the zeroizing `Password`
//! type, never copied, logged or stored; a wrong password and an edited key
//! file are one error.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use pigeon_core::{
    history::settings::HistorySettings, inbox::intro_answers::IntroAnswers,
    outbox::settings::OutboxSettings, send::fetched_lists::ListsFetched,
};
use pigeon_crypto::{account::AccountId, clock::Timer, device::DeviceId, kdf::cost::KdfCost};
use pigeon_platform::clock::Clock;
use pigeon_store::{
    database::Database, error::StoreError, prekey_ids::UsedPrekeyIds,
    received_grants::SenderDeviceAddress,
};

// The unit tests of this crate reach these through `use super::*`.
#[cfg(test)]
use pigeon_crypto::seed::Seed;
#[cfg(test)]
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

pub use self::activation_records::GrantsPending;
pub(crate) use self::authorization::SpentAuthorization;
pub use self::authorization::{AuthorizationError, AuthorizationMethod, UserAuthorization};
pub(crate) use self::devices::grants::send::ContentKind;
pub use self::devices::recovery_mark::RestoreStanding;
pub use self::devices::removal_preview::RemovalPreview;
#[cfg(test)]
pub(crate) use self::devices::revocation_reach;
pub(crate) use self::devices::rotation_schedule::ROTATION_DELAY_USE;
pub use self::devices::{
    own_exit, own_observation, own_records,
    revocation_reach::{UnreachedNetwork, UnreachedReason},
    rotation_schedule::{RotationDelay, RotationDelayError},
};
pub use self::directory::contact_device_notices;
pub(crate) use self::directory::stored_contacts::ReadContact;
pub use self::directory::trust::ContactTrust;
pub use self::error::{
    NodeFaultCause, PasswordRefusal, PasswordRefusalKind, ProfileError, StoredRecord,
};
pub(crate) use self::history::{HistoryPrune, RetentionSchedule};
pub use self::history::{HistoryUsage, HistoryWriteError};
pub use self::key_protection::{
    ClaimedProtection, FirstRunChoice, ForgetError, ForgetOutcome, ForgetReport, KeyStoreClass,
    MemoryShortfall, PasswordRule, Protection, ProtectionLevel, ProtectionOffer, SetUpRefusal,
    TierOffer, TryAnyway, UnlockHint, UnlockMode, UnlockRefusal, forget_key_store_attempts,
};
pub use self::linking_route::InboxError;
use self::network_use::NewUses;
pub(crate) use self::network_use::UseOfNetwork;
pub use self::network_use::{NetworkUse, NetworkUseEnded};
pub use self::node_address::StoredNode;
pub(crate) use self::open_mode::{OpenMode, OpenRequest};
use self::own_mailbox_reads::EmptyReads;
use self::own_node::ReadingNodes;
pub use self::password_change::PasswordChanged;
use self::prekeys::BundleOnItsWay;
pub(crate) use self::prekeys::PrekeyStep;
pub(crate) use self::sessions::delivery_ack::{AckDue, AckQueuer};
pub use self::sessions::device_send::VerifiedListFetch;
#[cfg(test)]
pub(crate) use self::sessions::device_send::test_hook;
pub(crate) use self::sessions::device_send::{
    CopyRoute, Keep, KeptCopy, QueueCopy, Recipients, SentRow, SpentListFetch,
};
pub(crate) use self::sessions::first_message::{
    ContactListFetch, ContactListLearner, Received, ReceiverDirectory, Replies,
};
pub use self::sessions::first_message::{ProfileInbox, ReceiveError};
pub(crate) use self::sessions::seen_sweep::{SeenSweep, SweepSeat};
pub(crate) use self::sibling_grant_send::SiblingAnswer;
pub use self::stored_profile::StoredProfile;
#[cfg(test)]
pub(crate) use self::vault::fault_hook as rotation_fault;
pub(crate) use self::wall_clock::{duration_ms, unix_millis};
use self::{
    capability::{DeviceSigner, Vault},
    claims::PrekeyIdClaims,
    devices::{
        own_observation::EventHub, revocation_reach::RefusedLists,
        rotation_schedule::CoreRotationDelay,
    },
    directory::{
        contact_device_notices::ContactDeviceNotices, contact_sweep::ContactSweep,
        name_changes::NameChanges,
    },
    environment::{Environment, KeyStoreOf},
};
pub use crate::linking::{InboxOutcome, MessageSender};
use crate::{error::SdkError, identifiers::DeviceAuthPublicKey, linking::OwnLinking};
pub use pigeon_core::history::retention::{
    MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, RetentionError, RetentionSetting,
};
use pigeon_key_protection::{held_lock::FileLock, t1_store::T1Store};
pub use pigeon_store::key_files::ProfileRemoved;

/// The value in `cell`, a `Copy` setting that is written in one assignment: a poisoned lock holds
/// a whole value, so it is read through.
fn read_setting<T: Copy>(cell: &Mutex<T>) -> T {
    *cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The writers of the settings that only tests change, in a module the product-artifact check
/// knows by name, so a build without the `test-support` feature carries none of them.
#[cfg(any(test, feature = "test-support"))]
mod test_support {
    use std::sync::Mutex;

    /// Replaces the value in `cell` with `value`, as [`read_setting`](super::read_setting) reads it.
    pub(crate) fn write_setting<T: Copy>(cell: &Mutex<T>, value: T) {
        *cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
    }
}
#[cfg(any(test, feature = "test-support"))]
pub(crate) use self::test_support::write_setting;

/// A device's profile, open: what the device keeps between runs.
///
/// Holds a secret (the device authentication key), so it has no `Debug`,
/// `Clone` or `Serialize`.
pub struct Profile {
    /// The device key state, owned: the registration id and the public key, no
    /// signing method. A signature needs a `PermittedSigner`, or the
    /// `IntroSigner` it gives, each made for one use (ADR 0028 section 2.5.2).
    signer: DeviceSigner,
    /// The one linking state of this profile file (rule A1 of ADR 0025 section
    /// 2.8.4), made at open and handed out only as clones; `lock` keeps every
    /// other open of the file out.
    linking: OwnLinking,
    /// The id of this device in its account, fixed when the profile was made.
    device_id: DeviceId,
    /// The account this profile is bound to, derived once at open, so the
    /// removed-state check before a send never unseals the seed (ADR 0027 2.4).
    account_id: AccountId,
    /// Where the database and its key file are, for the confirmation by
    /// password ([`Profile::authorize`]), which reads the key file again.
    database_path: PathBuf,
    /// The Argon2id cost of the environment this profile was opened or created in
    /// (ADR 0002 section 2.3): every later key-file read and write runs under it.
    kdf_cost: KdfCost,
    /// The key store of the environment this profile was opened or created in
    /// (ADR 0008 section 2.13 rule (a)): its deletion asks this store.
    key_store: KeyStoreOf,
    /// How the root key is protected: from the token of the unlock that opened
    /// the profile, or from the wrap its creation sealed and opened again;
    /// never from a re-read of the key file (ADR 0008 section 2.3).
    protection: Protection,
    /// The wall clock of the opening environment, which the rotation schedule
    /// reads its deadlines from (ADR 0021 section 2.6).
    wall_clock: Arc<dyn Clock>,
    /// The timer of the opening environment: the pauses between two requests
    /// and the bounds on a wait of a receiver, a rotation run, a re-check and a
    /// linking. It is liveness only, never a deadline (ADR 0004 section 4).
    timer: Arc<dyn Timer>,
    /// The delay before a rotation that new draws use: the default at every
    /// open, changed by [`Profile::set_rotation_delay`] (spec section 4.5.7).
    rotation_delay: Mutex<CoreRotationDelay>,
    /// The values of the durable outbox (ADR 0021 section 2.6.2):
    /// the defaults of `OutboxSettings`, fixed at every open.
    outbox_settings: Mutex<OutboxSettings>,
    /// The bounds of the local chat history in charged bytes (ADR 0028 section 2.10): the
    /// defaults of `HistorySettings`, fixed at every open.
    history_settings: Mutex<HistorySettings>,
    database: Database,
    /// The device addresses whose `DeviceList` this open already fetched (spec
    /// section 3.11.4, rule R4); in memory only, so a restart fetches again.
    lists_fetched: ListsFetched<SpentListFetch>,
    /// Bound B1 of the answers to intro messages
    /// (`pigeon_core::inbox::intro_answers`): in memory, shared by every receiver.
    intro_answers: IntroAnswers<SenderDeviceAddress>,
    /// When the expired seen message ids are swept (`sessions/owed_acks.rs`): in memory, one
    /// state for every receiver of this open.
    seen_sweep: SeenSweep,
    /// The contacts whose left-over rows of revoked keys this open has swept
    /// (`directory/contact_sweep.rs`): in memory, so every open sweeps each once.
    contact_sweep: ContactSweep,
    /// The node that reads each own mailbox in this open (`own_node.rs`): in memory, so a
    /// grant names the node of this run and never a node an earlier run registered at.
    reading_nodes: ReadingNodes,
    /// When each own mailbox was last read to empty in this open (`own_mailbox_reads.rs`): in
    /// memory, so a new open has no proof that no acknowledgement waits.
    empty_reads: EmptyReads,
    /// How many new uses of each network began in this open (`network_use.rs`): in memory, because
    /// no work that a new use must not cover outlives the open.
    new_uses: NewUses,
    /// The kept bundle of a rotation that no node answered for yet
    /// (`prekeys/rotation/on_its_way.rs`): in memory, one for every receiver of this open.
    bundle_on_its_way: BundleOnItsWay,
    /// The kept own list that a node of a network refused as old (`devices/revocation_reach.rs`):
    /// in memory, a reason that a front end shows beside the stored networks.
    refused_lists: RefusedLists,
    /// When the history retention prune last ran (`history/retention.rs`): in memory, so every
    /// open runs it once after its first receive round.
    history_retention_schedule: RetentionSchedule,
    /// Keeps at most one `Register` with an admission token in flight (ADR 0021 section 2.3.1):
    /// in memory, one lock for this open.
    admission_in_flight: Arc<tokio::sync::Mutex<()>>,
    /// The events of the own-device notice (ADR 0027 section 2.5).
    events: EventHub,
    /// The number and the wake of the notices about the devices of the contacts (ADR 0011 section
    /// 2.6, point 6.6).
    contact_device_notices: ContactDeviceNotices,
    /// Tells the owned handle which contact may have another name to show.
    name_changes: NameChanges,
    /// The root key and the operations that use it (spec section 3.13.10,
    /// "Records sealed under the root key"; ADR 0028 section 2.5.2). Declared
    /// after the database and before the lock, so the key drops after the
    /// database closes and before the lock is released. Zeroizes on drop.
    vault: Vault,
    /// The single-open lock of the profile file, declared last so it is released
    /// after the database is closed (`held_lock`). The `Mutex` only lends it through a shared
    /// reference, to one change of the password at a time ([`Profile::change_password`]).
    lock: Mutex<Box<dyn FileLock>>,
}

impl Profile {
    /// The timer of this profile's environment, for every pause and bound on a
    /// wait that is not a deadline.
    pub(crate) fn timer(&self) -> &dyn Timer {
        self.timer.as_ref()
    }

    /// The key store of the environment this profile was opened or created in.
    pub(crate) fn key_store(&self) -> T1Store {
        self.key_store.make().os_keychain
    }

    /// The environment of a confirmation by password on this open profile: no
    /// raise, at the Argon2id cost and with the key store of the profile.
    fn confirmation_environment(&self) -> Environment {
        Environment::without_raise()
            .with_kdf_cost(self.kdf_cost)
            .with_key_store(self.key_store)
    }

    /// This profile with `timer` for its pauses, so a test holds one of them.
    #[cfg(test)]
    pub(crate) fn with_timer(mut self, timer: Arc<dyn Timer>) -> Self {
        self.timer = timer;
        self
    }

    /// The one-time prekey ids this device has used (ADR 0014 section 2.6 rule
    /// 4), read from the profile. Errors: `PrekeyIdsMalformed`, `Sqlite`.
    pub(crate) fn used_prekey_ids(&self) -> Result<UsedPrekeyIds, StoreError> {
        UsedPrekeyIds::load(&self.database)
    }

    /// Starts drawing one-time prekey ids that no other handle or process of
    /// this profile has taken (see [`PrekeyIdClaims`]). Errors:
    /// `PrekeyIdsMalformed`, `Sqlite`.
    pub(crate) fn prekey_id_claims(&self) -> Result<PrekeyIdClaims<'_>, StoreError> {
        Ok(PrekeyIdClaims::new(&self.database, self.used_prekey_ids()?))
    }

    /// The device signer of this profile: its registration id and public key.
    ///
    /// Crate-private on purpose, and it has no signing method. The product signs
    /// with the device key only through a `PermittedSigner`
    /// ([`Profile::permitted_signer`], which refuses a removed device) or the
    /// `IntroSigner` made from it; each is spent by one call (ADR 0027 section
    /// 2.4, ADR 0028 section 2.5.2).
    #[must_use]
    pub(crate) const fn signer(&self) -> &DeviceSigner {
        &self.signer
    }

    /// The public half of this device's authentication key: what the device
    /// lists are checked against, and the only part a front end may read.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] when the derived key is not canonical.
    pub fn device_public_key(&self) -> Result<DeviceAuthPublicKey, SdkError> {
        Ok(DeviceAuthPublicKey::from_crypto(self.signer.public_key()?))
    }

    /// Replaces the linking state with `linking`, for unit tests with manual
    /// clocks; the product has no such call.
    #[cfg(test)]
    pub(crate) fn install_linking(&mut self, linking: OwnLinking) {
        self.linking = linking;
    }

    /// The one linking state of this profile, which `offer`, `send`,
    /// `apply_reply` and every reader of the own mailbox share (rule A1 of ADR
    /// 0025 section 2.8.4): the single-open lock refuses a second `Profile` on
    /// the file ([`ProfileError::AlreadyOpen`]), so no reader gets another.
    #[must_use]
    pub const fn linking(&self) -> &OwnLinking {
        &self.linking
    }
}

pub(crate) mod activation_records;
mod admission;
mod authorization;
pub(crate) mod capability;
mod claims;
mod closed_removal;
mod contact_deletion;
mod contact_local_name;
pub(crate) mod devices;
pub(crate) mod directory;
pub(crate) mod environment;
mod error;
mod exists;
pub(crate) mod history;
pub(crate) mod kept_public_profiles;
pub(crate) mod key_protection;
mod linking_route;
mod linking_send;
mod network_nodes;
mod network_use;
mod node_address;
mod open;
mod open_mode;
mod own_device_local_name;
mod own_mailbox_reads;
mod own_node;
pub mod own_recheck;
pub(crate) mod password_change;
pub(crate) mod pending_publication;
pub(crate) mod prekeys;
mod removal;
mod request_deletion;
mod sessions;
#[cfg(test)]
mod sharing;
mod sibling_grant_send;
mod stored_profile;
pub(crate) mod stored_seed;
mod stranger_setting;
#[cfg(test)]
pub(crate) mod test_environment;
#[cfg(test)]
pub(crate) mod test_mailboxes;
#[cfg(test)]
pub(crate) mod tests;
mod transaction;
mod unsent;
pub mod username;
mod vault;
mod wall_clock;
