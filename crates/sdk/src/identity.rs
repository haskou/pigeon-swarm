// SPDX-License-Identifier: AGPL-3.0-only
//! Creating an identity and publishing it on a node (flow F01; spec sections 3.1, 3.2 and 3.5). Two
//! steps, in this order:
//! 1. [`begin_identity`] makes a seed. The client shows it once
//!    ([`PendingIdentity::expose_for_display`]) and checks a retyped group; a wrong answer discards
//!    the seed (ADR 0001 section 2.5). This module only moves the `PendingSeed`; it never reads,
//!    copies, stores or logs the text the closure receives.
//! 2. [`DeviceIdentity::publish`] proves the node with a connection that it closes, then signs and
//!    keeps the first records, the bundle and a batch of one-time prekeys, then connects again and
//!    sends them in the node's order (ADR 0014 section 2.4). The steps are in `first_publication`.
//!
//! [`ConfirmedIdentity::open_profile`] creates the profile, so the records carry the profile's
//! device key. The prekey ids are written to the profile before they are signed or sent and never
//! drawn again (ADR 0014 section 2.6 rule 4), and the private halves are sealed under the root key
//! first: if that fails nothing is published. The signed `IdentityDoc` and `DeviceList` bytes are
//! kept before the first request ([`DeviceIdentity::published_records`]) and signed once: a second
//! randomized signature at one version is a fork. Further reasoning: ADR 0014 section 2.13.

use std::path::Path;

use pigeon_core::account::Account;
use pigeon_crypto::{
    creation::{self, CreationWitness, PendingSeed},
    error::ConfirmError,
    seed::Seed,
};

use crate::{
    error::{SdkError, StoreCause},
    profile::{
        Profile, ProfileError, Protection, UserAuthorization, environment::ProfileEnvironment,
        own_records::PublishedRecords,
    },
};

mod first_publication;
mod first_resend;
mod join_network;
mod kept_first_records;
mod opened_account;
mod reconcile;
mod revoke;
mod revoke_in_networks;
#[cfg(any(test, feature = "test-support"))]
mod test_support;

pub use join_network::{JoinNetworkError, JoinedNetwork};
pub use opened_account::{
    ConfirmedProfile, OpenedAccount, ResendOutcome, UnfinishedProfile, UnfinishedState,
};
pub use reconcile::{ReconcileError, Reconciled};

/// The witness that the list being kept is the first one of a new account:
/// the one operation whose list may start the observed set of the profile
/// (ADR 0027 section 2.6, "Account creation") and list this device's own key
/// without a notice. Only `DeviceIdentity::keep_first_records` (the first publication of
/// [`DeviceIdentity::publish`]) makes one, and nothing outside this module can: the field is
/// private.
pub struct AccountCreation(());

/// The witness for the tests of the keep, which stand in for account creation. A free function
/// and not an associated one, so no message of the compiler about a hand-made witness points at it.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const fn for_tests() -> AccountCreation {
    AccountCreation(())
}

/// A seed that was made and not yet confirmed by the user.
pub struct PendingIdentity {
    seed: PendingSeed,
}

/// Makes a new seed for a new account (spec section 3.5).
///
/// # Errors
/// [`SdkError::Crypto`] if the seed cannot be made.
pub fn begin_identity() -> Result<PendingIdentity, SdkError> {
    Ok(PendingIdentity {
        seed: creation::begin()?,
    })
}

/// What the user's answer to the confirmation did.
#[expect(
    clippy::exhaustive_enums,
    reason = "the answer to the identity confirmation is right or wrong: the two answers of the prompt"
)]
pub enum Confirmation {
    /// The answer was the asked group: the seed is confirmed and waits for a
    /// profile ([`ConfirmedIdentity::open_profile`]).
    Confirmed(Box<ConfirmedIdentity>),
    /// The answer was not the asked group. The seed is wiped; begin again.
    WrongAnswer,
}

impl PendingIdentity {
    /// Shows the seed once: calls `show` with its 80 display characters (per
    /// group of the seed, its 4 characters and then its check letter, no
    /// separators; spec §3.13.3) and returns what it returns. The closure
    /// belongs to the client, which lays the text out; it must not store, copy
    /// or log it (ADR 0001 section 2.5).
    ///
    /// # Errors
    /// [`SdkError::SeedAlreadyDisplayed`] on every call after the first.
    pub fn expose_for_display<R>(&mut self, show: impl FnOnce(&str) -> R) -> Result<R, SdkError> {
        Ok(self.seed.expose_for_display(show)?)
    }

    /// The 0-based index of the display group the user must retype. It says
    /// where to look, not what is there.
    #[must_use]
    pub fn confirmation_group(&self) -> usize {
        self.seed.confirmation_group()
    }

    /// Checks the user's retyped group: its 4 seed characters, or those and
    /// the check letter shown with them (spec §3.13.3). A wrong answer
    /// consumes the seed.
    ///
    /// # Errors
    /// [`SdkError::SeedConfirmation`] if the seed was never displayed.
    pub fn confirm(self, answer: &str) -> Result<Confirmation, SdkError> {
        match self.seed.confirm(answer) {
            Ok((seed, creation)) => Ok(Confirmation::Confirmed(Box::new(ConfirmedIdentity {
                seed,
                creation,
            }))),
            Err(ConfirmError::Mismatch) => Ok(Confirmation::WrongAnswer),
            Err(error) => Err(error.into()),
        }
    }
}

/// A seed the user confirmed, before it has a profile, with the witness of its
/// creation. No `Debug`, `Clone` or `Serialize`; the seed zeroizes on drop.
pub struct ConfirmedIdentity {
    seed: Seed,
    creation: CreationWitness,
}

impl ConfirmedIdentity {
    /// Creates the profile at `database_path` under `password` and returns the
    /// identity of its device: the registration id and the device key are the
    /// profile's, and the profile is bound to this account.
    ///
    /// Use [`Profile::check_new_in`] first, before the seed is shown. Argon2id
    /// runs for about a second and uses 256 MiB.
    ///
    /// It uses the key store of this computer, in a test too. A test takes
    /// `open_profile_in` with `test_cost()` or `without_key_store()`.
    ///
    /// # Errors
    /// [`ProfileError`]; [`ProfileError::AccountMismatch`] when a profile is
    /// already there and belongs to another account.
    pub fn open_profile(
        self,
        database_path: &Path,
        password: &[u8],
    ) -> Result<DeviceIdentity, ProfileError> {
        self.open_profile_in(database_path, password, &ProfileEnvironment::for_open())
    }

    /// As [`ConfirmedIdentity::open_profile`], in `environment`: the profile
    /// keeps the Argon2id cost of `environment` for every read and write of its
    /// key files. The default entry passes [`ProfileEnvironment::for_open`]; a
    /// test passes the test cost of ADR 0002 section 2.3, which only a
    /// `test-support` build of `pigeon-crypto` can name.
    ///
    /// The first-run choice for the new profile is the one of `environment`
    /// ([`ProfileEnvironment::with_first_run_choice`], ADR 0008 section 2.3 rule
    /// 3): with `FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`, a T1 set-up
    /// that the OS credential store cannot serve now, and that wrote nothing but
    /// the record of its attempt, makes a T2 profile instead. Use
    /// [`Profile::check_new_in`] in the same environment first.
    ///
    /// # Errors
    /// As [`ConfirmedIdentity::open_profile`]; with
    /// `FirstRunChoice::FollowSelection` also the temporary key-store errors
    /// of the set-up ([`ProfileError::key_store_class`]).
    pub fn open_profile_in(
        self,
        database_path: &Path,
        password: &[u8],
        environment: &ProfileEnvironment,
    ) -> Result<DeviceIdentity, ProfileError> {
        let profile =
            Profile::open_or_create_with_seed(database_path, password, &self.seed, environment)?;
        let registration_id = profile.signer().registration_id();
        let account = Account::for_device(self.seed, profile.crypto_device_id(), registration_id);
        Ok(DeviceIdentity {
            account,
            profile,
            creation: Some(self.creation),
        })
    }
}

/// The identity of this device: the account (seed, device id, registration id)
/// and the profile that keeps its device key. No `Debug`, `Clone` or
/// `Serialize`.
///
/// A device that created the account holds the witness of that creation until
/// its first publication signs the first records; a device made by recovery
/// holds none (ADR 0014 section 2.13).
pub struct DeviceIdentity {
    account: Account,
    profile: Profile,
    creation: Option<CreationWitness>,
}

/// Where and what to publish.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the request of one publication, built by the caller field by field"
)]
pub struct PublishRequest {
    /// The node: a multiaddr ending in `/p2p/<peer-id>`.
    pub node_address: String,
    /// The networks the `IdentityDoc` lists, each a network id of 1 to 255 bytes.
    pub networks: Vec<Vec<u8>>,
    /// How many one-time prekeys to publish (0 to 100, one batch).
    pub one_time_prekeys: usize,
}

/// What a node took: public values only. The private prekeys stay sealed in the profile. No
/// `Debug`, `Clone` or `Serialize`.
#[non_exhaustive]
pub struct Published {
    /// The account the records belong to (public).
    pub account_id: [u8; 32],
    /// One-time prekeys now in the pool of the device on that node.
    pub one_time_prekeys_stored: u32,
    /// One-time prekeys of the batch that the node did not add.
    pub one_time_prekeys_rejected: u32,
}

impl DeviceIdentity {
    /// The identity of a device whose profile and account were made elsewhere
    /// in the crate (recovery from the seed, `crate::recovery`).
    ///
    /// # Errors
    /// [`ProfileError::ListingUnconfirmed`] while the profile's listing is
    /// unconfirmed (ADR 0025 2.8.4, the recovery paragraph): such a profile is
    /// not a usable identity, whatever opened it.
    pub(crate) fn from_parts(account: Account, profile: Profile) -> Result<Self, ProfileError> {
        profile.refuse_unconfirmed_listing()?;
        Ok(Self {
            account,
            profile,
            creation: None,
        })
    }

    /// The public account id.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] if the identity key cannot be derived.
    pub fn account_id(&self) -> Result<[u8; 32], SdkError> {
        Ok(*self.account.account_id()?.as_bytes())
    }

    /// How the root key of this device's profile is protected, from the wrap
    /// whose tag verified when the profile was opened or created (ADR 0008
    /// section 2.3): what a client tells the user, the T1 notice or the T2
    /// banner. As [`Profile::protection`].
    #[must_use]
    pub const fn key_protection(&self) -> Protection {
        self.profile.protection()
    }

    /// Whether a first publication of this identity can still sign the first
    /// records. `false` once a publication took the creation witness, whatever
    /// failed after it, and for an identity made by recovery: no later
    /// publish of it succeeds, at any node. Public data; it hands out no
    /// capability (ADR 0014 section 2.13).
    #[must_use]
    pub const fn can_sign_first_records(&self) -> bool {
        self.creation.is_some()
    }

    /// The [`UserAuthorization`] of the gated operations of this identity (spec
    /// section 3.2): one line over [`Profile::authorize`].
    ///
    /// # Errors
    /// As [`Profile::authorize`].
    pub fn authorize(&self, password: &[u8]) -> Result<UserAuthorization, ProfileError> {
        self.profile.authorize(password)
    }

    /// Where the publication of this device's keys stands: a publication in
    /// progress and its node, when another node may take it over, and when the
    /// private keys of a replaced batch are wiped (ADR 0014 section 8, decision row
    /// "Re-sign window and publication exits: values": the user sees the state).
    ///
    /// # Errors
    /// As [`Profile::publication_status`].
    pub fn publication_status(&self) -> Result<crate::PublicationStatus, ProfileError> {
        self.profile.publication_status()
    }

    /// The `IdentityDoc` and `DeviceList` this device published, as the exact
    /// signed bytes the profile stored before the first request left, verified
    /// again; `None` before the first publication. Never sign the account's
    /// records again (a second signature at one version is a fork).
    ///
    /// **Hand the bytes out with [`PublishedRecords::records_to_hand_out`]**,
    /// which refuses unless [`PublishedRecords::is_settled`] holds. After a
    /// linking that did not settle (ADR 0025 A9) the kept `DeviceList` lists
    /// the offered key as active ([`PublishedRecords::unsettled_offered_keys`]); handing it out, or
    /// publishing it again, republishes that key against the rule of A9. The
    /// next list is built from the join with the key revoked instead.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] when a stored record no longer verifies;
    /// [`SdkError::Store`] for a stored record the store cannot read.
    pub fn published_records(&self) -> Result<Option<PublishedRecords>, SdkError> {
        self.profile
            .published_records_crypto(&self.account.account_id()?)
    }
}

/// The SDK's error for a failed write of the custody ledger: the store's own, a
/// damaged ledger as itself, or else the records changed under the call.
#[expect(
    clippy::needless_pass_by_value,
    reason = "a `map_err` function: the store error is moved out of the variant"
)]
pub(crate) fn custody_failure(error: crate::profile::ProfileError) -> SdkError {
    match error {
        crate::profile::ProfileError::Store(StoreCause(store)) => {
            SdkError::Store(StoreCause(store))
        }
        crate::profile::ProfileError::StoredRecordMalformed(
            crate::profile::StoredRecord::CustodyLedger,
        ) => SdkError::CustodyLedgerMalformed,
        _ => SdkError::Store(StoreCause(pigeon_store::error::StoreError::Prekey(
            pigeon_store::error::PrekeyError::PrivatePrekeysChanged,
        ))),
    }
}

#[cfg(test)]
mod tests;
