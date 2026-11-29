// SPDX-License-Identifier: AGPL-3.0-only
//! Creating an identity and publishing it on a node (flow F01; spec sections 3.1, 3.2 and 3.5). Two
//! steps, in this order:
//! 1. [`begin_identity`] makes a seed. The client shows it once
//!    ([`PendingIdentity::expose_for_display`]) and checks a retyped group; a wrong answer discards
//!    the seed (ADR 0001 section 2.5). This module only moves the `PendingSeed`; it never reads,
//!    copies, stores or logs the text the closure receives.
//! 2. [`DeviceIdentity::publish`] signs the first records, the bundle and a batch of one-time
//!    prekeys and sends them in the node's order (ADR 0014 section 2.4).
//!
//! [`ConfirmedIdentity::open_profile`] creates the profile, so the records carry the profile's
//! device key. The prekey ids are written to the profile before they are sent and never drawn again
//! (ADR 0014 section 2.6 rule 4), and the private halves are sealed under the root key first: if
//! that fails nothing is published. The signed `IdentityDoc` and `DeviceList` bytes are kept before
//! the first request ([`DeviceIdentity::published_records`]) and signed once: a second randomized
//! signature at one version is a fork. Further reasoning: ADR 0014 section 2.13.

use std::path::Path;

use pigeon_core::{
    account::Account,
    registration::{
        FIRST_VERSION, FirstRecords, first_records, network_ids, one_time_prekey_batch,
    },
};
use pigeon_crypto::{
    clock::Clock,
    creation::{self, PendingSeed},
    error::ConfirmError,
    prekeys::PrivatePrekeys,
    seed::Seed,
};
use pigeon_net::directory::RecordKind;

use crate::{
    directory::{DirectoryClient, FetchKind},
    error::SdkError,
    port::{DirectoryConnector, DirectoryNode},
    profile::{
        FirstRunChoice, KeyProtection, Profile, ProfileError, environment::DraftEnvironment,
        own_records::PublishedRecords,
    },
};

mod reconcile;
mod revoke;

pub(crate) use revoke::publish_revocation;

pub use reconcile::{ReconcileError, Reconciled};

/// The witness that the list being kept is the first one of a new account:
/// the one operation whose list may start the observed set of the profile
/// (ADR 0027 section 2.6, "Account creation") and list this device's own key
/// without a notice. Only [`DeviceIdentity::publish_through`] makes one, and
/// nothing outside this module can: the field is private.
pub struct AccountCreation(());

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
            Ok(seed) => Ok(Confirmation::Confirmed(Box::new(ConfirmedIdentity {
                seed,
            }))),
            Err(ConfirmError::Mismatch) => Ok(Confirmation::WrongAnswer),
            Err(error) => Err(error.into()),
        }
    }
}

/// A seed the user confirmed, before it has a profile. No `Debug`, `Clone` or
/// `Serialize`; the seed zeroizes on drop.
pub struct ConfirmedIdentity {
    seed: Seed,
}

impl ConfirmedIdentity {
    /// Creates the profile at `database_path` under `password` and returns the
    /// identity of its device: the registration id and the device key are the
    /// profile's, and the profile is bound to this account.
    ///
    /// Use [`Profile::check_new_in`] first, before the seed is shown. Argon2id
    /// runs for about a second and uses 256 MiB.
    ///
    /// # Errors
    /// [`ProfileError`]; [`ProfileError::AccountMismatch`] when a profile is
    /// already there and belongs to another account.
    pub fn open_profile(
        self,
        database_path: &Path,
        password: &[u8],
    ) -> Result<DeviceIdentity, ProfileError> {
        self.open_profile_with_choice(database_path, password, FirstRunChoice::FollowSelection)
    }

    /// As [`ConfirmedIdentity::open_profile`], with the caller's first-run
    /// choice for the new profile (ADR 0008 section 2.3 rule 3):
    /// with [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`], a T1 set-up
    /// that the OS credential store cannot serve now, and that wrote nothing but
    /// the record of its attempt, makes a T2 profile instead. Use
    /// [`Profile::check_new_in`] with the same choice first.
    ///
    /// # Errors
    /// As [`ConfirmedIdentity::open_profile`]; with
    /// [`FirstRunChoice::FollowSelection`] also the temporary key-store errors
    /// of the set-up ([`ProfileError::key_store_class`]).
    pub fn open_profile_with_choice(
        self,
        database_path: &Path,
        password: &[u8],
        choice: FirstRunChoice,
    ) -> Result<DeviceIdentity, ProfileError> {
        self.open_profile_with_choice_in(
            database_path,
            password,
            choice,
            DraftEnvironment::for_open(),
        )
    }

    /// As [`ConfirmedIdentity::open_profile`], in `environment`: the profile
    /// keeps the Argon2id cost of `environment` for every read and write of its
    /// key files. The default entries pass [`DraftEnvironment::for_open`]; a
    /// test passes the test cost of ADR 0002 section 2.3, which only a
    /// `test-support` build of `pigeon-crypto` can name.
    ///
    /// # Errors
    /// As [`ConfirmedIdentity::open_profile`].
    pub fn open_profile_in(
        self,
        database_path: &Path,
        password: &[u8],
        environment: DraftEnvironment,
    ) -> Result<DeviceIdentity, ProfileError> {
        self.open_profile_with_choice_in(
            database_path,
            password,
            FirstRunChoice::FollowSelection,
            environment,
        )
    }

    /// As [`ConfirmedIdentity::open_profile_with_choice`], in `environment`
    /// with `choice` as its first-run choice: the profile keeps the Argon2id
    /// cost of `environment` for every read and write of its key files.
    ///
    /// # Errors
    /// As [`ConfirmedIdentity::open_profile_with_choice`].
    pub fn open_profile_with_choice_in(
        self,
        database_path: &Path,
        password: &[u8],
        choice: FirstRunChoice,
        environment: DraftEnvironment,
    ) -> Result<DeviceIdentity, ProfileError> {
        let profile = Profile::open_or_create_with_seed_and_choice(
            database_path,
            password,
            &self.seed,
            choice,
            environment,
        )?;
        let registration_id = profile.device().registration_id();
        let account = Account::for_device(self.seed, profile.device_id(), registration_id);
        Ok(DeviceIdentity { account, profile })
    }
}

/// The identity of this device: the account (seed, device id, registration id)
/// and the profile that keeps its device key. No `Debug`, `Clone` or
/// `Serialize`.
pub struct DeviceIdentity {
    account: Account,
    profile: Profile,
}

/// Where and what to publish.
#[derive(Debug, Clone)]
pub struct PublishRequest {
    /// The node: a multiaddr ending in `/p2p/<peer-id>`.
    pub node_address: String,
    /// The networks the `IdentityDoc` lists, each a network id of 1 to 255 bytes.
    pub networks: Vec<Vec<u8>>,
    /// How many one-time prekeys to publish (0 to 100, one batch).
    pub one_time_prekeys: usize,
}

/// What a node took, and what the device must keep. No `Debug`, `Clone` or
/// `Serialize`: the private prekeys are secrets.
pub struct Published {
    /// The account the records belong to (public).
    pub account_id: [u8; 32],
    /// One-time prekeys now in the pool of the device on that node.
    pub one_time_prekeys_stored: u32,
    /// One-time prekeys of the batch that the node did not add.
    pub one_time_prekeys_rejected: u32,
    /// The private halves of the published prekeys. The profile keeps its own
    /// sealed copy; this one is for a caller that needs the keys now,
    /// and it is wiped when dropped.
    pub private_prekeys: PrivatePrekeys,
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
        Ok(Self { account, profile })
    }

    /// The public account id.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] if the identity key cannot be derived.
    pub fn account_id(&self) -> Result<[u8; 32], SdkError> {
        Ok(*self.account.account_id()?.as_bytes())
    }

    /// The tier that protects the root key of this device's profile, as its key
    /// file names it (ADR 0008 section 2.3): what a client tells the user after
    /// the creation, the T1 notice or the T2 banner.
    ///
    /// # Errors
    /// As [`Profile::key_protection`].
    pub fn key_protection(&self) -> Result<KeyProtection, ProfileError> {
        self.profile.key_protection()
    }

    /// Where the publication of this device's keys stands: a publication in
    /// progress and its node, when another node may take it over, and when the
    /// private keys of a replaced batch are wiped (spec section 1, decision row
    /// "Re-sign window and publication exits": the user sees the state).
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
        self.profile.published_records(&self.account.account_id()?)
    }

    /// Opens a connection to `request.node_address` and publishes through it
    /// ([`publish_through`](Self::publish_through)).
    ///
    /// # Errors
    /// [`SdkError`] when the node cannot be reached, refuses a record, or does
    /// not serve the records back.
    pub async fn publish<C: DirectoryConnector>(
        &self,
        connector: &C,
        request: &PublishRequest,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        let node = connector.connect_directory(&request.node_address).await?;
        self.publish_through(&mut DirectoryClient::new(node), request, clock)
            .await
    }

    /// Publishes the first `IdentityDoc`, `DeviceList`, bundle and one-time
    /// prekeys through `directory`, then reads the two records back.
    ///
    /// # Errors
    /// [`SdkError::Core`] if a record cannot be built, [`SdkError::Store`] if
    /// the profile cannot give or take the used prekey ids, cannot keep the
    /// private prekeys, already holds a set (`PrivatePrekeysAlreadyHeld`) or
    /// would go above the cap of held one-time prekeys (`HeldPrekeysOverCap`),
    /// or already holds own records that these would fork or go back from
    /// (`OwnRecordsNotNewer`) or that another handle wrote in between
    /// (`OwnRecordsChanged`), [`SdkError::OwnRecordInvalid`] if a record just
    /// signed does not verify for the account before it is stored,
    /// [`SdkError::Transport`] if the node refuses or fails,
    /// [`SdkError::NotServedBack`] if a record read back differs from the one
    /// published.
    pub async fn publish_through<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        request: &PublishRequest,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        // A removed device publishes nothing (ADR 0027 section 2.4). Checked
        // first, so a refused publication draws and keeps nothing.
        let _ = self.profile.refuse_sending_when_removed()?;
        let networks = network_ids(&request.networks)?;
        // Before an id is drawn, so a refused publication burns none.
        self.profile
            .check_room_for_publication(request.one_time_prekeys)?;
        let device_key = self.profile.device().auth_key();
        // The one product call of `first_records`: the first list has
        // one device and no tombstone, so a second path that signed it could
        // pass a fork of the own records for a first publication. The keep
        // below refuses a profile that already holds own records
        // (`OwnRecordsNotNewer`).
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site: the first records of a new account, signed once, here"
        )]
        let first = first_records(&self.account, device_key, networks, clock);
        let FirstRecords {
            identity_doc,
            device_list,
            device_bundle,
            mut private_prekeys,
        } = first?;
        // The predicate records each id it accepts, so an id another process
        // took meanwhile is drawn again. Recorded before the batch is
        // sent: an id recorded and never sent costs one of 2^24 values, an id
        // sent and not recorded could be drawn again after a sender was served
        // it (ADR 0014 section 2.6 rule 4).
        let claims = self.profile.prekey_id_claims()?;
        let batch = one_time_prekey_batch(
            &self.account,
            device_key,
            &mut private_prekeys,
            &directory.node_peer_id(),
            FIRST_VERSION,
            request.one_time_prekeys,
            &|id| claims.is_used(id),
        );
        // A store failure inside the predicate shows up as a failed draw; the
        // failure itself is the better error.
        claims.finish()?;
        let batch = batch?;
        let account = self.account.account_id()?;
        let account_id = *account.as_bytes();
        // Sealed and stored before the first byte leaves: a publication whose
        // private keys are not kept would publish keys nobody can use. The
        // ledger entry of the batch goes in the same transaction.
        self.profile
            .keep_first_keys(&private_prekeys, &directory.node_peer_id(), &batch)
            .map_err(custody_failure)?;
        // The exact signed bytes are stored too: signatures are
        // randomized, so records signed again at this version would be a fork
        // that every receiver reports. What is handed out later is read back
        // from the profile, never signed again.
        self.profile.keep_created_records(
            &account,
            &identity_doc,
            &device_list,
            &AccountCreation(()),
        )?;

        // The order of ADR 0014 section 2.4: the bundle and the prekeys are
        // accepted only after a `DeviceList` that lists the device. One
        // refusal per send (ADR 0027 section 2.4).
        let permit = self.profile.refuse_sending_when_removed()?;
        directory
            .publish_record(RecordKind::IdentityDoc, identity_doc.clone(), permit)
            .await?;
        let permit = self.profile.refuse_sending_when_removed()?;
        directory
            .publish_record(RecordKind::DeviceList, device_list.clone(), permit)
            .await?;
        let permit = self.profile.refuse_sending_when_removed()?;
        directory.publish_bundle(device_bundle, permit).await?;
        let permit = self.profile.refuse_sending_when_removed()?;
        let receipt = directory.publish_prekeys(batch.clone(), permit).await?;
        self.profile
            .confirm_published_batch(&directory.node_peer_id(), &batch, receipt)
            .map_err(custody_failure)?;

        // The read-back compares and takes no bytes out: the first list was
        // just kept, so nothing is observed from it.
        if directory
            .fetch_record(FetchKind::IdentityDoc, account_id)
            .await?
            != identity_doc
            || !directory
                .fetch_device_list(account_id)
                .await?
                .is(&device_list)
        {
            return Err(SdkError::NotServedBack);
        }
        Ok(Published {
            account_id,
            one_time_prekeys_stored: receipt.stored,
            one_time_prekeys_rejected: receipt.rejected,
            private_prekeys,
        })
    }
}

/// The SDK's error for a failed write of the custody ledger: the store's own, a
/// damaged ledger as itself, or else the records changed under the call.
#[expect(
    clippy::needless_pass_by_value,
    reason = "a `map_err` function: the store error is moved out of the variant"
)]
fn custody_failure(error: crate::profile::ProfileError) -> SdkError {
    match error {
        crate::profile::ProfileError::Store(store) => SdkError::Store(store),
        crate::profile::ProfileError::CustodyLedgerMalformed => SdkError::CustodyLedgerMalformed,
        _ => SdkError::Store(pigeon_store::error::StoreError::Prekey(
            pigeon_store::error::PrekeyError::PrivatePrekeysChanged,
        )),
    }
}

#[cfg(test)]
mod tests;
