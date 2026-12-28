// SPDX-License-Identifier: AGPL-3.0-only
//! Going on with a recovery that stopped after its `DeviceList` was taken (ADR 0025 section 2.8.4,
//! the recovery paragraph, point 2 case 4).

use std::path::Path;

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;

use super::{
    activate::Recovered,
    candidate::RecoveryCandidate,
    error::RecoveryError,
    publication::{KeysRequest, publish_device_keys, to_publish},
    removed::refuse_published,
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identity::DeviceIdentity,
    port::{DirectoryConnector, NetworkEntry},
    profile::Profile,
};

impl RecoveryCandidate {
    /// Goes on with a recovery whose `DeviceList` v+1 the node already holds: opens the profile the
    /// earlier [`activate`](Self::activate) kept at `database_path` and publishes its bundle and
    /// one-time prekeys, the steps that were left.
    ///
    /// **Nothing is signed that was signed before, and no `DeviceList` is.** The list is not
    /// published again, the device keeps the id its profile was made with (the candidate's own
    /// [`device_id`](Self::device_id) is not asked: the node's list already holds the device, so
    /// the lowest free id is a later one), and no `DeviceList` of any version is built, so the rule
    /// of spec section 3.2 that every signature of a `DeviceList` is gated does not apply. The
    /// bundle step is that of `recovery::publication`: a stop at any point is finished by sending
    /// the same bytes again, and `one_time_prekeys` is ignored for a publication that had started.
    ///
    /// The profile must be one a recovery made; the profile of a linked new device, or of a first
    /// device, is refused with [`RecoveryError::NotARecoveryLeftover`] before anything else, since
    /// a profile that no recovery made never passed the floor of the listing.
    ///
    /// The list the candidate fetched ([`begin_recovery`](super::begin_recovery)) must name the key
    /// of the profile as the active holder of the profile's device id **and no other key that is
    /// not revoked under that id**; that check comes before anything is sent. A smaller key under
    /// the same id is a standby key beside the profile's, which the profile would shadow for good
    /// (ADR 0011 section 2.6, merge list, point 4): ADR 0025 2.8.4 point 2 decides it before this
    /// call (case 3: the key of the profile is to be revoked), it is not a confirmation. A profile
    /// whose listing is unconfirmed (the mark of ADR 0025 2.8.4, point 1) is opened for this call,
    /// and the list confirms it (case 4) only when the **join** of the kept list and that list
    /// shows the key alone under its id: the mark is cleared on that verified list before anything
    /// is published. A kept list that revokes the key (a giving up whose publication did not
    /// settle) is case 2: the resume refuses and the gated [`finish`](Self::finish) decides. Any
    /// other list is not a confirmation either, and the profile stays marked. The profile is never
    /// removed by this call, whatever the outcome.
    ///
    /// A profile whose listing was confirmed earlier observes that list before anything is decided
    /// (ADR 0027 section 2.2). When the list revokes the key, the device was removed from the
    /// account, and [`delete_removed_device_profile`](Self::delete_removed_device_profile) is the
    /// way out. A removal this profile learned before stops the call at a node with an older list.
    ///
    /// # Errors
    /// [`RecoveryError::Profile`] when there is no profile at the path
    /// (`KeyFileError::NoProfile`), the password is wrong, the profile belongs
    /// to another account (`AccountMismatch`) or its publication record is
    /// damaged (`StoredRecordMalformed` of the `PendingPublication` record);
    /// [`RecoveryError::NotARecoveryLeftover`] for a profile no recovery made;
    /// [`RecoveryError::DeviceRemoved`] when the listing was confirmed and the
    /// node's list revokes the key of this device;
    /// [`RecoveryError::ListingNotConfirmed`] when the node's list does not
    /// name this device as the only non-revoked holder of its id (it is
    /// missing, a standby key beside another, the id is held by a larger key, or
    /// the key is revoked while the listing is unconfirmed), or when the profile
    /// kept no list of its own;
    /// [`RecoveryError::PublicationForAnotherNode`] inside the 24 hours;
    /// [`RecoveryError::Sdk`] for a profile that published already
    /// (`PrivatePrekeysAlreadyHeld`), a removal that this profile kept and the
    /// node's list does not show (`OwnDeviceRemoved`), the transport, the bundle
    /// and the prekeys.
    pub async fn resume<C: DirectoryConnector>(
        self,
        connector: &C,
        database_path: &Path,
        password: &[u8],
        one_time_prekeys: usize,
        clock: &dyn Clock,
    ) -> Result<Recovered, RecoveryError> {
        let profile = Profile::open_unconfirmed_with_seed(
            database_path,
            password,
            &self.seed,
            &self.environment,
        )?;
        if !profile.made_by_recovery()? {
            return Err(RecoveryError::NotARecoveryLeftover);
        }
        // An unconfirmed listing is decided below: `finish` removes it on the same proof.
        if !profile.listing_unconfirmed()? {
            if self.shows_removed(&profile)? {
                refuse_published(&profile)?;
                return Err(RecoveryError::DeviceRemoved);
            }
            if profile.own_device_is_removed()? {
                return Err(SdkError::OwnDeviceRemoved.into());
            }
        }
        // A profile that kept no list sent none, so no list confirms it, and it
        // would open for nobody after its keys were published.
        if !profile.has_kept_records()?
            || !profile.listing_confirmable(&self.account_id, self.list.list())?
        {
            return Err(RecoveryError::ListingNotConfirmed);
        }
        // Before the listing is confirmed and before any connection: a profile
        // that published already, a damaged record, or a batch above the cap
        // ends here.
        let what = to_publish(&profile, one_time_prekeys)?;
        profile.confirm_listing(&self.account_id, self.identity_doc.keys(), &self.list)?;
        let device_list_version = self.list_version();
        let account = Account::for_device(
            self.seed,
            profile.crypto_device_id(),
            profile.signer().registration_id(),
        );
        let node = connector
            .connect_directory(NetworkEntry::public(), &self.node_address)
            .await?;
        let mut directory = DirectoryClient::new(node);
        let published = publish_device_keys(
            &mut directory,
            &profile,
            what,
            &KeysRequest {
                account: &account,
                keys: self.identity_doc.keys(),
                node_address: &self.node_address,
                clock,
            },
        )
        .await?;
        Ok(Recovered {
            identity: DeviceIdentity::from_parts(account, profile)?,
            published,
            device_list_version,
        })
    }
}
