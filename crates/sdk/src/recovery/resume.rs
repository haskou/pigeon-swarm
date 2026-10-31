// SPDX-License-Identifier: AGPL-3.0-only
//! Going on with a recovery that stopped after its `DeviceList` was taken (cards
//! PS-693 and PS-733; ADR 0025 section 2.8.4, the recovery paragraph, point 2
//! case 4).

use std::path::Path;

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;

use super::{
    activate::{Recovered, publish_device_keys},
    candidate::RecoveryCandidate,
    error::RecoveryError,
};
use crate::{
    directory::DirectoryClient, error::SdkError, identity::DeviceIdentity,
    port::DirectoryConnector, profile::Profile,
};

impl RecoveryCandidate {
    /// Goes on with a recovery whose `DeviceList` v+1 the node already holds:
    /// opens the profile the earlier [`activate`](Self::activate) kept at
    /// `database_path` and publishes its bundle and `one_time_prekeys`
    /// one-time prekeys, the two steps that were left.
    ///
    /// **Nothing is signed.** The list is not published again, the device keeps
    /// the id its profile was made with (the candidate's own
    /// [`device_id`](Self::device_id) is not asked: the node's list already
    /// holds the device, so the lowest free id is a later one), and no
    /// `DeviceList` of any version is built. The rule of spec section 3.2 that
    /// every signature of a `DeviceList` is gated therefore does not apply.
    ///
    /// The list the candidate fetched ([`begin_recovery`](super::begin_recovery))
    /// must name the key of the profile as the active holder of the profile's
    /// device id **and no other key that is not revoked under that id**; that
    /// check comes first and sends nothing. A smaller key under the same id
    /// is a standby key beside the profile's, which the profile would shadow
    /// for good (ADR 0011 section 2.6 point 4), so it is the case ADR 0025
    /// 2.8.4 point 2 decides before this one (case 3: the key of the profile
    /// is to be revoked), not a confirmation. A profile that
    /// holds its private prekeys already (the bundle step was started, or the
    /// recovery is complete) is refused before any request, as `activate`
    /// refuses a second set.
    ///
    /// A profile whose listing is unconfirmed (the mark of ADR 0025 2.8.4,
    /// point 1) is opened for this call, and the list the candidate fetched
    /// confirms it (case 4): the mark is cleared on that verified list before
    /// anything is published, but only when the **join** of the kept list and
    /// that list shows the key alone under its id. A kept list that revokes the
    /// key (a giving up whose publication did not settle) is case 2, not a
    /// confirmation: the resume refuses, and the gated
    /// [`finish`](Self::finish) decides. Any other list is not a confirmation
    /// either, and the profile stays marked.
    ///
    /// The profile is never removed by this call, whatever the outcome.
    ///
    /// # Errors
    /// [`RecoveryError::Profile`] when there is no profile at the path
    /// (`StoreError::NoProfile`), the password is wrong, or the profile belongs
    /// to another account (`AccountMismatch`);
    /// [`RecoveryError::ListingNotConfirmed`] when the node's list does not
    /// name this device as the only non-revoked holder of its id (it is
    /// missing, revoked, a standby key beside another, or the id is held by a
    /// larger key); [`RecoveryError::Sdk`] for a profile that
    /// already holds private prekeys (`PrivatePrekeysAlreadyHeld`), the
    /// transport, the bundle and the prekeys.
    pub async fn resume<C: DirectoryConnector>(
        self,
        connector: &C,
        database_path: &Path,
        password: &[u8],
        one_time_prekeys: usize,
        clock: &dyn Clock,
    ) -> Result<Recovered, RecoveryError> {
        let profile = Profile::open_unconfirmed_with_seed(database_path, password, &self.seed)?;
        if !profile.listing_confirmable(&self.account_id, self.list.list())? {
            return Err(RecoveryError::ListingNotConfirmed);
        }
        profile.confirm_listing(&self.account_id, self.identity_doc.keys(), &self.list)?;
        let device_list_version = self.list_version();
        profile
            .check_room_for_publication(one_time_prekeys)
            .map_err(SdkError::from)?;
        let account = Account::for_device(
            self.seed,
            profile.device_id(),
            profile.device().registration_id(),
        );
        let node = connector.connect_directory(&self.node_address).await?;
        let mut directory = DirectoryClient::new(node);
        let published = publish_device_keys(
            &mut directory,
            &account,
            profile.device().auth_key(),
            &profile,
            one_time_prekeys,
            clock,
        )
        .await?;
        Ok(Recovered {
            identity: DeviceIdentity::from_parts(account, profile)?,
            published,
            device_list_version,
        })
    }
}
