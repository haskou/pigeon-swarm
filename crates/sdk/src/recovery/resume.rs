// SPDX-License-Identifier: AGPL-3.0-only
//! Going on with a recovery that stopped after its `DeviceList` was taken (cards
//! PS-693, PS-733 and PS-738; ADR 0025 section 2.8.4, the recovery paragraph,
//! point 2 case 4).

use std::path::Path;

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;

use super::{
    activate::Recovered,
    candidate::RecoveryCandidate,
    error::RecoveryError,
    publication::{KeysRequest, publish_device_keys, to_publish},
};
use crate::{
    directory::DirectoryClient, identity::DeviceIdentity, port::DirectoryConnector,
    profile::Profile,
};

impl RecoveryCandidate {
    /// Goes on with a recovery whose `DeviceList` v+1 the node already holds:
    /// opens the profile the earlier [`activate`](Self::activate) kept at
    /// `database_path` and publishes its bundle and one-time prekeys, the steps
    /// that were left.
    ///
    /// **Nothing is signed that was signed before, and no `DeviceList` is.**
    /// The list is not published again, the device keeps the id its profile was
    /// made with (the candidate's own [`device_id`](Self::device_id) is not
    /// asked: the node's list already holds the device, so the lowest free id is
    /// a later one), and no `DeviceList` of any version is built. The rule of
    /// spec section 3.2 that every signature of a `DeviceList` is gated
    /// therefore does not apply.
    ///
    /// # The bundle step
    /// The signed bundle and batch are written to the profile (the record
    /// `publication.pending.v1`) and the private prekeys are sealed before the
    /// first request of the step leaves, so a stop at any point is finished by
    /// sending **the same bytes** again, which the node answers as applied
    /// (ADR 0014 sections 2.6 and 2.9). So:
    /// - a profile whose step never started signs the bundle and a batch of
    ///   `one_time_prekeys` keys and publishes them;
    /// - a profile whose step had started (a refused or lost request, a stop
    ///   between the two) sends its kept bundle and batch again, signs nothing,
    ///   draws no prekey id and **ignores `one_time_prekeys`**; the private
    ///   halves it returns are the ones the kept batch names;
    /// - a profile that published already (its private prekeys are held and no
    ///   publication is pending) is refused before any request, as `activate`
    ///   refuses a second set;
    /// - a publication that was signed for another node than the candidate's
    ///   is refused with [`RecoveryError::PublicationForAnotherNode`], which
    ///   names that node and the time from which this one is served; the batch
    ///   is signed for one node only. At or after 24 hours from the first such
    ///   refusal (on `clock`), the resume verifies the list this node serves,
    ///   signs a fresh batch for it and sends the kept bundle bytes; the
    ///   private keys of the kept batch are wiped at an open 30 days after
    ///   (ADR 0014 section 2.9, exit O1);
    /// - a resend that the node answers `STALE` after a purge (the key was
    ///   displaced and purged, and the node holds a floor above the kept
    ///   bundle) is signed again, once per message: the kept bundle above the
    ///   floor the node reports and a new batch of new one-time keys, only when
    ///   the floor is at most 1 024 above the highest number the device signed
    ///   (`publication.signed.v1`). Beyond that window, or when the node
    ///   answers `STALE` to the bytes signed again, the call fails with
    ///   `ProfileError::PublicationNodeFault` (as [`RecoveryError::Profile`]),
    ///   which names the node and the cause; nothing is signed or written for
    ///   that answer, and the exit is never taken by it. Any other refusal (a
    ///   key no longer active) signs nothing and keeps the publication and the
    ///   profile. A floor beyond the window means a restored copy of a key that
    ///   went on, or a node that reports a floor it does not hold: the user
    ///   decides with [`preview_stuck_publication`](Self::preview_stuck_publication)
    ///   and [`give_up_stuck_publication`](Self::give_up_stuck_publication)
    ///   (ADR 0014 section 2.9).
    ///
    /// The profile must be one a recovery made; the profile of a linked new
    /// device, or of a first device, is refused with
    /// [`RecoveryError::NotARecoveryLeftover`] before anything else, since a
    /// profile that no recovery made never passed the floor of the listing.
    ///
    /// # The listing
    /// The list the candidate fetched ([`begin_recovery`](super::begin_recovery))
    /// must name the key of the profile as the active holder of the profile's
    /// device id **and no other key that is not revoked under that id**; that
    /// check comes first and sends nothing. A smaller key under the same id
    /// is a standby key beside the profile's, which the profile would shadow
    /// for good (ADR 0011 section 2.6, merge list, point 4), so it is the case ADR 0025
    /// 2.8.4 point 2 decides before this one (case 3: the key of the profile
    /// is to be revoked), not a confirmation.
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
    /// The order, in one place: open; the recovery's own mark; the listing is
    /// confirmable; the publication state (a published profile and a damaged
    /// record are refused here); confirm the listing; connect; a kept
    /// publication is checked against the node and the removed state; a fresh
    /// one is signed and kept; send. The profile is never removed by this call,
    /// whatever the outcome.
    ///
    /// # Errors
    /// [`RecoveryError::Profile`] when there is no profile at the path
    /// (`KeyFileError::NoProfile`), the password is wrong, the profile belongs
    /// to another account (`AccountMismatch`) or its publication record is
    /// damaged (`PendingPublicationMalformed`);
    /// [`RecoveryError::NotARecoveryLeftover`] for a profile no recovery made;
    /// [`RecoveryError::ListingNotConfirmed`] when the node's list does not
    /// name this device as the only non-revoked holder of its id (it is
    /// missing, revoked, a standby key beside another, or the id is held by a
    /// larger key); [`RecoveryError::PublicationForAnotherNode`] inside the
    /// 24 hours;
    /// [`RecoveryError::Sdk`] for a profile that published already
    /// (`PrivatePrekeysAlreadyHeld`), a removed device, the transport, the
    /// bundle and the prekeys.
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
        if !profile.listing_confirmable(&self.account_id, self.list.list())? {
            return Err(RecoveryError::ListingNotConfirmed);
        }
        // Before the listing is confirmed and before any connection: a profile
        // that published already, or a damaged record, ends here.
        let what = to_publish(&profile)?;
        profile.confirm_listing(&self.account_id, self.identity_doc.keys(), &self.list)?;
        let device_list_version = self.list_version();
        let account = Account::for_device(
            self.seed,
            profile.device_id(),
            profile.device().registration_id(),
        );
        let node = connector.connect_directory(&self.node_address).await?;
        let mut directory = DirectoryClient::new(node);
        let published = publish_device_keys(
            &mut directory,
            &profile,
            what,
            &KeysRequest {
                account: &account,
                keys: self.identity_doc.keys(),
                node_address: &self.node_address,
                one_time_prekeys,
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
