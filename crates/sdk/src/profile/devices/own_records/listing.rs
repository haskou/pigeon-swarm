// SPDX-License-Identifier: AGPL-3.0-only
//! The unconfirmed mark of a recovery from the seed (ADR 0025 section 2.8.4,
//! recovery, and risk R17).
//!
//! A recovery signs a `DeviceList` that lists the profile's own permanent key,
//! keeps it and publishes it. A list it sent may have reached a node unnoticed,
//! so the profile's listing is unconfirmed. The mark is written in the first
//! keep ([`Profile::keep_first_unconfirmed_records`]) before the first request
//! leaves, so it is the fact "a request may have left"; no error variant
//! changes it. Only [`Profile::confirm_listing`] clears it, on a verified
//! served list that shows this key as the only non-revoked holder of its id.
//! While set, and while a profile a recovery made has kept no list yet (the
//! recovery ended before its first keep, so no node lists the device), the
//! profile opens only for the recovery that made it
//! ([`OpenMode::OpenUnconfirmed`](crate::profile::OpenMode::OpenUnconfirmed)),
//! else with
//! [`ProfileError::ListingUnconfirmed`](crate::profile::ProfileError::ListingUnconfirmed).

use pigeon_core::own_list::{
    VerifiedOwnList,
    standing::{Standing, standing_of},
};
use pigeon_crypto::{
    account::AccountId,
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{
            DeviceSet, VerifiedDeviceList,
            observation::intended::{IntendedDeviceList, KeptDeviceList},
        },
    },
};
use pigeon_store::own_records::{self, Observed};

use super::PublishedRecords;
use crate::{
    error::{RecordCause, SdkError},
    profile::{
        Profile,
        devices::{own_observation::ByteKeep, recovery_mark},
    },
};

impl Profile {
    /// Whether the unconfirmed mark is set: the listing of this profile's key
    /// is not yet shown by a verified list a node serves. Errors: `Store` with
    /// `OwnRecordsMalformed` (nothing is rewritten over it) or `Sqlite`.
    pub(crate) fn listing_unconfirmed(&self) -> Result<bool, SdkError> {
        Ok(own_records::load(&self.database)?.is_some_and(|records| records.listing_unconfirmed()))
    }

    /// Whether this profile kept a `DeviceList` of its own: a request that
    /// carries one may have left the device. This persisted fact decides
    /// between removing a recovery profile and keeping it, never the error
    /// variant the recovery ended with. Errors: as
    /// [`Profile::listing_unconfirmed`].
    pub(crate) fn has_kept_records(&self) -> Result<bool, SdkError> {
        Ok(own_records::load(&self.database)?.is_some())
    }

    /// As [`Profile::keep_published_records`], for the very first keep of a
    /// recovery: the records are stored **with the unconfirmed mark** in the
    /// same compare-and-swap, before the first request. Errors: as there;
    /// `OwnRecordsChanged` when the profile holds records already.
    pub(crate) fn keep_first_unconfirmed_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<(), SdkError> {
        self.keep_byte_records(
            account_id,
            identity_doc,
            ByteKeep::RecoveryFirst(device_list),
        )
    }

    /// As [`Profile::keep_first_unconfirmed_records`], for the list the first
    /// listing round of a recovery signed: returns the kept list, the only
    /// form that is published.
    pub(crate) fn keep_first_unconfirmed_list(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        signed: IntendedDeviceList,
    ) -> Result<KeptDeviceList, SdkError> {
        let kept = signed.without_exemption();
        self.keep_first_unconfirmed_records(account_id, identity_doc, kept.bytes())?;
        Ok(kept)
    }

    /// Whether `served`, a verified `DeviceList` a node serves, shows this
    /// profile's key listed alone under its id **in the join of the kept list
    /// and the served one** (ADR 0025 2.8.4, point 2, case 4 after cases 1 to
    /// 3); the served list alone is not enough. With no kept records it
    /// decides. Errors: `published_records`', `PeerRecord` (`DeviceListFull`).
    pub(crate) fn listing_confirmable(
        &self,
        account_id: &AccountId,
        served: &VerifiedDeviceList,
    ) -> Result<bool, SdkError> {
        let own_key = self.signer().public_key()?;
        let alone = |devices: &DeviceSet| {
            standing_of(devices, self.crypto_device_id(), &own_key) == Standing::Alone
        };
        if !alone(served.devices()) {
            return Ok(false);
        }
        match self.published_records_crypto(account_id)? {
            Some(kept) => Ok(alone(
                &kept
                    .device_list_crypto()
                    .devices()
                    .merge(served.devices())?,
            )),
            None => Ok(true),
        }
    }

    /// Clears the unconfirmed mark on the strength of `served`, a verified
    /// `DeviceList` a node serves, and keeps the kept records: **confirmation
    /// does not lower the kept version**. Only a list for which
    /// [`Profile::listing_confirmable`] holds confirms; its bytes are then
    /// observed under `keys` (ADR 0027 section 2.2).
    pub(crate) fn confirm_listing(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        served: &VerifiedOwnList,
    ) -> Result<(), SdkError> {
        if !self.listing_confirmable(account_id, served.list())? {
            return Err(SdkError::OwnRecordInvalid(RecordCause(
                RecordError::UnknownDevice,
            )));
        }
        pigeon_store::account_binding::check_bound(&self.database, account_id)?;
        let held = own_records::load(&self.database)?;
        let Some(held) = held.filter(own_records::OwnRecords::listing_unconfirmed) else {
            return self.observe_received_own_list(account_id, keys, served.bytes());
        };
        // The baseline of the observed set is the last list the recovery kept
        // (ADR 0027 section 2.6, "Recovery from the seed"); it is written in
        // the transaction that confirms the listing, so a confirmed profile
        // always has its anchor. The served list is observed after the own
        // records are replaced: their writer checks the baseline transition
        // against the stored set.
        let kept = PublishedRecords::from_record(account_id, &held)?;
        let change = self.transact(|transaction| {
            let baseline =
                self.write_recovery_baseline(transaction, account_id, kept.device_list_crypto())?;
            // The list stays as it is: only the mark clears.
            let observed = baseline.as_ref().map_or(Observed::SameList, Observed::List);
            own_records::replace_in(
                transaction,
                Some(&held),
                &held.clone().with_confirmed_listing(),
                observed,
            )?;
            self.observe_received_own_list_in(transaction, account_id, keys, served.bytes())
                .map(|observed| observed.change)
        })?;
        self.report(change);
        Ok(())
    }

    /// Refuses a profile whose listing is unconfirmed: it is not a usable
    /// identity (no send, receive, linking or revocation). Errors:
    /// `ProfileError::ListingUnconfirmed` when the mark is set, or when a
    /// recovery made the profile and it kept no list;
    /// `ProfileError::StoredRecordMalformed` (`RecoveryMark`) and
    /// `ProfileError::Store` when a record is damaged.
    pub(crate) fn refuse_unconfirmed_listing(&self) -> Result<(), crate::profile::ProfileError> {
        refuse_unconfirmed_listing(&self.database)
    }
}

/// As [`Profile::refuse_unconfirmed_listing`], on a database that is not yet
/// wrapped in a [`Profile`] (the check of every open).
pub(in crate::profile) fn refuse_unconfirmed_listing(
    database: &pigeon_store::database::Database,
) -> Result<(), crate::profile::ProfileError> {
    let unconfirmed = match own_records::load(database)? {
        Some(records) => records.listing_unconfirmed(),
        // A first or a linked device also keeps no list for a while; only a
        // recovery that ended before its first keep is refused.
        None => recovery_mark::is_set(database)?,
    };
    if unconfirmed {
        Err(crate::profile::ProfileError::ListingUnconfirmed)
    } else {
        Ok(())
    }
}
