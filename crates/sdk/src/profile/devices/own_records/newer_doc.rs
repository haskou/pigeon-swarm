// SPDX-License-Identifier: AGPL-3.0-only
//! The kept `IdentityDoc` gives way to a newer one of the account (ADR 0025 section 10).
//!
//! The document changes and the kept `DeviceList` stays as it is, so nothing is observed here and
//! no offered key is touched. A network that the document adds may have to hear of a revocation:
//! it enters the record of `devices::revocation_reach` in the same transaction, so a crash cannot
//! leave a known network that nobody tells.
//!
//! A publication of the list reads the kept document before its requests, and a check can replace
//! it meanwhile: [`PublishedRecords::with_no_older_doc`] keeps the newer one in that keep.

use std::collections::BTreeSet;

use pigeon_core::own_doc::VerifiedOwnDoc;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    contacts::SignedRecord,
    error::{OwnRecordError, StoreError},
    own_records::{self, Observed, OwnRecords},
};

use super::PublishedRecords;
use crate::{error::SdkError, profile::Profile};

impl PublishedRecords {
    /// These records, with the document of `held` when that one is newer.
    pub(super) fn with_no_older_doc(mut self, held: Option<&Self>) -> Self {
        if let Some(held) = held
            && held.identity_doc.version() > self.identity_doc.version()
        {
            self.identity_doc = held.identity_doc.clone();
            self.identity_doc_bytes.clone_from(&held.identity_doc_bytes);
        }
        self
    }
}

impl Profile {
    /// Keeps `doc` in the place of `kept`, the document that the caller decided over. `joined` is a
    /// network that the account enters with this very document: no other device can have told it
    /// anything before.
    ///
    /// # Errors
    /// `OwnDeviceRemoved` for a removed device; `Store` with `OwnRecordsChanged` when the profile
    /// keeps another document than `kept` by now, with `OwnRecordsNotNewer` for one that is not
    /// newer; `OwnRecordInvalid`.
    pub(crate) fn replace_own_doc(
        &self,
        kept: &VerifiedOwnDoc,
        doc: &VerifiedOwnDoc,
        joined: Option<&NetworkId>,
    ) -> Result<(), SdkError> {
        let own_key = self.signer().public_key()?;
        self.transact(|transaction| {
            if self.own_device_is_removed_in(transaction, &own_key)? {
                return Err(SdkError::OwnDeviceRemoved);
            }
            // One connection: the read inside the transaction sees its writes.
            let held = own_records::load(&self.database)?
                .filter(|held| held.identity_doc().bytes() == kept.bytes())
                .ok_or(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))?;
            let signed = SignedRecord::new(doc.version(), doc.bytes().to_vec())?;
            let newer = OwnRecords::new(signed, held.device_list().clone());
            let newer = if held.listing_unconfirmed() {
                newer.with_unconfirmed_listing()
            } else {
                newer
            };
            own_records::replace_in(transaction, Some(&held), &newer, Observed::SameList)?;
            let known = kept.networks();
            let added = doc.networks().into_iter();
            let added = added.filter(|network| !network.is_public() && !known.contains(network));
            let (joined, learned) = added.partition(|network| joined == Some(*network));
            self.new_networks_may_lack_a_revocation(transaction, &learned, &joined)
        })
    }

    /// Another copy of the document names `networks`, which the kept one lacks, and only a
    /// signature joins the two. The kept one stays; each of `networks` waits for the revocations
    /// known here.
    ///
    /// # Errors
    /// `OwnRecordInvalid`, `Store`.
    pub(crate) fn networks_of_another_copy_may_lack_a_revocation(
        &self,
        networks: &BTreeSet<&NetworkId>,
    ) -> Result<(), SdkError> {
        let own_key = self.signer().public_key()?;
        self.transact(|transaction| {
            if self.own_device_is_removed_in(transaction, &own_key)? {
                return Ok(());
            }
            self.new_networks_may_lack_a_revocation(transaction, networks, &BTreeSet::new())
        })
    }
}

#[cfg(test)]
mod tests;
