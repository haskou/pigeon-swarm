// SPDX-License-Identifier: AGPL-3.0-only
//! The one keep of a first publication (ADR 0014 section 2.9.1): the `IdentityDoc` and
//! `DeviceList` with the baseline of the observed set, the signed bundle and batch
//! (`publication.pending.v1`), the signed counter, the sealed private prekeys and the ledger
//! entry are written in one transaction before the first request leaves, so a stop leaves all
//! of them or none.

use pigeon_crypto::{account::AccountId, clock::Clock, prekeys::PrivatePrekeys};
use pigeon_proto::directory::PrekeyBatch;
#[cfg(test)]
use pigeon_proto::identity_records::NetworkId;

use super::{PendingPublication, PendingWrite, publication_stamp_seconds};
#[cfg(test)]
use super::{
    Refill,
    custody::StoredLedger,
    refill::{RefillError, Refilled},
};
#[cfg(test)]
use crate::profile::PrekeyStep;
#[cfg(test)]
use crate::{directory::DirectoryClient, port::DirectoryNode};
use crate::{
    directory::PrekeyReceipt,
    error::SdkError,
    identity::{AccountCreation, custody_failure},
    profile::{Profile, ProfileError, StoredRecord},
};

/// One whole refill: its result, and whether a batch reached the node; tests only.
#[cfg(test)]
pub(crate) struct Attempt {
    pub(crate) result: Result<Refilled, RefillError>,
    pub(crate) reached: bool,
}

/// What a first publication keeps: public records and signed messages, and the private
/// halves of the keys they offer.
pub(crate) struct FirstKeep<'a> {
    /// The account of the records.
    pub(crate) account_id: &'a AccountId,
    /// The signed `IdentityDoc`, as sent.
    pub(crate) identity_doc: &'a [u8],
    /// The signed `DeviceList`, as sent.
    pub(crate) device_list: &'a [u8],
    /// The signed bundle and batch and the node they are signed for.
    pub(crate) pending: &'a PendingPublication,
    /// The private halves of the batch and of the static pair of the bundle.
    pub(crate) private_prekeys: &'a PrivatePrekeys,
}

impl Profile {
    /// Keeps `first` in one transaction; the witness of the creation is the only way in.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot be written, already holds a set of private
    /// prekeys (`PrivatePrekeysAlreadyHeld`) or other own records (`OwnRecordsNotNewer`,
    /// `OwnRecordsChanged`); [`SdkError::KeptFirstRecordsDoNotMatch`] for a publication that does
    /// not encode; [`SdkError::CustodyLedgerMalformed`]; [`SdkError::OwnRecordInvalid`].
    pub(crate) fn keep_first_publication(
        &self,
        first: &FirstKeep<'_>,
        creation: &AccountCreation,
    ) -> Result<(), SdkError> {
        let pending_write =
            PendingWrite::read(self, first.pending).map_err(kept_publication_failure)?;
        let keys = self
            .first_keys_to_keep(
                first.private_prekeys,
                first.pending.node_peer_id(),
                first.pending.messages().1,
            )
            .map_err(kept_publication_failure)?;
        self.keep_created_records_with(
            first.account_id,
            first.identity_doc,
            first.device_list,
            creation,
            |transaction| {
                pending_write.put_in(transaction, first.pending)?;
                keys.put_in(self, transaction, first.private_prekeys)?;
                Ok(())
            },
        )
    }
}

impl Profile {
    /// Ends a first publication that a node took and served back: confirms the batch in the
    /// ledger from what the node reported, then deletes the pending record and its first
    /// refusal. This runs after the read-back (a lost read-back confirms nothing and keeps the
    /// state unconfirmed). A clock at or before 1970 leaves the state as it was.
    ///
    /// # Errors
    /// [`SdkError::ClockUnusable`]; those of [`kept_publication_failure`].
    pub(crate) fn finish_first_publication(
        &self,
        node_peer_id: &[u8],
        batch: &PrekeyBatch,
        receipt: PrekeyReceipt,
        clock: &dyn Clock,
    ) -> Result<(), SdkError> {
        let finished_at = publication_stamp_seconds(clock)?;
        self.confirm_published_batch(node_peer_id, batch, receipt)
            .map_err(kept_publication_failure)?;
        self.finish_publication(finished_at)
            .map_err(kept_publication_failure)
    }
}

/// The SDK's error for a failed read or write of a kept publication: a publication that does not encode is
/// not one that matches, and every other failure is the custody ledger's.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`ProfileError` is an error enum, not a state: the named variant maps and every other one goes to the custody mapping"
)]
pub(crate) fn kept_publication_failure(error: ProfileError) -> SdkError {
    match error {
        ProfileError::StoredRecordMalformed(StoredRecord::PendingPublication) => {
            SdkError::KeptFirstRecordsDoNotMatch
        }
        other => custody_failure(other),
    }
}

#[cfg(test)]
impl Profile {
    /// Removes the private half of the held one-time prekey `id`, as a first message that
    /// spent it does; tests only.
    pub(crate) fn spend_held_one_time_prekey(&self, id: u32) {
        let mut held = self
            .vault
            .sealed_prekeys(
                &self.database,
                self.signer.registration_id(),
                self.device_id,
            )
            .unwrap()
            .unwrap();
        assert!(held.prekeys.remove_one_time_prekey(id));
        self.vault
            .replace_prekeys(
                &self.database,
                self.signer.registration_id(),
                self.device_id,
                &held.sealed,
                &held.prekeys,
            )
            .unwrap();
    }

    /// Whether the ledger holds a batch signed for `peer_id` that no answer of the node
    /// confirmed; tests only.
    pub(crate) fn batch_unconfirmed_for_tests(&self, peer_id: &[u8]) -> bool {
        let held = self.held_one_time_prekey_ids().unwrap();
        StoredLedger::read(&self.database, &held)
            .unwrap()
            .ledger
            .nodes()
            .iter()
            .filter(|node| node.peer_id == peer_id)
            .flat_map(|node| &node.batches)
            .any(|batch| !batch.confirmed)
    }

    /// The prekey steps of one open at `directory` (the static step, then the refill), which a
    /// front end runs after the unlock; tests only.
    pub(crate) async fn keep_prekeys_for_tests<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        network: &NetworkId,
    ) -> PrekeyStep {
        let mut step = PrekeyStep::default();
        let used = self.use_for_tests(network.as_bytes());
        self.keep_prekeys(directory, &used, &mut step).await;
        step
    }

    /// One whole refill at `directory`; tests only.
    pub(crate) async fn refill_for_tests<N: DirectoryNode>(
        &self,
        network: &NetworkId,
        directory: &mut DirectoryClient<N>,
    ) -> Attempt {
        let mut reached = false;
        let used = self.use_for_tests(network.as_bytes());
        let result = self
            .refill_one_time_prekeys(&used, directory, &mut Refill::default(), &mut reached)
            .await;
        Attempt { result, reached }
    }
}
