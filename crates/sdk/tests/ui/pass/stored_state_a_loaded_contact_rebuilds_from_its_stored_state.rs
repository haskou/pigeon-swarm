// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `stored_state_*` and `store_charter_*` cases: the SDK
//! names the stored types and rebuilds a contact list from the state the store
//! read, with the exact signatures of ADR 0011 section 2.6.7. Nothing runs.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::device_list::reload::{StoredReloadState, StoredRevocations};
use pigeon_store::contacts::{ContactRecord, Tombstone};

type Rebuilt = Result<VerifiedDeviceList, RecordError>;

fn reload(newest: &VerifiedDeviceList, record: &ContactRecord) -> Rebuilt {
    newest.restricted_to_allowed_pairs(record.reload_state())
}

fn readd(newest: &VerifiedDeviceList, tombstone: &Tombstone) -> Rebuilt {
    newest.with_trusted_revocations(tombstone.revocations())
}

fn main() {
    let trusted: fn(&VerifiedDeviceList, &StoredRevocations) -> Rebuilt =
        VerifiedDeviceList::with_trusted_revocations;
    let restricted: fn(&VerifiedDeviceList, &StoredReloadState) -> Rebuilt =
        VerifiedDeviceList::restricted_to_allowed_pairs;
    let held: fn(&ContactRecord) -> &StoredReloadState = ContactRecord::reload_state;
    let deleted: fn(&Tombstone) -> &StoredRevocations = Tombstone::revocations;
    let revocations: fn(&StoredReloadState) -> &StoredRevocations = StoredReloadState::revocations;
    let account: fn(&StoredRevocations) -> &AccountId = StoredRevocations::account_id;
    let _ = (
        reload,
        readd,
        trusted,
        restricted,
        held,
        deleted,
        revocations,
        account,
    );
}
