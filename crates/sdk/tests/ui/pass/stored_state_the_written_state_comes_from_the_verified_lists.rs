// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `stored_state_contact_record_*` cases: the one writer of
//! the stored state of a contact takes the state that `pigeon-crypto` derives
//! from the joined list and the newest list (ADR 0011 section 2.6.7). Nothing
//! runs.
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
use pigeon_store::contacts::ContactRecord;
use pigeon_store::error::StoreError;

fn write(
    record: ContactRecord,
    joined: &VerifiedDeviceList,
    newest: &VerifiedDeviceList,
) -> Result<ContactRecord, Box<dyn std::error::Error>> {
    Ok(record.with_reload_state(joined.reload_state(newest)?)?)
}

fn main() {
    let derive: fn(
        &VerifiedDeviceList,
        &VerifiedDeviceList,
    ) -> Result<StoredReloadState, RecordError> = VerifiedDeviceList::reload_state;
    let writer: fn(ContactRecord, StoredReloadState) -> Result<ContactRecord, StoreError> =
        ContactRecord::with_reload_state;
    let _ = (write, derive, writer);
}
