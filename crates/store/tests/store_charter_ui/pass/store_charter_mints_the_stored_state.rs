// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `store_charter_*` cases: the store mints a charter with
//! the one constant constructor and hands it to the two raw constructors of the
//! stored state of a contact, whose last argument is `&StoreCharter` (ADR 0011
//! section 2.6.7). The constructors are only named, never run.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::reload::{StoredReloadState, StoredRevocations};
use pigeon_store_charter::StoreCharter;

type Pairs = Vec<(DeviceId, DeviceAuthPublicKey)>;
type AddedAt = Vec<(DeviceAuthPublicKey, u64)>;

const CHARTER: StoreCharter = StoreCharter::mint();

fn revocations(account_id: &AccountId) -> Result<StoredRevocations, RecordError> {
    StoredRevocations::from_store(account_id, Vec::new(), &CHARTER)
}

fn reload_state(account_id: &AccountId) -> Result<StoredReloadState, RecordError> {
    StoredReloadState::from_store(account_id, Vec::new(), None, 0, 0, Vec::new(), &CHARTER)
}

fn main() {
    let exact: fn(&AccountId, Pairs, &StoreCharter) -> Result<StoredRevocations, RecordError> =
        StoredRevocations::from_store;
    let exact_state: fn(
        &AccountId,
        Pairs,
        Option<(Pairs, Pairs)>,
        u64,
        u32,
        AddedAt,
        &StoreCharter,
    ) -> Result<StoredReloadState, RecordError> = StoredReloadState::from_store;
    let _ = (revocations, reload_state, exact, exact_state);
}
