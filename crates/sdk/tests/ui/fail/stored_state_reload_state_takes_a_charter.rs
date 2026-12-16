// SPDX-License-Identifier: AGPL-3.0-only
//! The stored reload state of a contact (revoked set, reload guard and
//! checkpoint) is made from raw rows only with a `&StoreCharter` (ADR 0011
//! section 2.6.7); a call with every row but the charter does not compile
//! (E0061).
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;

type Pairs = Vec<(DeviceId, DeviceAuthPublicKey)>;

fn forge(
    account_id: &AccountId,
    revoked: Pairs,
    guard: Option<(Pairs, Pairs)>,
    added_at: Vec<(DeviceAuthPublicKey, u64)>,
) {
    let _ = StoredReloadState::from_store(account_id, revoked, guard, 0, 0, added_at);
}

fn main() {
    let _ = forge;
}
