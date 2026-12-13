// SPDX-License-Identifier: AGPL-3.0-only
//! The stored checkpoint is part of the stored reload state and has no raw
//! constructor outside `pigeon-crypto` (E0599 or E0624): a lower floor or a
//! missing `added_at` made by the SDK would undo a floor revocation (spec
//! section 3.10.4 point 7.1).
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::reload::StoredCheckpoint;

fn forge(added_at: &[(DeviceAuthPublicKey, u64)]) {
    let _ = StoredCheckpoint::new(0, 0, added_at);
}

fn main() {
    let _ = forge;
}
