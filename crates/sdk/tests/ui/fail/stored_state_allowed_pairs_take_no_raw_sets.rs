// SPDX-License-Identifier: AGPL-3.0-only
//! The reload rebuild takes the stored reload state, never raw allowed, pinned
//! and revoked sets with a checkpoint (E0061 or E0308): a set the SDK picked
//! would lift a pin or a revocation the store holds (ADR 0011 section 2.6.4
//! point 5).
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::device_list::reload::StoredCheckpoint;

type Pairs = [(DeviceId, DeviceAuthPublicKey)];

fn revive(
    newest: &VerifiedDeviceList,
    allowed: &Pairs,
    pinned: &Pairs,
    revoked: &Pairs,
    checkpoint: &StoredCheckpoint,
) {
    let _ = newest.restricted_to_allowed_pairs(allowed, pinned, revoked, checkpoint);
}

fn main() {
    let _ = revive;
}
