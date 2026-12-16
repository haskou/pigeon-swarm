// SPDX-License-Identifier: AGPL-3.0-only
//! The rebuild with the trusted revocations takes the stored revoked set,
//! never a raw slice of entries (E0308): a smaller slice would bring back a
//! key that the store holds as revoked (ADR 0011 section 2.6.4 point 5).
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;

fn revive(held: &VerifiedDeviceList, entries: &[(DeviceId, DeviceAuthPublicKey)]) {
    let _ = held.with_trusted_revocations(entries);
}

fn main() {
    let _ = revive;
}
