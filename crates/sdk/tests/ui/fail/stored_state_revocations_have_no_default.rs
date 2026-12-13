// SPDX-License-Identifier: AGPL-3.0-only
//! The stored revoked set has no `Default` (E0277): an empty set made by the
//! SDK would bring back every key the store holds as revoked.
use pigeon_crypto::identity_records::device_list::reload::StoredRevocations;

fn main() {
    let _: StoredRevocations = Default::default();
}
