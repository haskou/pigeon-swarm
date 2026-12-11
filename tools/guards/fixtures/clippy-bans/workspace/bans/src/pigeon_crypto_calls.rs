// SPDX-License-Identifier: AGPL-3.0-only
//! The two unsigned rebuilds of `VerifiedDeviceList`, each called once with no
//! `expect`, so each must be reported exactly once.

pub fn unsigned_rebuilds() {
    let list = pigeon_crypto::identity_records::device_list::VerifiedDeviceList::new();
    let _ = list.with_trusted_revocations(&[]);
    let _ = list.restricted_to_allowed_pairs(&[], &[], &[]);
}
