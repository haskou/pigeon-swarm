// SPDX-License-Identifier: AGPL-3.0-only
//! The challenge nonce entry (ADR 0013 row 12) and the two unsigned
//! rebuilds of `VerifiedDeviceList`, each called once with no
//! `expect`, so each must be reported exactly once.

pub fn call() {
    let _ = pigeon_crypto::random::node_challenge_nonce();
}

pub fn unsigned_rebuilds() {
    let list = pigeon_crypto::identity_records::device_list::VerifiedDeviceList::new();
    let _ = list.with_trusted_revocations(&[]);
    let _ = list.restricted_to_allowed_pairs(&[], &[], &[]);
}
