// SPDX-License-Identifier: AGPL-3.0-only
//! A list that `with_trusted_revocations` built is a
//! `VerifiedDeviceList`, not a `VerifiedOwnList`: a join cannot be built
//! from it, so a revocation that nobody signed cannot reach the signer.
use pigeon_core::own_list::VerifiedJoin;
use pigeon_crypto::{
    account::AccountId,
    identity_records::device_list::{VerifiedDeviceList, reload::StoredRevocations},
};

fn probe(account_id: &AccountId, held: &VerifiedDeviceList, revoked: &StoredRevocations) {
    let learned = held.with_trusted_revocations(revoked).unwrap();
    let _ = VerifiedJoin::of(account_id, &[&learned]);
}

fn main() {}
