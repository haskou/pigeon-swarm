// SPDX-License-Identifier: AGPL-3.0-only
//! A list that `with_trusted_revocations` built is a `VerifiedDeviceList`, not
//! a `VerifiedOwnList`: a join cannot be built from it, so a revocation that
//! nobody signed cannot reach the signer (card PS-816, E3).
use pigeon_core::own_list::VerifiedJoin;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey,
    identity_records::device_list::VerifiedDeviceList,
};

fn probe(
    account_id: &AccountId,
    held: &VerifiedDeviceList,
    device: DeviceId,
    key: DeviceAuthPublicKey,
) {
    let learned = held.with_trusted_revocations(&[(device, key)]).unwrap();
    let _ = VerifiedJoin::of(account_id, &[&learned]);
}

fn main() {}
