// SPDX-License-Identifier: AGPL-3.0-only
//! A `VerifiedJoin` is read-only: it has no `revoke` and no `add`, so the
//! signer cannot be handed a join someone edited (card PS-816, E2).
use pigeon_core::own_list::VerifiedJoin;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

fn probe(join: &mut VerifiedJoin, key: &DeviceAuthPublicKey) {
    let _ = join.revoke(key);
}

fn main() {}
