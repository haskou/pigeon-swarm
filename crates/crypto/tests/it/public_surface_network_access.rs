// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0039 section 2.1: the signature of every public function of the network
//! access proof is pinned here, next to the list `public_items.txt` that
//! `public_inventory.rs` compares with the source. A change of a parameter or a
//! return type fails the coercion, not only the list.

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::network_access_proof::{
    AccessConnection, NetworkAccessProofError, ProvenDevice,
};
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::directory::ProveAccess;

#[test]
fn the_network_access_functions_have_the_documented_signatures() {
    let _: fn(
        &AccessConnection<'static>,
        &DeviceAuthKey,
        &AccountId,
        DeviceId,
        &ChallengeNonce,
    ) -> Result<ProveAccess, NetworkAccessProofError> = AccessConnection::sign;
    let _: fn(
        &AccessConnection<'static>,
        &ProveAccess,
    ) -> Result<ProvenDevice, NetworkAccessProofError> = AccessConnection::verify;
    let _: for<'a> fn(&'a ProvenDevice) -> &'a [u8; ACCOUNT_ID_LEN] = ProvenDevice::account_id;
    let _: fn(&ProvenDevice) -> DeviceId = ProvenDevice::device_id;
    let _: for<'a> fn(&'a ProvenDevice) -> &'a DeviceAuthPublicKey = ProvenDevice::key;
}
