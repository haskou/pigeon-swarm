// SPDX-License-Identifier: AGPL-3.0-only
//! What the tests of the account check share: the count of look-ups, and devices that
//! proved their account with real keys.

use std::cell::Cell;

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    network_access_proof::{AccessConnection, ProvenDevice},
};
use pigeon_proto::{
    challenge::ChallengeNonce, directory::ProveAccess, identity_records::NetworkId,
};

thread_local! {
    static LOOK_UPS: Cell<usize> = const { Cell::new(0) };
    static FILE_READS: Cell<usize> = const { Cell::new(0) };
}

/// Called at each look-up in the memory of one network.
pub(super) fn count_a_look_up() {
    LOOK_UPS.set(LOOK_UPS.get() + 1);
}

/// Called at each read of one account from the file of one network.
pub(super) fn count_a_file_read() {
    FILE_READS.set(FILE_READS.get() + 1);
}

/// The look-ups in memory and the reads of a file that `work` made on this thread.
pub(crate) fn counted<T>(work: impl FnOnce() -> T) -> (T, usize, usize) {
    LOOK_UPS.set(0);
    FILE_READS.set(0);
    let result = work();
    (result, LOOK_UPS.get(), FILE_READS.get())
}

/// A proof of the device `id` of `account` with `key`, for a connection in `network`.
pub(crate) fn proof_of(
    network: &NetworkId,
    account: &AccountId,
    id: u8,
    key: &DeviceAuthKey,
) -> (ProveAccess, ProvenDevice) {
    let connection = AccessConnection {
        network_id: network,
        node_peer_id: &peer_id_bytes(1),
        client_peer_id: &peer_id_bytes(2),
    };
    let nonce = ChallengeNonce::new([7; 32]);
    let device = DeviceId::new(id).unwrap();
    let proof = connection.sign(key, account, device, &nonce).unwrap();
    let proven = connection.verify(&proof).unwrap();
    (proof, proven)
}

/// The bytes of the peer id of an Ed25519 key.
pub(crate) fn peer_id_bytes(last: u8) -> Vec<u8> {
    let mut peer_id = vec![0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    peer_id.resize(38, last);
    peer_id
}
