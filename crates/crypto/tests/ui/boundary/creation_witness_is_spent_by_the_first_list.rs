// SPDX-License-Identifier: AGPL-3.0-only
// The first list takes the witness by value: a second signature with the same
// witness does not compile (twin:
// `creation_witness_twins::the_first_list_spends_the_witness`).
use pigeon_crypto::creation::CreationWitness;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::RecordSigner;

fn twice(
    signer: &RecordSigner<'_>,
    creation: CreationWitness,
    device_id: DeviceId,
    device_key: &DeviceAuthPublicKey,
) {
    let _ = signer.first_device_list(creation, device_id, device_key);
    let _ = signer.first_device_list(creation, device_id, device_key);
}

fn main() {
    let _ = twice;
}
