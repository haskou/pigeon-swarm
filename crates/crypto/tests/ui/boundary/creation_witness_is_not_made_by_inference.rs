// SPDX-License-Identifier: AGPL-3.0-only
// No `Default` or `From` makes a witness out of a type parameter: inference
// cannot conjure one (twin:
// `creation_witness_twins::the_first_list_spends_the_witness`).
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::RecordSigner;

fn conjure<T: Default>() -> T {
    T::default()
}

fn made_by_inference(
    signer: &RecordSigner<'_>,
    device_id: DeviceId,
    device_key: &DeviceAuthPublicKey,
) {
    let _ = signer.first_device_list(conjure(), device_id, device_key);
}

fn main() {
    let _ = made_by_inference;
}
