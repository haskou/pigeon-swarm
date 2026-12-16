// SPDX-License-Identifier: AGPL-3.0-only
// Only the signers that take a witness sign a list outside this crate: the
// plain signer is crate-private (twin:
// `creation_witness_twins::the_first_list_spends_the_witness`).
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;

fn plain_signer(signer: &RecordSigner<'_>, devices: &DeviceSet) {
    let _ = signer.device_list(1, devices, &[]);
}

fn main() {
    let _ = plain_signer;
}
