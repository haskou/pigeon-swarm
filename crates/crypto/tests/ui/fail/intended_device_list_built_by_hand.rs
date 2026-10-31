// SPDX-License-Identifier: AGPL-3.0-only
// PS-829: the carrier of an intended change has no constructor but the signer
// (`RecordSigner::device_list_with_intent`); a struct literal does not compile.
use pigeon_crypto::identity_records::device_list::observation::intended::IntendedDeviceList;

fn forge(bytes: Vec<u8>) -> IntendedDeviceList {
    IntendedDeviceList { bytes }
}

fn main() {
    let _ = forge;
}
