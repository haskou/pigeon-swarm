// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::plaintext::ProvisioningPlaintext;

fn main() {
    // The seed and the private write keys leave the plaintext only sealed.
    fn read(plaintext: &ProvisioningPlaintext) -> &[u8] {
        plaintext.as_bytes()
    }
    let _ = read;
}
