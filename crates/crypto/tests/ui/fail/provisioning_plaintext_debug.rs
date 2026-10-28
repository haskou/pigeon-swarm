// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::plaintext::ProvisioningPlaintext;

fn main() {
    fn print(secret: &ProvisioningPlaintext) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
