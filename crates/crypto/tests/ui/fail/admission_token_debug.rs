// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::admission_token::AdmissionToken;

fn main() {
    fn print(secret: &AdmissionToken) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
