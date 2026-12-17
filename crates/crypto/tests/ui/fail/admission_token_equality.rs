// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::admission_token::AdmissionToken;

fn main() {
    fn same(left: &AdmissionToken, right: &AdmissionToken) -> bool {
        left == right
    }
    let _ = same;
}
