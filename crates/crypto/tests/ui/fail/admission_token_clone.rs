// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::admission_token::AdmissionToken;

fn assert_clone<T: Clone>() {}

fn main() {
    assert_clone::<AdmissionToken>();
    fn duplicate(secret: AdmissionToken) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
