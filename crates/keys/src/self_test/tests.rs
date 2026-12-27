// SPDX-License-Identifier: AGPL-3.0-only
//! The two computations against their published vectors.

use super::*;
use crate::canary_tests::{acvp_rows, unhex};
use crate::kem_acvp_vectors::ACVP_DECAP;

/// The ACVP case whose inputs `ml_kem_1024` holds.
const ACVP_CASE: &str = "97";

/// The fields of the case: its id, the flag of a valid ciphertext, `dk`, `c`
/// and `K`.
fn acvp_row() -> Vec<&'static str> {
    acvp_rows(ACVP_DECAP, 5, 10)
        .into_iter()
        .find(|row| row[0] == ACVP_CASE)
        .expect("the case is in the file")
}

#[test]
fn the_agreement_gives_the_public_key_and_the_shared_secret_of_rfc_7748() {
    let (public_key, shared_secret) = agreement().expect("computes");
    assert_eq!(public_key[0], 0x05, "libsignal's type byte");
    assert_eq!(
        public_key[1..],
        unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        shared_secret.as_slice(),
        unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    );
}

#[test]
fn the_embedded_decapsulation_inputs_are_those_of_the_acvp_file() {
    let row = acvp_row();
    assert_eq!(row[1], "1", "a valid ciphertext");
    assert_eq!(ml_kem_1024::DECAPSULATION_KEY.as_slice(), unhex(row[2]));
    assert_eq!(ml_kem_1024::CIPHERTEXT.as_slice(), unhex(row[3]));
}

/// The rejection secret is `J(z || c)`, SHAKE256 of the last 32 bytes of the
/// key and the changed ciphertext (FIPS 203 algorithm 18), computed with
/// Python's `hashlib`.
#[test]
fn the_decapsulation_gives_the_acvp_secret_and_the_rejection_secret() {
    let [accepted, refused] = decapsulation().expect("computes");
    assert_eq!(accepted.as_slice(), unhex(acvp_row()[4]));
    assert_eq!(
        refused.as_slice(),
        unhex("26354da0da33ec5711188550d1b8365b3107491911a3efc39cbaa5433df06846")
    );
}
