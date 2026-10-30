// SPDX-License-Identifier: AGPL-3.0-only
//! A bench that uses only the safe API.

fn main() {
    println!("{}", pigeon_crypto::fingerprint());
}
