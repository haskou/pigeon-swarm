// SPDX-License-Identifier: AGPL-3.0-only
// A `Protection` has no default value: an unset field never reads as a level.
use pigeon_crypto::local_protection::protection::Protection;

fn main() {
    fn build() -> Protection {
        Protection::default()
    }
    let _ = build;
}
