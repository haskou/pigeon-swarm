// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

fn main() {
    fn build() -> Seed {
        Seed::default()
    }
    let _ = build;
}
