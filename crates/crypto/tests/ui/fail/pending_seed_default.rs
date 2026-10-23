// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

fn main() {
    fn build() -> PendingSeed {
        PendingSeed::default()
    }
    let _ = build;
}
