// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::record_tag::RecordKeys;

fn main() {
    fn build() -> RecordKeys {
        RecordKeys::default()
    }
    let _ = build;
}
