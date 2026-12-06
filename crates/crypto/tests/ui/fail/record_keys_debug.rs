// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::record_tag::RecordKeys;

fn main() {
    fn print(secret: &RecordKeys) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
