// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

fn main() {
    fn print(secret: &PendingSeed) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
