// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn main() {
    fn print(secret: &ReceivedWriteKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
