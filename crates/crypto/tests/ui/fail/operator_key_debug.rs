// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::OperatorKey;

fn main() {
    fn print(secret: &OperatorKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
