// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn main() {
    fn print(secret: &HedgeKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
