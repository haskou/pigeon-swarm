// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn main() {
    fn same(a: &HedgeKey, b: &HedgeKey) -> bool {
        a == b
    }
    let _ = same;
}
