// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn main() {
    fn build() -> HedgeKey {
        HedgeKey::default()
    }
    let _ = build;
}
