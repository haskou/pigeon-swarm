// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_pq::IdentityPqKey;

fn main() {
    fn build() -> IdentityPqKey {
        IdentityPqKey::default()
    }
    let _ = build;
}
