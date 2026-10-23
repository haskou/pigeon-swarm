// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_pq::IdentityPqKey;

fn main() {
    fn print(secret: &IdentityPqKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
