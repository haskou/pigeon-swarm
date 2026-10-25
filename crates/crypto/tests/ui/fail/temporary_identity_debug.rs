// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

fn main() {
    fn print(secret: &TemporaryIdentity) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
