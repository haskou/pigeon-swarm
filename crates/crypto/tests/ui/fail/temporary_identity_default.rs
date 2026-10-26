// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

fn main() {
    fn build() -> TemporaryIdentity {
        <TemporaryIdentity as Default>::default()
    }
    let _ = build;
}
