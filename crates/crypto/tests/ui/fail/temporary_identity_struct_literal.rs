// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

// A temporary identity cannot be written out of parts: its fields are private.
fn main() {
    fn forge(identity: TemporaryIdentity) -> TemporaryIdentity {
        TemporaryIdentity { ..identity }
    }
    let _ = forge;
}
