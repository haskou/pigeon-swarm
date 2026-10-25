// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    assert_hash::<TemporaryIdentity>();
}
