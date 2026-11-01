// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    assert_hash::<ReceivedWriteKey>();
}
