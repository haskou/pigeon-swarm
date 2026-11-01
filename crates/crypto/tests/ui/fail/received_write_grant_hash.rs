// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    assert_hash::<ReceivedWriteGrant>();
}
