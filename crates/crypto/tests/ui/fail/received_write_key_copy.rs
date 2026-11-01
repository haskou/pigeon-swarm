// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<ReceivedWriteKey>();
}
