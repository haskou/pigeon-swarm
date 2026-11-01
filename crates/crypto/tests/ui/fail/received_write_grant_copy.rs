// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<ReceivedWriteGrant>();
}
