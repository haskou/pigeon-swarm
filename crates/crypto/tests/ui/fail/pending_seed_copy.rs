// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<PendingSeed>();
}
