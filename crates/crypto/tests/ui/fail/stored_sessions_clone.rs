// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::stored::StoredSessions;

fn assert_clone<T: Clone>() {}

fn main() {
    assert_clone::<StoredSessions<'static>>();
}
