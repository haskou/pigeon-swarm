// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::ExportedSessionRecord;

fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    assert_hash::<ExportedSessionRecord>();
}
