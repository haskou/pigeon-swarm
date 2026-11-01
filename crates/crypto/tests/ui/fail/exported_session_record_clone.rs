// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::ExportedSessionRecord;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<ExportedSessionRecord>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(secret: ExportedSessionRecord) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
