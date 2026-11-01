// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::ExportedSessionRecord;

fn main() {
    fn same(a: &ExportedSessionRecord, b: &ExportedSessionRecord) -> bool {
        a == b
    }
    let _ = same;
}
