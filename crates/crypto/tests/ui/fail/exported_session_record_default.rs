// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::ExportedSessionRecord;

fn main() {
    fn build() -> ExportedSessionRecord {
        ExportedSessionRecord::default()
    }
    let _ = build;
}
