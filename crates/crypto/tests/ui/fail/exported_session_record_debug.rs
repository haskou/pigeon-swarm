// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::ExportedSessionRecord;

fn main() {
    fn print(secret: &ExportedSessionRecord) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
