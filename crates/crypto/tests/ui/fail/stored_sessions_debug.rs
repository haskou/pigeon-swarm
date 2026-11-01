// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::stored::StoredSessions;

fn main() {
    fn print(secret: &StoredSessions<'_>) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
