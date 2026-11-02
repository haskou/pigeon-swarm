// SPDX-License-Identifier: AGPL-3.0-only
// PS-920: the prefix names a contact's device key, so it does not print itself into a log.
use pigeon_crypto::session::record::SessionRecordKeyPrefix;

fn main() {
    fn print(prefix: &SessionRecordKeyPrefix) -> String {
        format!("{prefix:?}")
    }
    let _ = print;
}
