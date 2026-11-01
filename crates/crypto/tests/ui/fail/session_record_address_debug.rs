// SPDX-License-Identifier: AGPL-3.0-only
// The address names a contact's device, so it does not print itself into a log.
use pigeon_crypto::session::record::SessionRecordAddress;

fn main() {
    fn print(address: &SessionRecordAddress) -> String {
        format!("{address:?}")
    }
    let _ = print;
}
