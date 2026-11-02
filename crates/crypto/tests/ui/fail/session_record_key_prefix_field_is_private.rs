// SPDX-License-Identifier: AGPL-3.0-only
// PS-920 (holder of PS-348, case A4): no tuple expression makes a prefix out of any text, so
// a range delete can only ever cover the rows of one device key.
use pigeon_crypto::session::record::SessionRecordKeyPrefix;

fn main() {
    let _ = SessionRecordKeyPrefix(String::new());
}
