// SPDX-License-Identifier: AGPL-3.0-only
// PS-920 (holder of PS-348, case A4): a prefix comes only from an account and a canonical
// device key, through the hash of the device address, never from text or from nothing. The
// tuple expression is `session_record_key_prefix_field_is_private.rs`, because rustc stops
// before privacy here.
use pigeon_crypto::session::record::SessionRecordKeyPrefix;

fn main() {
    fn from_text(text: String) -> SessionRecordKeyPrefix {
        SessionRecordKeyPrefix::from(text)
    }
    fn from_nothing() -> SessionRecordKeyPrefix {
        SessionRecordKeyPrefix::default()
    }
    fn from_bytes(bytes: &[u8]) -> SessionRecordKeyPrefix {
        SessionRecordKeyPrefix::of(bytes, bytes)
    }
    let _ = (from_text, from_nothing, from_bytes);
}
