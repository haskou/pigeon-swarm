// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of `exported_session_record_*` and
//! `session_record_key_prefix_*`: the record type and the prefix are public and
//! nameable with the exact path the fail tests import, and can be moved and
//! borrowed.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::session::record::{ExportedSessionRecord, SessionRecordKeyPrefix};

fn borrow(_: &ExportedSessionRecord) {}

fn consume(_: ExportedSessionRecord) {}

fn prefix_of(account: &AccountId, key: &DeviceAuthPublicKey) -> SessionRecordKeyPrefix {
    SessionRecordKeyPrefix::of(account, key)
}

fn main() {
    let _ = (borrow, consume, prefix_of);
}
