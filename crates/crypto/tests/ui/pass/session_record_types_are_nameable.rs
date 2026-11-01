// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of `exported_session_record_*`: the record type is public
//! and nameable with the exact path the fail tests import, and can be moved and
//! borrowed.
use pigeon_crypto::session::record::ExportedSessionRecord;

fn borrow(_: &ExportedSessionRecord) {}

fn consume(_: ExportedSessionRecord) {}

fn main() {
    let _ = (borrow, consume);
}
