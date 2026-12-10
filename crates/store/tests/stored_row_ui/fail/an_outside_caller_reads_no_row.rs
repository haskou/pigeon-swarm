// SPDX-License-Identifier: AGPL-3.0-only
//! An outside caller (core, the sdk, the store itself) cannot read a session row: the read of
//! the port takes a `StoredRowReader`, which only crypto holds. A session is loaded through
//! `Session::import_stored`, which reads and imports in one call of crypto.
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordStore};

fn probe(store: &dyn SessionRecordStore, address: &SessionRecordAddress) {
    let _ = store.read_record(address);
}

fn main() {}
