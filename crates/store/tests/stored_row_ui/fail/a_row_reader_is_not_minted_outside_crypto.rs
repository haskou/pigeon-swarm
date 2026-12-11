// SPDX-License-Identifier: AGPL-3.0-only
//! A second mint: only `pigeon-crypto` makes a `StoredRowReader`, one per read it starts, so
//! no other crate can make one to turn bytes of its choice into a record.
use pigeon_crypto::session::record::StoredRowReader;

fn probe() {
    let _reader = StoredRowReader::for_one_read();
}

fn main() {}
