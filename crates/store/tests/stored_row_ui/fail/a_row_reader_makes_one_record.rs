// SPDX-License-Identifier: AGPL-3.0-only
//! Use after consume: `StoredRowReader::record` takes the reader by value, so one read makes
//! one record and a store cannot answer one read with two rows.
use pigeon_crypto::session::record::{ExportedSessionRecord, StoredRowReader};
use zeroize::Zeroizing;

fn probe(reader: StoredRowReader<'_>) -> (ExportedSessionRecord, ExportedSessionRecord) {
    let first = reader.record(Zeroizing::new(vec![2_u8]));
    let second = reader.record(Zeroizing::new(vec![2_u8]));
    (first, second)
}

fn main() {}
