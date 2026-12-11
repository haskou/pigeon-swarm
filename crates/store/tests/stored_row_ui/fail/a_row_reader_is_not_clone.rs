// SPDX-License-Identifier: AGPL-3.0-only
//! A `StoredRowReader` cannot be cloned: one read is one record.
use pigeon_crypto::session::record::StoredRowReader;

fn probe(reader: StoredRowReader<'_>) {
    let _again = reader.clone();
}

fn main() {}
