// SPDX-License-Identifier: AGPL-3.0-only
//! A `StoredRowReader` has no `Default`: it exists only inside a read that crypto started.
use pigeon_crypto::session::record::StoredRowReader;

fn probe() {
    let _reader: StoredRowReader<'static> = Default::default();
}

fn main() {}
