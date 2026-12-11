// SPDX-License-Identifier: AGPL-3.0-only
//! A `StoredRowReader` cannot be written as a literal: its fields are private to
//! `pigeon-crypto`.
use pigeon_crypto::session::record::StoredRowReader;

fn probe() {
    let _reader = StoredRowReader {
        read: std::marker::PhantomData,
    };
}

fn main() {}
