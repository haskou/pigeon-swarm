// SPDX-License-Identifier: AGPL-3.0-only
//! The set of record backends is closed (ADR 0028 section 2.1): no crate
//! outside the store builds a database over a backend of its own, so the one
//! constructor that takes a backend and its `Tables` mode stay private to it.
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::database::{Database, RecordBackend, Tables};

fn probe(backend: Box<dyn RecordBackend>, key: &DatabaseKey) {
    let _ = Database::with_backend(backend, key, Tables::Create);
}

fn main() {}
