// SPDX-License-Identifier: AGPL-3.0-only
//! The open flags are fixed inside the opener (read-write, never create,
//! never a URI); `connect` takes none.
use std::path::Path;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_sqlcipher::{SqlCipherBackend, Tables};

fn probe(path: &Path, key: &DatabaseKey) {
    let _ = SqlCipherBackend::connect(
        path,
        key,
        Tables::Require,
        rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
    );
}

fn main() {}
