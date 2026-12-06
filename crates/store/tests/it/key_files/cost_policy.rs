// SPDX-License-Identifier: AGPL-3.0-only
//! The cost policy of the key file reader (ADR 0002 section 2.3, amendment 2026-11-10).

use super::support::{create, real_key_file_at};
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

/// `KeyFiles::new` is the product reader: a key file whose root key was wrapped at
/// the test cost is refused as malformed, before any derivation (the KDF header
/// is outside the product window), and the same bytes read with the test cost.
#[test]
fn key_files_new_refuses_a_test_cost_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (_root_key, test_cost_file) = real_key_file_at(test_cost::policy());
    create(&database, &test_cost_file, None).unwrap();

    let refused = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .read_for_unlock();
    let read_at_the_test_cost =
        KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy())
            .unwrap()
            .read_for_unlock();

    assert_eq!(
        refused.err(),
        Some(StoreError::KeyFile(KeyFileError::KeyFileMalformed))
    );
    assert_eq!(
        read_at_the_test_cost.unwrap().0.root_key.to_bytes(),
        test_cost_file.root_key.to_bytes(),
        "the refusal is the cost, not the bytes"
    );
}
