// SPDX-License-Identifier: AGPL-3.0-only
//! Creating the key file and the database of a new profile (spec section 3.3;
//! ADR 0002; ADR 0008): the first half of the open that creates, at the tier of
//! the first-run selection (ADR 0008 section 2.10). The order is the staged
//! creation (spec section 3.15.7): a key file is never on the disk without the
//! staging database of its creation; one whose database was moved away is never
//! taken for a leftover.

use std::path::Path;

use pigeon_crypto::{local_protection::protection::Protection, password::Password, seed::Seed};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{database::Database, error::StoreError, key_files::KeyFiles};

use crate::{
    error::KeyProtectionError,
    handle::RootKeyHandle,
    ports::Ports,
    set_up::{StagingRecords, write_new_key_files},
    staged::NewKeys,
};

/// Creates a new profile: its staging database (which holds what `records`
/// writes from its first moment), then the key file beside it, then the rename
/// that makes it the database the key file opens, at the tier of the first-run
/// choice of `ports` (ADR 0008 section 2.3 rule 3), under the caller's `lock`.
/// Returns the handle of the root key, the database and the protection of the
/// new wrap. A failure leaves the path as found ([`write_new_key_files`]; spec
/// 3.15.7).
pub(crate) fn create(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    typed: &str,
    seed: &Seed,
    records: StagingRecords<'_>,
    database_path: &Path,
    ports: &Ports<'_>,
) -> Result<(RootKeyHandle, Database, Protection), KeyProtectionError> {
    // A database file without a key file cannot be opened by anyone: refuse
    // before anything is written, instead of stranding a new key file.
    if database_path.exists() {
        return Err(StoreError::StorageMissingOrPresent.into());
    }
    let password = Password::for_set(typed)?;
    // A stale staging file from a crash was never a profile: it goes first.
    files.remove_staging(lock)?;
    // The first bus call comes only now, after the refusals that need no
    // store (ADR 0008 section 2.10); the loser of a race writes nothing.
    let NewKeys {
        key,
        database_key,
        protection,
    } = write_new_key_files(files, lock, &password, seed, records, ports)?;
    let database = Database::open(database_path, &database_key)?;
    Ok((key, database, protection))
}
