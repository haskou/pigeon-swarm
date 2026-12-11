// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the failing cases: the same imports and the permitted call
//! shapes compile, so a failure there is the shape and not the harness.
use pigeon_fsio::barrier::{SyncedTemporary, link_new, move_onto, remove_durably, replace};
use pigeon_fsio::clock::system_time;
use pigeon_fsio::lock::{HeldSidecar, LockSidecar, TryLockError, lock_path, open_lock_sidecar};
use pigeon_fsio::owner_only::{
    NewFile, create_new, restrict_directory_to_owner, restrict_to_owner,
};
use std::io;
use std::path::Path;
use std::time::SystemTime;

fn replace_a_key_file(directory: &Path) -> io::Result<()> {
    let file: NewFile = create_new(&directory.join("profile.db.rootkey.tmp"))?;
    let temporary: SyncedTemporary = file.write_and_sync(b"wrap")?;
    replace(temporary, &directory.join("profile.db.rootkey"))
}

fn create_a_key_file(directory: &Path) -> io::Result<()> {
    let temporary =
        create_new(&directory.join("profile.db.rootkey.tmp-0"))?.write_and_sync(b"wrap")?;
    link_new(temporary, &directory.join("profile.db.rootkey"))
}

fn give_up_a_temporary(directory: &Path) -> io::Result<()> {
    create_new(&directory.join("notes.tmp-1"))?
        .write_and_sync(b"notes")?
        .remove()
}

fn create_a_database_then_give_it_up(database: &Path) -> io::Result<()> {
    create_new(database)?.discard()
}

fn create_a_database_and_keep_it(database: &Path) -> io::Result<std::fs::File> {
    create_new(database).map(NewFile::into_file)
}

fn promote_and_remove(staging: &Path, database: &Path, key_file: &Path) -> io::Result<()> {
    move_onto(staging, database)?;
    remove_durably(key_file)
}

fn restrict(key_file: &Path, directory: &Path) -> io::Result<bool> {
    restrict_to_owner(key_file)?;
    restrict_directory_to_owner(directory)
}

fn lock(database: &Path) -> io::Result<Option<HeldSidecar>> {
    let _sidecar_path = lock_path(database);
    let sidecar: LockSidecar = open_lock_sidecar(database)?;
    match sidecar.try_lock() {
        Ok(held) => Ok(Some(held)),
        Err(TryLockError::AlreadyHeld) => Ok(None),
        Err(TryLockError::Io(error)) => Err(error),
    }
}

fn now() -> SystemTime {
    system_time()
}

fn main() {
    let _shapes = (
        replace_a_key_file,
        create_a_key_file,
        give_up_a_temporary,
        create_a_database_then_give_it_up,
        create_a_database_and_keep_it,
        promote_and_remove,
        restrict,
        lock,
        now,
    );
}
