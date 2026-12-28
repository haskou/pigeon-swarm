// SPDX-License-Identifier: AGPL-3.0-only
//! What goes wrong around the store: an import that names an object while it is removed, a file
//! that cannot be deleted, a source that fails at its end, a store that a start cannot trust.

use std::os::unix::fs::symlink;

use pigeon_platform::{
    data_dir::{self, private_tempdir},
    error_chain::chain_text,
};
use rusqlite::Connection;

use super::{
    test_support::{BLOCK, entries_below, object_file, object_files, pattern},
    *,
};

/// A data directory that holds one object of the public network.
fn holding() -> (tempfile::TempDir, ObjectStore, StoredObject) {
    let place = private_tempdir().unwrap();
    let store = ObjectStore::open(place.path()).unwrap();
    let order = ImportOrder {
        network: &NodeInstanceName::public(),
        cap: StoreCap::new(StoreCap::MIN_BYTES).unwrap(),
        block_size: BlockSize::MIN,
    };
    let object = pattern(BLOCK + 1);
    let held = store
        .import_from(&order, &mut &object[..], object.len() as u64)
        .unwrap();
    (place, store, held)
}

/// The trigger stands for an import that names the object again right after its row went and
/// before its files are deleted: the files are of that import then.
#[test]
fn a_removal_keeps_the_files_of_an_import_that_names_the_object_again() {
    let (place, store, held) = holding();
    let network = NodeInstanceName::public();
    let files = object_files(place.path());
    let raw = Connection::open(place.path().join(OBJECTS_DB_FILE)).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER again AFTER DELETE ON objects BEGIN
             INSERT INTO objects (network, root, state, manifest, stored_bytes)
             VALUES (old.network, old.root, 'importing', old.manifest, old.stored_bytes);
         END",
    )
    .unwrap();

    assert!(store.remove(&network, &held.root).unwrap());

    assert_eq!(store.list(&network).unwrap(), []);
    assert_eq!(files.len(), 2);
    assert_eq!(object_files(place.path()), files);

    // Without the other import the same removal takes both files.
    raw.execute_batch("DROP TRIGGER again; UPDATE objects SET state = 'held'")
        .unwrap();
    assert!(store.remove(&network, &held.root).unwrap());
    assert_eq!(object_files(place.path()), [""; 0].map(PathBuf::from));
}

#[test]
fn the_start_sweeps_a_store_that_is_there_and_makes_none() {
    let empty = private_tempdir().unwrap();
    assert_eq!(sweep_at_start(empty.path()).unwrap(), None);
    assert_eq!(entries_below(empty.path()), [""; 0].map(PathBuf::from));

    let (place, _store, held) = holding();
    assert_eq!(sweep_at_start(place.path()).unwrap(), Some(0));
    let orphan = object_file(
        place.path(),
        &NodeInstanceName::public(),
        &ObjectRoot::new([0x5a; 32]),
        "blocks",
    );
    fs::write(&orphan, "bytes").unwrap();
    assert_eq!(sweep_at_start(place.path()).unwrap(), Some(1));
    assert!(!orphan.exists());
    let kept = object_file(
        place.path(),
        &NodeInstanceName::public(),
        &held.root,
        "blocks",
    );
    assert!(kept.is_file());
}

/// The node does not start on a store that it cannot trust, and a sweep deletes nothing behind
/// a link.
#[test]
fn the_start_is_refused_by_a_link_or_a_damaged_database() {
    let place = private_tempdir().unwrap();
    let elsewhere = place.path().join("elsewhere");
    data_dir::prepare(&elsewhere).unwrap();
    let foreign = elsewhere.join(format!("{}.blocks", "5a".repeat(32)));
    fs::write(&foreign, "bytes").unwrap();

    let data_dir = place.path().join("data");
    data_dir::prepare(&data_dir).unwrap();
    drop(ObjectStore::open(&data_dir).unwrap());
    let link = data_dir.join(OBJECTS_FOLDER).join("public");
    symlink(&elsewhere, &link).unwrap();
    let refused = sweep_at_start(&data_dir);
    assert!(
        matches!(&refused, Err(ObjectStoreError::File { path, .. }) if *path == link),
        "{refused:?}"
    );
    assert!(foreign.is_file(), "deleted through a link");

    fs::remove_file(&link).unwrap();
    assert_eq!(sweep_at_start(&data_dir).unwrap(), Some(0));
    fs::write(data_dir.join(OBJECTS_DB_FILE), pattern(4_096)).unwrap();
    assert!(sweep_at_start(&data_dir).is_err());

    fs::remove_file(data_dir.join(OBJECTS_DB_FILE)).unwrap();
    symlink(place.path().join("missing"), data_dir.join(OBJECTS_DB_FILE)).unwrap();
    assert!(sweep_at_start(&data_dir).is_err());
    assert!(!place.path().join("missing").exists());
}

#[test]
fn a_file_that_cannot_be_deleted_is_an_error_that_names_its_folder() {
    let (place, store, held) = holding();
    let network = NodeInstanceName::public();
    let [blocks, orphan] = [held.root, ObjectRoot::new([0x5a; 32])]
        .map(|root| object_file(place.path(), &network, &root, "blocks"));
    let names_the_folder = |refused: ObjectStoreError| {
        assert!(
            matches!(&refused, ObjectStoreError::File { path, .. } if Some(&**path) == orphan.parent()),
            "{refused:?}"
        );
    };

    fs::create_dir(&orphan).unwrap();
    names_the_folder(store.sweep().unwrap_err());
    // The start prints this to its log, where no root may stand.
    let printed = chain_text(&sweep_at_start(place.path()).unwrap_err());
    assert!(!printed.contains("5a5a"), "{printed}");
    fs::remove_dir(&orphan).unwrap();
    assert_eq!(store.sweep().unwrap(), 0);

    fs::remove_file(&blocks).unwrap();
    fs::create_dir(&blocks).unwrap();
    names_the_folder(store.remove(&network, &held.root).unwrap_err());
    // The row went first, so the object is not held any more.
    assert_eq!(store.list(&network).unwrap(), []);
    fs::remove_dir(&blocks).unwrap();
    assert_eq!(store.sweep().unwrap(), 1);
}

/// "There is no store" is said only when the look at its place says so.
#[test]
fn a_place_that_cannot_be_looked_at_is_an_error_and_not_an_empty_store() {
    let place = private_tempdir().unwrap();
    let file = place.path().join("file");
    fs::write(&file, "bytes").unwrap();
    let refused = ObjectStore::open_existing(&file);
    assert!(
        matches!(&refused, Err(ObjectStoreError::File { path, .. }) if *path == file.join(OBJECTS_DB_FILE)),
        "{refused:?}"
    );
}

/// Gives its bytes and then an error where a file has its end.
struct FailsAtItsEnd(io::Cursor<Vec<u8>>);

impl Read for FailsAtItsEnd {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => Err(io::Error::other("no disk")),
            count => Ok(count),
        }
    }
}

/// Whether the file grew is not known then, so the object is not stored.
#[test]
fn a_source_that_fails_after_its_last_byte_is_refused() {
    let (place, store, held) = holding();
    let network = NodeInstanceName::public();
    let order = ImportOrder {
        network: &network,
        cap: StoreCap::new(StoreCap::MAX_BYTES).unwrap(),
        block_size: BlockSize::MIN,
    };
    let object = pattern(2 * BLOCK);
    let mut source = FailsAtItsEnd(io::Cursor::new(object.clone()));
    let refused = store.import_from(&order, &mut source, object.len() as u64);
    assert!(matches!(refused, Err(ImportError::Read(_))), "{refused:?}");
    assert_eq!(store.list(&network).unwrap(), [held]);
    assert_eq!(store.used_bytes().unwrap(), held.stored_bytes);
    assert_eq!(object_files(place.path()).len(), 2);
}

/// The trigger stands for a full disk, on which the database cannot change a row. The bytes of
/// the import must go all the same, or the disk stays full.
#[test]
fn a_failed_import_frees_its_files_when_its_row_cannot_go() {
    // The source fails while the files have no name yet; the last step fails when they have one.
    for fails_when_named in [false, true] {
        let (place, store, held) = holding();
        let network = NodeInstanceName::public();
        let files = object_files(place.path());
        let order = ImportOrder {
            network: &network,
            cap: StoreCap::new(StoreCap::MAX_BYTES).unwrap(),
            block_size: BlockSize::MIN,
        };
        let object = pattern(2 * BLOCK);
        let len = object.len() as u64;
        let raw = Connection::open(place.path().join(OBJECTS_DB_FILE)).unwrap();
        raw.execute_batch(
            "CREATE TRIGGER full BEFORE DELETE ON objects
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;
             CREATE TRIGGER last BEFORE UPDATE OF state ON objects
             BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        )
        .unwrap();

        if fails_when_named {
            let refused = store.import_from(&order, &mut &object[..], len);
            assert!(matches!(refused, Err(ImportError::Store(_))), "{refused:?}");
        } else {
            let mut source = FailsAtItsEnd(io::Cursor::new(object.clone()));
            let refused = store.import_from(&order, &mut source, len);
            assert!(matches!(refused, Err(ImportError::Read(_))), "{refused:?}");
        }
        assert_eq!(object_files(place.path()), files, "{fails_when_named}");
        assert_eq!(store.list(&network).unwrap(), [held]);

        raw.execute_batch("DROP TRIGGER full; DROP TRIGGER last")
            .unwrap();
        let second = store.import_from(&order, &mut &object[..], len).unwrap();
        assert_eq!(
            store.used_bytes().unwrap(),
            held.stored_bytes + second.stored_bytes
        );
        assert_eq!(object_files(place.path()).len(), 4);
    }
}
