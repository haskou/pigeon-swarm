// SPDX-License-Identifier: AGPL-3.0-only
//! The names, the modes and the removal of the files.

use std::os::unix::fs::symlink;

use pigeon_crypto::hex;
use pigeon_platform::key_files::permission_bits;

use super::super::test_support::entries_below;
use super::*;

/// The text of a root that no object of these tests has.
fn orphan() -> String {
    "5a".repeat(32)
}

#[test]
fn the_sweep_takes_files_without_a_row_and_no_other_name() {
    let place = Place::new();
    let object = pattern(BLOCK + 1);
    let held = place.import(WIDE, &object).unwrap();
    let objects = place.data_dir.join(OBJECTS_FOLDER);
    let folder = |network: &str| {
        let folder = objects.join(network);
        data_dir::prepare(&folder).unwrap();
        folder
    };
    let (public, private) = (folder("public"), folder(private().as_str()));
    let (orphan, root) = (orphan(), hex::encode(held.root.as_bytes()));
    let without_a_row = [
        public.join(format!("{orphan}.blocks")),
        public.join(format!("{orphan}.proofs")),
        // The other network holds the object, this one does not.
        private.join(format!("{root}.blocks")),
        private.join(format!("{orphan}.proofs")),
    ];
    let other_names = [
        public.join("notes.txt"),
        public.join(&orphan),
        public.join(format!("{}.blocks", &orphan[2..])),
        public.join(format!("{orphan}5a.blocks")),
        public.join(format!("{}.blocks", orphan.to_uppercase())),
        public.join(format!("{orphan}.blocks.old")),
        public.join(format!("{orphan}.manifest")),
        objects.join(format!("{orphan}.blocks")),
        folder("other").join(format!("{orphan}.blocks")),
        place.data_dir.join(format!("{orphan}.blocks")),
    ];
    for path in without_a_row.iter().chain(&other_names) {
        fs::write(path, "bytes").unwrap();
    }

    let deleted = place.store.sweep().unwrap();

    for path in &without_a_row {
        assert!(!path.exists(), "kept {}", path.display());
    }
    assert_eq!(deleted, 4);
    for path in &other_names {
        assert!(path.exists(), "deleted {}", path.display());
    }
    assert_eq!(place.store.list(&super::public()).unwrap(), [held]);
    place.assert_whole(&object);
    assert_eq!(place.store.sweep().unwrap(), 0);
}

/// The node may start while a command imports: at every step the files have their row, or a name
/// that the sweep does not take.
#[test]
fn a_live_import_survives_the_sweep() {
    let place = Place::new();
    let object = pattern(3 * BLOCK);
    let node = ObjectStore::open(&place.data_dir).unwrap();
    for after in [0, BLOCK, 3 * BLOCK] {
        let mut swept = None;
        let step = || {
            swept = Some(node.sweep().map_err(io::Error::other)?);
            Ok(())
        };
        let mut source = Source::new(&object[..]).then(after, step);
        let held = place.import_as(&public(), WIDE, &mut source, object.len() as u64);
        drop(source);
        assert_eq!(swept, Some(0), "the import did not read on after {after}");
        let held = held.unwrap();
        place.assert_whole(&object);
        assert!(place.store.remove(&public(), &held.root).unwrap());
    }

    // The root is in the row and the files have their names, but the object is not held yet.
    place.import(WIDE, &object).unwrap();
    place
        .raw()
        .execute("UPDATE objects SET state = 'importing'", [])
        .unwrap();
    assert_eq!(node.sweep().unwrap(), 0);
    place.assert_whole(&object);
}

/// An import that names the object of an orphan now writes its row in a transaction. The sweep
/// asks for the row and deletes the file in one of its own, so it waits for the other one or
/// gives up, and never deletes on what was true before.
#[test]
fn the_sweep_deletes_no_file_while_an_import_writes_its_row() {
    let place = Place::new();
    let folder = place.data_dir.join(OBJECTS_FOLDER).join("public");
    data_dir::prepare(&folder).unwrap();
    let file = folder.join(format!("{}.blocks", orphan()));
    fs::write(&file, "bytes").unwrap();
    assert_eq!(place.store.sweep().unwrap(), 1);

    fs::write(&file, "bytes").unwrap();
    let import = place.raw();
    import
        .execute_batch(&format!(
            "BEGIN IMMEDIATE;
             INSERT INTO objects (network, root, state, manifest, stored_bytes)
             VALUES ('public', x'{}', 'importing', x'00', 1);",
            orphan()
        ))
        .unwrap();
    let meanwhile = place.store.sweep();
    assert!(file.is_file(), "deleted beside the import: {meanwhile:?}");
    import.execute_batch("COMMIT").unwrap();
    assert_eq!(place.store.sweep().unwrap(), 0);
    assert!(file.is_file());
}

#[test]
fn folders_are_0700_files_0600_and_a_link_is_not_followed() {
    let place = Place::new();
    let object = pattern(BLOCK + 1);
    let (root, _) = built(&object);
    place.import(WIDE, &object).unwrap();
    let made = entries_below(&place.data_dir);
    for path in &made {
        let path = place.data_dir.join(path);
        let expected = if path.is_dir() { 0o700 } else { 0o600 };
        assert_eq!(
            permission_bits(&path).unwrap(),
            expected,
            "{}",
            path.display()
        );
    }
    for expected in [
        PathBuf::from(OBJECTS_DB_FILE),
        PathBuf::from(OBJECTS_FOLDER),
        PathBuf::from(OBJECTS_FOLDER).join("public"),
    ] {
        assert!(made.contains(&expected), "{made:?}");
    }

    // A link in place of the database, the folder of the objects or the one of a network.
    let network = Path::new(OBJECTS_FOLDER).join("public");
    for name in [
        Path::new(OBJECTS_DB_FILE),
        Path::new(OBJECTS_FOLDER),
        &network,
    ] {
        let place = private_tempdir().unwrap();
        let data_dir = place.path().join("data");
        let elsewhere = place.path().join("elsewhere");
        data_dir::prepare(&data_dir).unwrap();
        if name == network {
            data_dir::prepare(&data_dir.join(OBJECTS_FOLDER)).unwrap();
        }
        if name != Path::new(OBJECTS_DB_FILE) {
            data_dir::prepare(&elsewhere).unwrap();
        }
        symlink(&elsewhere, data_dir.join(name)).unwrap();
        let stored = ObjectStore::open(&data_dir)
            .map_err(ImportError::from)
            .and_then(|store| {
                import_into(
                    &store,
                    &public(),
                    WIDE,
                    &mut Source::new(&object[..]),
                    object.len() as u64,
                )
            });
        assert!(stored.is_err(), "through the link {}", name.display());
        assert_eq!(entries_below(&elsewhere), [""; 0].map(PathBuf::from));
        assert!(!elsewhere.is_file(), "a file was made through a link");
    }

    // A link that waits under the name of a file of the object.
    assert!(place.store.remove(&public(), &root).unwrap());
    let outside = place.root.path().join("outside");
    fs::write(&outside, "kept").unwrap();
    symlink(&outside, place.file(&root, "blocks")).unwrap();
    symlink(&outside, place.file(&root, "proofs")).unwrap();
    place.import(WIDE, &object).unwrap();
    for kind in ["blocks", "proofs"] {
        let made = fs::symlink_metadata(place.file(&root, kind)).unwrap();
        assert!(made.is_file(), "{kind} is a link");
    }
    assert_eq!(fs::read(&outside).unwrap(), b"kept");
    place.assert_whole(&object);
}

#[test]
fn a_removed_object_leaves_no_file_no_byte_and_no_root() {
    let place = Place::new();
    let (first, second) = (pattern(BLOCK + 1), pattern(3 * BLOCK));
    let held = [&first, &second].map(|object| place.import(WIDE, object).unwrap());
    let root = held[0].root;

    assert!(!place.store.remove(&private(), &root).unwrap());
    assert!(place.store.remove(&public(), &root).unwrap());

    assert_eq!(place.store.list(&public()).unwrap(), [held[1]]);
    assert_eq!(place.store.used_bytes().unwrap(), held[1].stored_bytes);
    assert_eq!(object_files(&place.data_dir).len(), 2);
    let database = fs::read(place.data_dir.join(OBJECTS_DB_FILE)).unwrap();
    assert!(
        !database.windows(32).any(|bytes| bytes == root.as_bytes()),
        "the root is still in the database file"
    );
    place.assert_whole(&second);
    assert!(!place.store.remove(&public(), &root).unwrap());
}

/// An importing row is not the object of the owner yet.
#[test]
fn an_object_that_is_not_held_is_neither_listed_nor_removed() {
    let place = Place::new();
    let object = pattern(BLOCK);
    let held = place.import(WIDE, &object).unwrap();
    assert_eq!(place.store.list(&public()).unwrap(), [held]);
    place
        .raw()
        .execute("UPDATE objects SET state = 'importing'", [])
        .unwrap();
    assert_eq!(place.store.list(&public()).unwrap(), []);
    assert!(!place.store.remove(&public(), &held.root).unwrap());
    place.assert_whole(&object);
}
