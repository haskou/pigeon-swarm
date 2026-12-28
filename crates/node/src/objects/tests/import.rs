// SPDX-License-Identifier: AGPL-3.0-only
//! What an import keeps, and what is left of one that failed or was killed.

use std::{cell::Cell, os::unix::fs::symlink, process::Command, sync::mpsc, time::Duration};

use super::*;

/// Copies `folder` as it is on the disk: what a process that dies now leaves there.
fn image(folder: &Path, target: &Path) -> io::Result<()> {
    data_dir::prepare(target).map_err(io::Error::other)?;
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let copy = target.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            image(&entry.path(), &copy)?;
        } else {
            fs::copy(entry.path(), copy)?;
        }
    }
    Ok(())
}

/// The place whose data directory is the image `name` beside the one of `place`.
fn from_image(place: Place, name: &str) -> Place {
    let data_dir = place.root.path().join(name);
    Place {
        store: ObjectStore::open(&data_dir).unwrap(),
        data_dir,
        root: place.root,
    }
}

#[test]
fn every_kept_proof_opens_its_block() {
    for len in [BLOCK, BLOCK + 1, 3 * BLOCK, 40 * BLOCK + 1_234] {
        let place = Place::new();
        let object = pattern(len);
        let answer = place.import(WIDE, &object).unwrap();
        place.assert_whole(&object);
        let (root, stored_bytes) = built(&object);
        let expected = StoredObject {
            root,
            object_len: len as u64,
            stored_bytes,
        };
        assert_eq!(answer, expected);
        assert_eq!(place.store.list(&public()).unwrap(), [expected]);
        assert_eq!(object_files(&place.data_dir).len(), 2, "only the two files");
    }
}

#[test]
fn a_file_that_shrinks_or_grows_and_a_pipe_are_refused_and_leave_nothing() {
    let place = Place::new();
    let path = place.root.path().join("source");
    let object = pattern(3 * BLOCK);
    for len in [
        0,
        BLOCK,
        BLOCK + 10,
        3 * BLOCK - 1,
        3 * BLOCK + 1,
        5 * BLOCK,
    ] {
        fs::write(&path, &object).unwrap();
        let change = || {
            let file = fs::OpenOptions::new().write(true).open(&path)?;
            file.set_len(len as u64)
        };
        let mut source = Source::new(fs::File::open(&path).unwrap()).then(BLOCK, change);
        let refused = place.import_as(&public(), WIDE, &mut source, object.len() as u64);
        assert!(
            matches!(refused, Err(ImportError::LengthChanged)),
            "{len}: {refused:?}"
        );
        place.assert_empty("a changed length");
    }

    let mut source = Source::new(&object[..]).then(BLOCK, || Err(io::Error::other("no disk")));
    let refused = place.import_as(&public(), WIDE, &mut source, object.len() as u64);
    assert!(matches!(refused, Err(ImportError::Read(_))), "{refused:?}");
    place.assert_empty("a failed read");

    let refused = place.import(WIDE, b"");
    assert!(matches!(refused, Err(ImportError::Empty)), "{refused:?}");

    let pipe = place.root.path().join("pipe");
    let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(made.success());
    let link = place.root.path().join("link");
    fs::write(&path, &object).unwrap();
    symlink(&path, &link).unwrap();
    let folder = place.root.path().to_owned();
    let missing = place.root.path().join("missing");

    // An import that waits on the pipe never answers, so it has a thread of its own.
    let (sender, answers) = mpsc::channel();
    let store = ObjectStore::open(&place.data_dir).unwrap();
    std::thread::spawn(move || {
        for path in [pipe, link, folder, PathBuf::from("/dev/zero"), missing] {
            let order = ImportOrder {
                network: &public(),
                cap: StoreCap::new(WIDE).unwrap(),
                block_size: BlockSize::MIN,
            };
            let _ = sender.send((path.clone(), store.import(&order, &path)));
        }
    });
    for _ in 0..4 {
        let (path, refused) = answers
            .recv_timeout(Duration::from_secs(10))
            .expect("the import waits on a file that is none");
        assert!(
            matches!(refused, Err(ImportError::NotAFile)),
            "{}: {refused:?}",
            path.display()
        );
    }
    let (_, refused) = answers.recv_timeout(Duration::from_secs(10)).unwrap();
    let Err(ImportError::Read(reason)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(reason.kind(), io::ErrorKind::NotFound);
    place.assert_empty("no regular file");
}

/// The rows that a killed import leaves: before its root is known, and after.
#[test]
fn the_next_import_clears_a_killed_one_and_gives_its_bytes_back() {
    let place = Place::new();
    place
        .raw()
        .execute(
            "INSERT INTO objects (network, state, stored_bytes) VALUES ('public', 'importing', ?1)",
            [1 << 20],
        )
        .unwrap();
    assert_eq!(place.store.used_bytes().unwrap(), 1 << 20);
    let object = pattern(BLOCK + 1);
    place.import(1 << 20, &object).unwrap();
    assert_eq!(place.store.used_bytes().unwrap(), 65_601);
    place.assert_whole(&object);

    // Killed after its files got their names and before it was held.
    let unheld = |place: &Place| {
        let changed = place
            .raw()
            .execute("UPDATE objects SET state = 'importing'", [])
            .unwrap();
        assert_eq!(changed, 1);
        assert_eq!(place.store.list(&public()).unwrap(), []);
    };
    unheld(&place);
    let other = pattern(3 * BLOCK);
    place.import(WIDE, &other).unwrap();
    assert_eq!(place.store.used_bytes().unwrap(), built(&other).1);
    assert_eq!(object_files(&place.data_dir).len(), 2);
    place.assert_whole(&other);

    unheld(&place);
    let again = place.import(WIDE, &other).unwrap();
    assert_eq!(place.store.list(&public()).unwrap(), [again]);
    place.assert_whole(&other);
}

/// The data directory as it is while an import reads: that import counts whole from its first
/// read, and the next one starts from nothing.
#[test]
fn an_import_killed_between_two_blocks_leaves_nothing_after_the_next_one() {
    let object = pattern(5 * BLOCK);
    let counted = built(&object).1;
    for after in [0, BLOCK, 5 * BLOCK] {
        let place = Place::new();
        let target = place.root.path().join("killed");
        let killed = Cell::new(false);
        let step = || {
            image(&place.data_dir, &target)?;
            killed.set(true);
            Ok(())
        };
        let mut source = Source::new(&object[..]).then(after, step);
        let live = place.import_as(&public(), counted.max(1 << 20), &mut source, 5 * 65_536);
        drop(source);
        assert!(
            killed.get(),
            "the import did not read on after {after} bytes"
        );
        assert!(live.is_ok(), "{live:?}");

        let killed = from_image(place, "killed");
        assert_eq!(killed.store.used_bytes().unwrap(), counted, "after {after}");
        assert_eq!(killed.store.list(&public()).unwrap(), []);
        let other = pattern(16 * BLOCK - 2_048);
        killed.import(1 << 20, &other).unwrap();
        assert_eq!(killed.store.used_bytes().unwrap(), 1 << 20);
        assert_eq!(object_files(&killed.data_dir).len(), 2, "after {after}");
        killed.assert_whole(&other);
    }
}

#[test]
fn a_second_import_beside_a_live_one_is_refused_and_takes_nothing() {
    let place = Place::new();
    let object = pattern(3 * BLOCK);
    let second = ObjectStore::open(&place.data_dir).unwrap();
    let answer = Cell::new(None);
    let step = || {
        let mut source = Source::new(&b"a"[..]);
        answer.set(Some(import_into(&second, &public(), WIDE, &mut source, 1)));
        Ok(())
    };
    let mut source = Source::new(&object[..]).then(BLOCK, step);
    let first = place.import_as(&public(), WIDE, &mut source, object.len() as u64);
    drop(source);
    let refused = answer.take();
    assert!(
        matches!(refused, Some(Err(ImportError::Busy))),
        "{refused:?}"
    );
    first.unwrap();
    assert_eq!(place.store.used_bytes().unwrap(), built(&object).1);
    place.assert_whole(&object);
    place.import(WIDE, b"a").unwrap();
}

#[test]
fn an_object_imported_twice_is_held_and_counted_once() {
    let place = Place::new();
    let object = pattern(BLOCK + 1);
    let first = place.import(WIDE, &object).unwrap();
    assert_eq!(first.root, built(&object).0);
    assert_eq!(place.import(WIDE, &object).unwrap(), first);
    assert_eq!(place.store.list(&public()).unwrap(), [first]);
    assert_eq!(place.store.used_bytes().unwrap(), 65_601);
    assert_eq!(object_files(&place.data_dir).len(), 2);
    place.assert_whole(&object);
}
