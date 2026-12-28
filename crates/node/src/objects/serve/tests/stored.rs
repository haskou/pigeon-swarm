// SPDX-License-Identifier: AGPL-3.0-only
//! The objects of the real store: what is served, and what looks like an unknown object.

use std::{
    fs::{self, File},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use pigeon_crypto::object_blocks::VerifiedManifest;
use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::{block_protocol::BlockRange, object_manifest::BlockSize};
use rusqlite::{Connection, params};

use super::{
    super::*,
    support::{NODE, limits, stranger},
};
use crate::{
    mailbox_v1::replica::ReplicaPeers,
    objects::{
        ImportOrder, OBJECTS_DB_FILE, OBJECTS_FOLDER, StoreCap,
        test_support::{BLOCK, object_file, pattern},
    },
};

/// Three blocks, the last one short.
const OBJECT_BYTES: usize = 2 * BLOCK + 7;

/// The real objects, with a count of the lookups.
struct Counted {
    objects: StoredObjects,
    lookups: Arc<AtomicUsize>,
}

impl HeldObjects for Counted {
    fn manifest(&self, root: &ObjectRoot) -> Result<Option<ObjectManifest>, ObjectStoreError> {
        self.lookups.fetch_add(1, Ordering::AcqRel);
        self.objects.manifest(root)
    }

    fn read(
        &self,
        root: &ObjectRoot,
        manifest: &ObjectManifest,
        part: ObjectPart,
        at: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        self.objects.read(root, manifest, part, at, buffer)
    }
}

/// An object in the store.
pub(super) struct Held {
    root: ObjectRoot,
    bytes: Vec<u8>,
}

/// A data directory with objects and the server of its public network.
pub(super) struct Stored {
    place: tempfile::TempDir,
    store: ObjectStore,
    server: ObjectServer,
    lookups: Arc<AtomicUsize>,
}

fn private() -> NodeInstanceName {
    NodeInstanceName::new(&"0a".repeat(32)).unwrap()
}

impl Stored {
    pub(super) fn new() -> Self {
        let place = private_tempdir().unwrap();
        let store = ObjectStore::open(place.path()).unwrap();
        let lookups = Arc::default();
        let objects = Counted {
            objects: StoredObjects {
                store: Arc::new(Mutex::new(ObjectStore::open(place.path()).unwrap())),
                data_dir: place.path().to_owned(),
                network: NodeInstanceName::public(),
            },
            lookups: Arc::clone(&lookups),
        };
        let server = ObjectServer::new(
            Arc::new(objects),
            limits(),
            ListedPeers::Public(ReplicaPeers::default()),
            ReadPlaces::new(16),
        );
        Self {
            place,
            store,
            server,
            lookups,
        }
    }

    /// Stores an object whose first byte is `name` for `network`.
    fn object_of(&self, network: &NodeInstanceName, name: u8) -> Held {
        let mut bytes = pattern(OBJECT_BYTES);
        bytes[0] = name;
        let order = ImportOrder {
            network,
            cap: StoreCap::new(1 << 30).unwrap(),
            block_size: BlockSize::MIN,
        };
        let imported = self
            .store
            .import_from(&order, &mut &bytes[..], OBJECT_BYTES as u64);
        let root = imported.unwrap().root;
        Held { root, bytes }
    }

    pub(super) fn public_object(&self, name: u8) -> Held {
        self.object_of(&NodeInstanceName::public(), name)
    }

    /// The file of `held` in the public network that ends in `.<kind>`.
    fn file(&self, held: &Held, kind: &str) -> PathBuf {
        let public = NodeInstanceName::public();
        object_file(self.place.path(), &public, &held.root, kind)
    }

    /// Changes the row of `held` with the statement `change`, whose `?1` is the root.
    fn change_row(&self, held: &Held, change: &str) {
        let raw = Connection::open(self.place.path().join(OBJECTS_DB_FILE)).unwrap();
        let rows = raw.execute(change, params![held.root.as_bytes()]);
        assert_eq!(rows.unwrap(), 1, "{change}");
    }

    async fn ask(&self, request: BlockRequest) -> Result<ObjectAnswer, Refusal> {
        let provider = self.server.provider(stranger(1), NODE);
        provider.admit(&request).await
    }

    /// The answer to a request for every block of `held`.
    pub(super) async fn answer(&self, held: &Held) -> Result<ObjectAnswer, Refusal> {
        let range = BlockRange::new(0, 3).unwrap();
        self.ask(BlockRequest::Range(held.root, range)).await
    }

    /// The files of objects that this process has open.
    pub(super) fn open_files(&self) -> Vec<String> {
        let folder = self.place.path().join(OBJECTS_FOLDER);
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.unwrap().path()).ok())
            .filter(|file| file.starts_with(&folder))
            .map(|file| file.display().to_string())
            .collect()
    }
}

fn change_length(file: &Path, change: i64) {
    let file = File::options().write(true).open(file).unwrap();
    let len = file.metadata().unwrap().len();
    file.set_len(len.checked_add_signed(change).unwrap())
        .unwrap();
}

/// Puts `file` elsewhere and a link to it in its place.
fn put_behind_a_link(file: &Path) {
    let elsewhere = file.with_extension("elsewhere");
    fs::rename(file, &elsewhere).unwrap();
    symlink(&elsewhere, file).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_held_object_is_served_with_the_proofs_that_open_it() {
    let stored = Stored::new();
    let held = stored.public_object(1);
    let mut answer = stored.answer(&held).await.unwrap();
    let manifest = VerifiedManifest::open(&held.root, &answer.manifest().encode()).unwrap();
    let mut range = manifest.range(0, 3).unwrap();
    for (index, block) in (0..).zip(held.bytes.chunks(BLOCK)) {
        assert_eq!(answer.stored_len(index).await, Ok(block.len() as u64));
        let proof = answer.proof(index).await.unwrap();
        // From the middle, as after a short read.
        let mut read = Vec::new();
        for (from, len) in [(0, 5), (5, block.len() - 5)] {
            let mut buffer = vec![0; len];
            let count = answer.read(index, from, &mut buffer).await.unwrap();
            assert_eq!(count, len, "block {index}");
            read.extend(buffer);
        }
        assert!(range.accept(&proof, &read).is_ok(), "block {index}");
    }
}

/// What the owner or an accident did to an object, or `None` for one that is as it was.
type Harm = fn(&Stored, &Held);

#[tokio::test(start_paused = true)]
async fn unknown_other_network_half_pulled_removed_and_damaged_give_the_same_byte() {
    let harms: [(&str, Harm); 14] = [
        ("removed", |stored, held| {
            let public = NodeInstanceName::public();
            assert!(stored.store.remove(&public, &held.root).unwrap());
        }),
        ("no manifest", |stored, held| {
            stored.change_row(held, "UPDATE objects SET manifest = x'00' WHERE root = ?1");
        }),
        ("short blocks", |stored, held| {
            change_length(&stored.file(held, "blocks"), -1);
        }),
        ("long blocks", |stored, held| {
            change_length(&stored.file(held, "blocks"), 1);
        }),
        ("short proofs", |stored, held| {
            change_length(&stored.file(held, "proofs"), -1);
        }),
        ("long proofs", |stored, held| {
            change_length(&stored.file(held, "proofs"), 1);
        }),
        ("no blocks", |stored, held| {
            fs::remove_file(stored.file(held, "blocks")).unwrap();
        }),
        ("no proofs", |stored, held| {
            fs::remove_file(stored.file(held, "proofs")).unwrap();
        }),
        ("blocks behind a link", |stored, held| {
            put_behind_a_link(&stored.file(held, "blocks"));
        }),
        ("proofs behind a link", |stored, held| {
            put_behind_a_link(&stored.file(held, "proofs"));
        }),
        ("a folder", |stored, held| {
            fs::remove_file(stored.file(held, "blocks")).unwrap();
            fs::create_dir(stored.file(held, "blocks")).unwrap();
        }),
        ("another network", |stored, held| {
            let public = NodeInstanceName::public();
            assert!(stored.store.remove(&public, &held.root).unwrap());
            stored.object_of(&private(), held.bytes[0]);
        }),
        // The files of the other network lie in the folder of this one.
        ("another network, with files", |stored, held| {
            let network = private();
            let change = format!(
                "UPDATE objects SET network = '{}' WHERE root = ?1",
                network.as_str()
            );
            stored.change_row(held, &change);
        }),
        // The last one: an import deletes the row of an import that did not end.
        ("not whole yet", |stored, held| {
            stored.change_row(
                held,
                "UPDATE objects SET state = 'importing' WHERE root = ?1",
            );
        }),
    ];
    let stored = Stored::new();
    let mut objects = vec![(
        "unknown",
        Held {
            root: ObjectRoot::new([0x5a; 32]),
            bytes: Vec::new(),
        },
    )];
    for (name, (label, harm)) in (1..).zip(harms) {
        let held = stored.public_object(name);
        assert!(stored.answer(&held).await.is_ok(), "control: {label}");
        harm(&stored, &held);
        objects.push((label, held));
    }

    let mut other_answers = Vec::new();
    for (label, held) in &objects {
        // The last range is one that the object does not have.
        let ranges = [(0, 3), (3, 1)].map(|(first, count)| {
            let range = BlockRange::new(first, count).unwrap();
            BlockRequest::Range(held.root, range)
        });
        for request in [BlockRequest::Manifest(held.root)]
            .into_iter()
            .chain(ranges)
        {
            let before = stored.lookups.load(Ordering::Acquire);
            let refusal = stored.ask(request).await.err();
            let lookups = stored.lookups.load(Ordering::Acquire) - before;
            if (refusal, lookups) != (Some(Refusal::Unavailable), 1) {
                other_answers.push((*label, refusal, lookups));
            }
        }
    }
    assert_eq!(other_answers, [], "told apart from an unknown object");
}

/// What happens to a file of an object.
type Change = fn(&Path);

/// The files are opened again for each read, so each read checks them again.
#[tokio::test(start_paused = true)]
async fn a_file_that_changes_during_an_answer_is_not_read() {
    let changes: [(&str, Change); 4] = [
        ("shorter", |file| change_length(file, -1)),
        ("longer", |file| change_length(file, 1)),
        ("a link", put_behind_a_link),
        ("gone", |file| fs::remove_file(file).unwrap()),
    ];
    let stored = Stored::new();
    let mut read = Vec::new();
    for (name, (label, change)) in (1..).zip(changes) {
        let held = stored.public_object(name);
        let mut answer = stored.answer(&held).await.unwrap();
        let mut buffer = vec![0; COPY_BYTES];
        assert!(answer.proof(0).await.is_ok(), "control: {label}");
        assert!(answer.read(0, 0, &mut buffer).await.is_ok(), "control");
        for kind in ["blocks", "proofs"] {
            change(&stored.file(&held, kind));
        }
        if answer.proof(1).await.is_ok() {
            read.push((label, "proof"));
        }
        if answer.read(1, 0, &mut buffer).await.is_ok() {
            read.push((label, "block"));
        }
    }
    assert_eq!(read, [], "read from a file that is not the object");
}
