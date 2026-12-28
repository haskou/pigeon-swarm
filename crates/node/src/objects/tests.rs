// SPDX-License-Identifier: AGPL-3.0-only
//! The import of an object, its cap and its files, on real files in a data directory. Every
//! kept proof is checked by the verifier that a reader uses.

use std::{fs, io::Read};

use pigeon_crypto::object_blocks::{VerifiedManifest, build::ObjectBuilder};
use pigeon_platform::data_dir::{self, private_tempdir};
use rusqlite::Connection;

use super::test_support::{BLOCK, object_file, object_files, pattern};
use super::*;

mod folders;
mod import;
mod limits;

/// A cap that no test reaches by its length.
const WIDE: u64 = 1 << 40;

/// More reads than any import of these tests needs.
const MOST_READS: usize = 1_000;

struct Place {
    root: tempfile::TempDir,
    data_dir: PathBuf,
    store: ObjectStore,
}

impl Place {
    fn new() -> Self {
        let root = private_tempdir().unwrap();
        let data_dir = root.path().join("data");
        data_dir::prepare(&data_dir).unwrap();
        let store = ObjectStore::open(&data_dir).unwrap();
        Self {
            root,
            data_dir,
            store,
        }
    }

    fn import(&self, cap: u64, object: &[u8]) -> Result<StoredObject, ImportError> {
        let mut source = Source::new(object);
        self.import_as(&public(), cap, &mut source, object.len() as u64)
    }

    fn import_as(
        &self,
        network: &NodeInstanceName,
        cap: u64,
        source: &mut Source<'_>,
        object_len: u64,
    ) -> Result<StoredObject, ImportError> {
        import_into(&self.store, network, cap, source, object_len)
    }

    /// A second connection to the rows, for what no command does.
    fn raw(&self) -> Connection {
        Connection::open(self.data_dir.join(OBJECTS_DB_FILE)).unwrap()
    }

    fn file(&self, root: &ObjectRoot, kind: &str) -> PathBuf {
        object_file(&self.data_dir, &public(), root, kind)
    }

    /// The object is held with its bytes and with a proof for each block that the verifier of
    /// a reader takes.
    fn assert_whole(&self, object: &[u8]) {
        let (root, _) = built(object);
        let blocks = self.file(&root, "blocks");
        assert!(blocks.is_file(), "no file of {} bytes", object.len());
        assert!(fs::read(blocks).unwrap() == object, "other bytes");
        let kept: Vec<u8> = self
            .raw()
            .query_row(
                "SELECT manifest FROM objects WHERE network = 'public' AND root = ?1",
                [root.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        let opened = VerifiedManifest::open(&root, &kept).unwrap();
        let manifest = opened.manifest();
        let proofs = fs::read(self.file(&root, "proofs")).unwrap();
        let levels = usize::try_from((manifest.block_count() - 1).bit_width()).unwrap();
        assert_eq!(proofs.len(), object.chunks(BLOCK).count() * levels * 32);
        for (index, block) in (0..).zip(object.chunks(BLOCK)) {
            let at = usize::try_from(index).unwrap() * levels * 32;
            let slot = &proofs[at..at + levels * 32];
            let (proof, rest) = slot.split_at(manifest.proof_len(index));
            let mut range = opened.range(index, 1).unwrap();
            assert!(range.accept(proof, block).is_ok(), "block {index}");
            assert!(rest.iter().all(|byte| *byte == 0), "slot {index}");
        }
    }

    /// Nothing counts and no file of an object is left.
    fn assert_empty(&self, case: &str) {
        assert_eq!(self.store.used_bytes().unwrap(), 0, "{case}");
        assert_eq!(
            object_files(&self.data_dir),
            [""; 0].map(PathBuf::from),
            "{case}"
        );
    }
}

fn import_into(
    store: &ObjectStore,
    network: &NodeInstanceName,
    cap: u64,
    source: &mut Source<'_>,
    object_len: u64,
) -> Result<StoredObject, ImportError> {
    let order = ImportOrder {
        network,
        cap: StoreCap::new(cap).unwrap(),
        block_size: BlockSize::MIN,
    };
    store.import_from(&order, source, object_len)
}

fn public() -> NodeInstanceName {
    NodeInstanceName::public()
}

fn private() -> NodeInstanceName {
    NodeInstanceName::new(&"0a".repeat(32)).unwrap()
}

/// The root of `object` in blocks of 64 KiB, and what it counts.
fn built(object: &[u8]) -> (ObjectRoot, u64) {
    let mut builder = ObjectBuilder::new(BlockSize::MIN);
    for block in object.chunks(BLOCK) {
        builder.push(block).unwrap();
    }
    let (manifest, _) = builder.finish().unwrap();
    let slot = 32 * u64::from((manifest.manifest().block_count() - 1).bit_width());
    let stored = object.len() as u64 + manifest.manifest().block_count() * slot;
    (*manifest.object_root(), stored)
}

/// What a test does between two reads of an import.
type Step<'a> = Box<dyn FnOnce() -> io::Result<()> + 'a>;

/// The bytes of an import. It gives at most 64 KiB at once, counts the reads and does one step
/// between two of them. An import that never ends fails here.
struct Source<'a> {
    bytes: Box<dyn Read + 'a>,
    reads: usize,
    given: usize,
    step: Option<(usize, Step<'a>)>,
}

impl<'a> Source<'a> {
    fn new(bytes: impl Read + 'a) -> Self {
        Self {
            bytes: Box::new(bytes),
            reads: 0,
            given: 0,
            step: None,
        }
    }

    /// Runs `step` before the first read after `after` bytes.
    fn then(mut self, after: usize, step: impl FnOnce() -> io::Result<()> + 'a) -> Self {
        self.step = Some((after, Box::new(step)));
        self
    }
}

impl Read for Source<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        assert!(self.reads < MOST_READS, "the import does not end");
        if let Some((_, step)) = self.step.take_if(|(after, _)| self.given >= *after) {
            step()?;
        }
        let most = buffer.len().min(BLOCK);
        let count = self.bytes.read(&mut buffer[..most])?;
        self.given += count;
        Ok(count)
    }
}
