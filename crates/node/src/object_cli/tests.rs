// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on a data directory: what they answer, what they refuse and what they make.
//! The expected roots and proofs are those of the frozen file.

use std::fs;

use pigeon_crypto::hex;
use pigeon_platform::{data_dir::private_tempdir, error_chain::chain_text};

use super::*;

mod pull;

use crate::{
    config::test_support::parse,
    objects::{
        OBJECTS_DB_FILE,
        test_support::{entries_below, frozen_objects, object_file},
    },
};

const CAP: [&str; 2] = ["--data-plane-store-cap", "16777216"];

struct Place {
    root: tempfile::TempDir,
    data_dir: PathBuf,
}

impl Place {
    fn new() -> Self {
        let root = private_tempdir().unwrap();
        let data_dir = root.path().join("data");
        data_dir::prepare(&data_dir).unwrap();
        Self { root, data_dir }
    }

    /// Runs `action` for the private network `one`, or for the public one.
    fn run_in(
        &self,
        private: bool,
        options: &[&str],
        action: ObjectAction,
    ) -> Result<String, ObjectCliError> {
        let data_dir = self.data_dir.to_str().unwrap();
        let place = ["--data-dir", data_dir, "--private-network", "6f6e65"];
        let command = ObjectCommand {
            network: private.then(|| NetworkId::new(b"one".to_vec()).unwrap()),
            action,
        };
        let mut out = Vec::new();
        run(&command, &parse(&[&place, options].concat()), &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn run(&self, options: &[&str], action: ObjectAction) -> Result<String, ObjectCliError> {
        self.run_in(false, options, action)
    }

    fn import(&self, object: &[u8]) -> ObjectAction {
        let file = self.root.path().join("file");
        fs::write(&file, object).unwrap();
        ObjectAction::Import { file }
    }
}

#[test]
fn without_a_cap_import_stores_nothing_and_says_why() {
    let place = Place::new();
    let refused = place.run(&[], place.import(b"bytes"));
    assert!(
        matches!(refused, Err(ObjectCliError::NoStoreCap)),
        "{refused:?}"
    );
    let text = chain_text(&refused.unwrap_err());
    assert!(text.contains("--data-plane-store-cap"), "{text}");
    assert_eq!(entries_below(&place.data_dir), [""; 0].map(PathBuf::from));
}

/// The owner frees the disk after the cap is gone.
#[test]
fn list_and_remove_need_no_cap_and_make_nothing() {
    let place = Place::new();
    let object = &frozen_objects()[2];
    let root = object.root;
    assert_eq!(place.run(&[], ObjectAction::List).unwrap(), "");
    let refused = place.run(&[], ObjectAction::Remove { root });
    assert!(
        matches!(refused, Err(ObjectCliError::UnknownObject)),
        "{refused:?}"
    );
    assert_eq!(entries_below(&place.data_dir), [""; 0].map(PathBuf::from));

    let small = [&CAP[..], &["--data-plane-block-kib", "64"]].concat();
    place.run(&small, place.import(&object.object)).unwrap();
    let text = hex::encode(root.as_bytes());
    assert_eq!(
        place.run(&[], ObjectAction::List).unwrap(),
        format!("object={text} bytes=65537 stored=65601\n")
    );
    assert_eq!(
        place.run(&[], ObjectAction::Remove { root }).unwrap(),
        format!("removed object={text}\n")
    );
    assert_eq!(place.run(&[], ObjectAction::List).unwrap(), "");
}

#[test]
fn an_import_gives_the_frozen_root_and_the_same_bytes() {
    for frozen in frozen_objects() {
        let place = Place::new();
        let kib = frozen.block_kib.to_string();
        let options = [&CAP[..], &["--data-plane-block-kib", &kib]].concat();
        let len = frozen.object.len();
        assert_eq!(
            place.run(&options, place.import(&frozen.object)).unwrap(),
            format!(
                "uploaded object={} bytes={len}\n",
                hex::encode(frozen.root.as_bytes())
            )
        );
        let network = NodeInstanceName::public();
        let read = |kind| fs::read(object_file(&place.data_dir, &network, &frozen.root, kind));
        assert!(read("blocks").unwrap() == frozen.object, "{len}");
        // Every slot has the length of the longest proof, which is the one of block 0.
        let slots: Vec<u8> = frozen
            .proofs
            .iter()
            .flat_map(|proof| {
                let mut slot = proof.clone();
                slot.resize(frozen.proofs[0].len(), 0);
                slot
            })
            .collect();
        assert!(read("proofs").unwrap() == slots, "{len}");
    }
}

#[test]
fn an_object_belongs_to_the_network_of_the_command() {
    let place = Place::new();
    let object = &frozen_objects()[0];
    let root = object.root;
    let line = format!("object={} bytes=1 stored=1\n", hex::encode(root.as_bytes()));
    place
        .run_in(true, &CAP, place.import(&object.object))
        .unwrap();
    let list = |private| place.run_in(private, &CAP, ObjectAction::List).unwrap();
    // One block of one byte has one hash in blocks of every size, and another manifest.
    assert_ne!(list(true), "", "the private network holds nothing");
    assert_eq!(list(false), "");
    assert_ne!(list(true), line, "the default block size is 256 KiB");

    let small = [&CAP[..], &["--data-plane-block-kib", "64"]].concat();
    place.run(&small, place.import(&object.object)).unwrap();
    assert_eq!(list(false), line);
    let refused = place.run_in(true, &CAP, ObjectAction::Remove { root });
    assert!(
        matches!(refused, Err(ObjectCliError::UnknownObject)),
        "{refused:?}"
    );
    place.run(&CAP, ObjectAction::Remove { root }).unwrap();
    assert_eq!(list(false), "");
    assert_ne!(list(true), "");
}

#[test]
fn a_network_or_a_data_directory_that_is_not_there_is_refused_and_not_made() {
    let place = Place::new();
    let other = ObjectCommand {
        network: Some(NetworkId::new(b"other".to_vec()).unwrap()),
        action: place.import(b"bytes"),
    };
    let data_dir = place.data_dir.to_str().unwrap();
    let config = parse(&[&CAP[..], &["--data-dir", data_dir]].concat());
    let refused = run(&other, &config, &mut Vec::new());
    assert!(
        matches!(refused, Err(ObjectCliError::Network(_))),
        "{refused:?}"
    );
    assert_eq!(entries_below(&place.data_dir), [""; 0].map(PathBuf::from));

    fs::remove_dir(&place.data_dir).unwrap();
    for action in [place.import(b"bytes"), ObjectAction::List] {
        let refused = place.run(&CAP, action);
        assert!(
            matches!(refused, Err(ObjectCliError::DataDir(_))),
            "{refused:?}"
        );
        assert!(!place.data_dir.exists());
    }
}

/// The owner reads the root from `list` when the answer of the import was lost.
#[test]
fn an_answer_that_cannot_be_written_is_an_error_and_the_object_is_held() {
    struct Closed;
    impl io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let place = Place::new();
    let data_dir = place.data_dir.to_str().unwrap();
    let config = parse(&[&CAP[..], &["--data-dir", data_dir]].concat());
    for (action, held) in [(place.import(b"bytes"), 1), (ObjectAction::List, 1)] {
        let command = ObjectCommand {
            network: None,
            action,
        };
        let refused = run(&command, &config, &mut Closed);
        assert!(
            matches!(refused, Err(ObjectCliError::Output(_))),
            "{refused:?}"
        );
        assert!(place.data_dir.join(OBJECTS_DB_FILE).is_file());
        let listed = place.run(&CAP, ObjectAction::List).unwrap();
        assert_eq!(listed.lines().count(), held);
    }
}
