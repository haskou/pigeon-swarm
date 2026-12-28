// SPDX-License-Identifier: AGPL-3.0-only
//! A disk that begins to refuse.

use std::{
    fs::File,
    io,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use crate::objects::{
    serve::ObjectPart,
    sink::{NodeDisk, PullDisk},
};

/// What the disk refuses.
#[derive(Clone, Copy, Debug)]
pub(super) enum Refused {
    /// The write with this number, from 0, and every later one.
    Write(usize),
    /// Each wait for the disk.
    Sync,
}

/// The real disk, which begins to refuse with an error of this kind.
pub(super) struct BadDisk {
    refused: Refused,
    kind: io::ErrorKind,
    writes: AtomicUsize,
    /// The part and the place of each write that went through.
    log: Mutex<Vec<(ObjectPart, u64)>>,
}

impl BadDisk {
    pub(super) fn new(refused: Refused, kind: io::ErrorKind) -> Arc<Self> {
        Arc::new(Self {
            refused,
            kind,
            writes: AtomicUsize::new(0),
            log: Mutex::default(),
        })
    }

    pub(super) fn log(&self) -> Vec<(ObjectPart, u64)> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl PullDisk for BadDisk {
    fn write(&self, part: ObjectPart, file: &File, bytes: &[u8], at: u64) -> io::Result<()> {
        let number = self.writes.fetch_add(1, Ordering::AcqRel);
        if matches!(self.refused, Refused::Write(first) if number >= first) {
            return Err(self.kind.into());
        }
        NodeDisk.write(part, file, bytes, at)?;
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        log.push((part, at));
        Ok(())
    }

    fn sync(&self, part: ObjectPart, file: &File) -> io::Result<()> {
        match self.refused {
            Refused::Sync => Err(self.kind.into()),
            Refused::Write(_) => NodeDisk.sync(part, file),
        }
    }
}
