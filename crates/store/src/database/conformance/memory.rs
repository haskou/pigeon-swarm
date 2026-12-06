// SPDX-License-Identifier: AGPL-3.0-only
//! The in-memory test backend: rows in a sorted map, one head, one writer at
//! a time. It encrypts nothing and checks nothing of its own (no name, no
//! tag), so every refusal the suite sees through it comes from
//! [`Database`](crate::database::Database). Values stay in zeroizing buffers.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use super::Planting;
use crate::database::{RawHead, RawRow, RecordBackend, SetScan, TAG_LEN, Tables};
use crate::error::StoreError;

/// A stored row.
#[derive(Clone)]
struct Row {
    seq: u64,
    tag: [u8; TAG_LEN],
    value: Zeroizing<Vec<u8>>,
}

impl Row {
    fn of(row: &RawRow) -> Self {
        Self {
            seq: row.seq,
            tag: row.tag,
            value: row.value.clone(),
        }
    }

    fn raw(&self) -> RawRow {
        RawRow {
            seq: self.seq,
            tag: self.tag,
            value: self.value.clone(),
        }
    }
}

/// The rows and the head of one state; `head` is `None` before the store is
/// made.
#[derive(Clone, Default)]
struct Data {
    rows: BTreeMap<String, Row>,
    head: Option<RawHead>,
}

/// The committed state, the writes of the open transaction and its writer.
#[derive(Default)]
struct State {
    committed: Data,
    /// The handle that holds the write lock, and its writes so far.
    open: Option<(u64, Data)>,
    /// Set by [`Planting::fail_container`]: every operation fails.
    failed: bool,
    handles: u64,
}

/// One store in memory that every handle of it shares.
#[derive(Clone, Default)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
}

impl MemoryStore {
    /// A new, unmade store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Planting for MemoryStore {
    fn handle(&self, tables: Tables) -> Result<Box<dyn RecordBackend>, StoreError> {
        let mut state = self.lock();
        match (tables, state.committed.head) {
            (Tables::Create, Some(_)) => return Err(StoreError::StorageMissingOrPresent),
            (Tables::Create, None) => state.committed.head = Some(RawHead::EMPTY),
            (Tables::Require, None) => return Err(StoreError::RecordSetAuthentication),
            (Tables::Require, Some(_)) => {}
        }
        state.handles += 1;
        Ok(Box::new(MemoryBackend {
            store: self.clone(),
            id: state.handles,
        }))
    }

    fn fail_container(&self) {
        self.lock().failed = true;
    }
}

/// A handle on a [`MemoryStore`].
pub(super) struct MemoryBackend {
    store: MemoryStore,
    id: u64,
}

impl MemoryBackend {
    /// Runs `work` on the state this handle sees: the writes of its own open
    /// transaction, else the committed state. Outside a transaction a write
    /// fails while another handle holds the write lock.
    fn with<T>(
        &self,
        writes: bool,
        work: impl FnOnce(&mut Data) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut guard = self.store.lock();
        let state = &mut *guard;
        if state.failed {
            return Err(StoreError::ContainerAuthentication);
        }
        match &mut state.open {
            Some((owner, data)) if *owner == self.id => work(data),
            Some(_) if writes => Err(StoreError::BackendFault(None)),
            Some(_) | None => work(&mut state.committed),
        }
    }
}

impl RecordBackend for MemoryBackend {
    fn read_row(&self, name: &str) -> Result<Option<RawRow>, StoreError> {
        self.with(false, |data| Ok(data.rows.get(name).map(Row::raw)))
    }

    fn rows_in_range(&self, first: &str, end: &str) -> Result<Vec<(String, RawRow)>, StoreError> {
        self.with(false, |data| {
            if first >= end {
                return Ok(Vec::new());
            }
            Ok(data
                .rows
                .range::<str, _>((Bound::Included(first), Bound::Excluded(end)))
                .map(|(name, row)| (name.clone(), row.raw()))
                .collect())
        })
    }

    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.with(false, |data| {
            if first >= end {
                return Ok(0);
            }
            Ok(data
                .rows
                .range::<str, _>((Bound::Included(first), Bound::Excluded(end)))
                .map(|(_, row)| row.value.len() as u64)
                .sum())
        })
    }

    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.with(false, |data| {
            Ok(data
                .rows
                .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
                .map(|(name, _)| name)
                .take_while(|name| name.starts_with(prefix))
                .cloned()
                .collect())
        })
    }

    fn scan_set(&self) -> Result<SetScan, StoreError> {
        self.with(false, |data| {
            Ok(SetScan {
                head: data.head.ok_or(StoreError::RecordSetAuthentication)?,
                rows: data
                    .rows
                    .iter()
                    .map(|(name, row)| (name.as_bytes().to_vec(), row.tag))
                    .collect(),
            })
        })
    }

    fn read_head(&self) -> Result<RawHead, StoreError> {
        self.with(false, |data| {
            data.head.ok_or(StoreError::RecordSetAuthentication)
        })
    }

    fn write_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError> {
        self.with(true, |data| {
            data.rows.insert(name.to_owned(), Row::of(row));
            Ok(())
        })
    }

    fn remove_row(&self, name: &str) -> Result<bool, StoreError> {
        self.with(true, |data| Ok(data.rows.remove(name).is_some()))
    }

    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        self.with(true, |data| {
            let before = data.rows.len();
            data.rows
                .retain(|name, _| name.as_str() < first || name.as_str() >= end);
            Ok(before - data.rows.len())
        })
    }

    fn write_head(&self, head: &RawHead) -> Result<(), StoreError> {
        self.with(true, |data| match &mut data.head {
            Some(stored) => {
                *stored = *head;
                Ok(())
            }
            None => Err(StoreError::RecordSetAuthentication),
        })
    }

    fn begin(&self) -> Result<(), StoreError> {
        let mut state = self.store.lock();
        if state.failed {
            return Err(StoreError::ContainerAuthentication);
        }
        if state.open.is_some() {
            return Err(StoreError::BackendFault(None));
        }
        state.open = Some((self.id, state.committed.clone()));
        Ok(())
    }

    fn commit(&self) -> Result<(), StoreError> {
        let mut state = self.store.lock();
        if state.failed {
            return Err(StoreError::ContainerAuthentication);
        }
        match state.open.take() {
            Some((writer, data)) if writer == self.id => {
                state.committed = data;
                Ok(())
            }
            other => {
                state.open = other;
                Err(StoreError::BackendFault(None))
            }
        }
    }

    fn rollback(&self) -> Result<(), StoreError> {
        let mut state = self.store.lock();
        if state.failed {
            return Err(StoreError::ContainerAuthentication);
        }
        if matches!(state.open, Some((writer, _)) if writer == self.id) {
            state.open = None;
        }
        Ok(())
    }
}

impl Drop for MemoryBackend {
    /// A handle that goes away gives up its write lock, as a closed
    /// connection does.
    fn drop(&mut self) {
        let mut state = self.store.lock();
        if matches!(state.open, Some((writer, _)) if writer == self.id) {
            state.open = None;
        }
    }
}
