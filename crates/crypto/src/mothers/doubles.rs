// SPDX-License-Identifier: AGPL-3.0-only
//! The port doubles that the tests of every crate share: the memory probes of
//! an unlock and a receiver's two tables, the sessions table behind
//! [`SessionRecordStore`] and the seen base keys behind [`SeenBaseKeys`].
//! Only storage and the memory reading are doubled: the records are real
//! libsignal sessions, each read through the [`StoredRowReader`] of that read
//! (ADR 0011 section 2.6), and the Argon2id behind an unknown reading is the
//! real one. The invariants of the parent module hold here.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use pigeon_platform::memory::{MemInfo, MemoryProbe};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordStore, SessionStoreFailure,
    StoredRowReader,
};
use crate::session::seen_base_key::{SeenBaseKey, SeenBaseKeys};

/// A memory probe whose reading is unknown: an unlock skips the advisory
/// check and never raises the cost (ADR 0002 section 2.4 step 2, section 2.5
/// step 3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    #[inline(never)]
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A memory probe that reads the same figures at every call: the machine of a
/// test whose raise or advisory check depends on how much memory it has (ADR
/// 0002 section 2.4 step 2, section 2.5 step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedMemory(pub MemInfo);

impl MemoryProbe for FixedMemory {
    #[inline(never)]
    fn read(&self) -> Option<MemInfo> {
        Some(self.0)
    }
}

/// A memory probe that answers its readings in order and then repeats the last
/// one, and counts the readings: the machine of a test whose second reading (the
/// one right before a raised derivation, ADR 0002 section 2.5 step 4) differs
/// from the first, or that asserts how often the unlock reads. No readings at
/// all answer unknown.
#[derive(Debug, Default)]
pub struct ScriptedMemory {
    readings: Vec<Option<MemInfo>>,
    reads: AtomicUsize,
}

impl ScriptedMemory {
    /// A probe that answers `readings` in order, then the last one for ever.
    #[must_use]
    #[inline(never)]
    pub fn answering(readings: &[Option<MemInfo>]) -> Self {
        Self {
            readings: readings.to_vec(),
            reads: AtomicUsize::new(0),
        }
    }

    /// How many readings this probe answered.
    #[must_use]
    #[inline(never)]
    pub fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl MemoryProbe for ScriptedMemory {
    #[inline(never)]
    fn read(&self) -> Option<MemInfo> {
        let index = self.reads.fetch_add(1, Ordering::SeqCst);
        self.readings
            .get(index)
            .or_else(|| self.readings.last())
            .copied()
            .flatten()
    }
}

/// The sessions table of one device as a map: one row per address (ADR 0011
/// section 2.6, R1), the exact bytes the session exported.
///
/// `reads` counts the reads; `fail_reads` and `fail_writes` make the store
/// fail the way a locked or broken database does.
#[derive(Default)]
pub struct MemorySessions {
    /// The rows, keyed by [`SessionRecordAddress::as_str`].
    pub rows: HashMap<String, Vec<u8>>,
    /// Every read answers [`SessionStoreFailure`] while this is set.
    pub fail_reads: Cell<bool>,
    /// Every write answers [`SessionStoreFailure`] while this is set.
    pub fail_writes: bool,
    /// The reads answered or failed so far.
    pub reads: Cell<usize>,
}

impl MemorySessions {
    /// Stores `bytes` as the row of `address` with no check, the way a
    /// damaged or edited database holds it: a value that
    /// `Session::commit_record` never writes is planted here.
    #[inline(never)]
    pub fn plant(&mut self, address: &SessionRecordAddress, bytes: &[u8]) {
        self.rows
            .insert(address.as_str().to_owned(), bytes.to_vec());
    }
}

impl SessionRecordStore for MemorySessions {
    #[inline(never)]
    fn read_record(
        &self,
        address: &SessionRecordAddress,
        reader: StoredRowReader<'_>,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        self.reads.set(self.reads.get() + 1);
        if self.fail_reads.get() {
            return Err(SessionStoreFailure);
        }
        let stored = self.rows.get(address.as_str());
        Ok(stored.map(|bytes| reader.record(Zeroizing::new(bytes.clone()))))
    }

    #[inline(never)]
    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        if self.fail_writes {
            return Err(SessionStoreFailure);
        }
        self.rows
            .insert(address.as_str().to_owned(), record.to_vec());
        Ok(())
    }
}

/// The seen base keys of one device as a list: what the caller committed, as
/// the store's table answers after its commits (ADR 0011 section 2.6, "Replay
/// and delivery order"). It counts the lookups it answers.
#[derive(Default)]
pub struct MemorySeen {
    committed: Mutex<Vec<SeenBaseKey>>,
    asks: AtomicUsize,
}

impl MemorySeen {
    /// What a commit of `base_key` leaves behind.
    #[inline(never)]
    pub fn commit(&self, base_key: SeenBaseKey) {
        self.committed().push(base_key);
    }

    /// Whether no base key was committed.
    #[must_use]
    #[inline(never)]
    pub fn is_empty(&self) -> bool {
        self.committed().is_empty()
    }

    /// How many lookups this port answered.
    #[must_use]
    #[inline(never)]
    pub fn asks(&self) -> usize {
        self.asks.load(Ordering::SeqCst)
    }

    /// The committed keys; a test that panicked while holding them left them
    /// whole, so a poisoned lock still reads.
    fn committed(&self) -> MutexGuard<'_, Vec<SeenBaseKey>> {
        self.committed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl SeenBaseKeys for MemorySeen {
    #[inline(never)]
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        self.asks.fetch_add(1, Ordering::SeqCst);
        Ok(self.committed().contains(base_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_records::device_list::DeviceSet;
    use crate::mothers::device_auth_public_key;
    use crate::test_directory::{SEED_V1, TestAccount, device};

    #[test]
    fn the_unknown_memory_double_has_no_reading() {
        assert_eq!(UnknownMemory.read(), None);
    }

    #[test]
    fn the_fixed_memory_double_reads_its_figures_every_time() {
        let figures = MemInfo {
            available: 7,
            total: 9,
        };
        let probe = FixedMemory(figures);
        assert_eq!(probe.read(), Some(figures));
        assert_eq!(probe.read(), Some(figures));
    }

    #[test]
    fn the_scripted_memory_double_answers_in_order_repeats_the_last_and_counts() {
        let first = MemInfo {
            available: 1,
            total: 2,
        };
        let last = MemInfo {
            available: 3,
            total: 4,
        };
        let probe = ScriptedMemory::answering(&[Some(first), None, Some(last)]);
        assert_eq!(probe.reads(), 0);
        assert_eq!(probe.read(), Some(first));
        assert_eq!(probe.read(), None);
        assert_eq!(probe.reads(), 2);
        assert_eq!(probe.read(), Some(last));
        assert_eq!(probe.read(), Some(last));
        assert_eq!(probe.reads(), 4);
    }

    #[test]
    fn a_scripted_memory_double_without_readings_answers_unknown() {
        let probe = ScriptedMemory::answering(&[]);
        assert_eq!(probe.read(), None);
        assert_eq!(probe.reads(), 1);
    }

    #[test]
    fn a_planted_row_is_stored_as_given_and_read_back() {
        let account = TestAccount::of(SEED_V1);
        let mut devices = DeviceSet::new();
        devices
            .add(device(1), device_auth_public_key())
            .expect("free id");
        let address =
            SessionRecordAddress::of(&account.active_device(&devices, 1)).expect("address");
        let planted = [0x03, 0, 0, 0];
        let mut sessions = MemorySessions::default();
        let before = sessions.read_record(&address, StoredRowReader::for_a_store_double());
        assert!(matches!(before, Ok(None)));

        sessions.plant(&address, &planted);

        let after = sessions.read_record(&address, StoredRowReader::for_a_store_double());
        assert!(matches!(after, Ok(Some(_))));
        assert_eq!(
            sessions.rows.get(address.as_str()).map(Vec::as_slice),
            Some(planted.as_slice())
        );
        assert_eq!(sessions.rows.len(), 1);
        assert_eq!(sessions.reads.get(), 2);
    }

    #[test]
    fn a_seen_double_holds_the_committed_keys_and_counts_its_lookups() {
        let first = SeenBaseKey::for_tests(1, 2, 3).expect("a base key");
        let other = SeenBaseKey::for_tests(1, 2, 4).expect("a base key");
        let seen = MemorySeen::default();
        assert!(seen.is_empty());
        seen.commit(first);
        assert!(!seen.is_empty());
        assert_eq!(seen.asks(), 0);
        assert_eq!(seen.contains(&first), Ok(true));
        assert_eq!(seen.contains(&other), Ok(false));
        assert_eq!(seen.asks(), 2);
    }
}
