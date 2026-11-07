// SPDX-License-Identifier: AGPL-3.0-only
//! A counting keystore adapter for the tests of the factor module and of the
//! factor modes of `local_protection`, and a counting T1 store for the T1
//! set-up (compiled only under `cfg(test)`).
//!
//! It stands in for the hardware, not for cryptography: the ECDH kinds do a
//! real P-256 scalar multiplication with a software key (the ADR 0008 section
//! 2.11 device scalar), `linux-tpm` a real HMAC-SHA256 with a known key, and
//! the other behaviours return fixed or faulty bytes. It counts the presence
//! and raw-output calls and keeps the last hardware input it received, so a
//! test can prove what `crypto` asked for, and in which order.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use hmac::{KeyInit as _, Mac as _};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::{NonZeroScalar, PublicKey};
use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    KeyLossReason, NewKey, PreparedLocator, RawOutput, RecordedAttempt, Removal, T1Value,
    TemporaryReason,
};
use pigeon_platform::profile_lock::ProfileLock;
use sha2::Sha256;

/// What the adapter does when asked for its raw output.
pub(crate) enum Behaviour {
    /// `x(scalar · peer)` of the received peer point, 32 bytes big-endian.
    SoftwareEcdh([u8; 32]),
    /// `HMAC-SHA256(key, message)` of the received message.
    SoftwareHmac([u8; 32]),
    /// These bytes, whatever the input (a stored value or a stand-in
    /// signature); the count written is their length.
    Fixed(Vec<u8>),
    /// The buffer filled with the bytes, but `count` reported as written.
    WrongCount { bytes: Vec<u8>, count: usize },
    /// 32 bytes that change at every call (a non-deterministic adapter).
    DifferentEachCall,
    /// This error.
    Fail(FactorSourceError),
}

/// The counting adapter.
pub(crate) struct TestSource {
    kind: FactorKind,
    presence: Presence,
    behaviour: Behaviour,
    presence_calls: AtomicUsize,
    raw_calls: AtomicUsize,
    create_calls: AtomicUsize,
    remove_calls: AtomicUsize,
    /// The order of the calls: `'p'` for presence, `'r'` for raw output.
    calls: Mutex<String>,
    last_input: Mutex<Option<Vec<u8>>>,
}

impl TestSource {
    pub(crate) fn new(kind: FactorKind, presence: Presence, behaviour: Behaviour) -> Self {
        Self {
            kind,
            presence,
            behaviour,
            presence_calls: AtomicUsize::new(0),
            raw_calls: AtomicUsize::new(0),
            create_calls: AtomicUsize::new(0),
            remove_calls: AtomicUsize::new(0),
            calls: Mutex::new(String::new()),
            last_input: Mutex::new(None),
        }
    }

    pub(crate) fn raw_calls(&self) -> usize {
        self.raw_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn presence_calls(&self) -> usize {
        self.presence_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn create_calls(&self) -> usize {
        self.create_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn remove_calls(&self) -> usize {
        self.remove_calls.load(Ordering::SeqCst)
    }

    /// The calls in order: `p` presence, `r` raw output.
    pub(crate) fn call_order(&self) -> String {
        self.calls.lock().expect("calls lock").clone()
    }

    /// The bytes of the last hardware input (`None` before any call, empty
    /// for [`HardwareInput::Stored`]).
    pub(crate) fn last_input(&self) -> Option<Vec<u8>> {
        self.last_input.lock().expect("input lock").clone()
    }

    fn record(&self, call: char) {
        self.calls.lock().expect("calls lock").push(call);
    }
}

fn input_bytes(input: HardwareInput<'_>) -> Vec<u8> {
    match input {
        HardwareInput::EcdhPeer(point) => point.to_vec(),
        HardwareInput::HmacMessage(message) | HardwareInput::RsaDigest(message) => message.to_vec(),
        HardwareInput::Stored => Vec::new(),
    }
}

fn software_ecdh(scalar: &[u8; 32], input: HardwareInput<'_>) -> Vec<u8> {
    let HardwareInput::EcdhPeer(point) = input else {
        panic!("an ECDH kind gets a peer point");
    };
    let scalar = NonZeroScalar::try_from(&scalar[..]).expect("a valid test scalar");
    let peer = PublicKey::from_sec1_bytes(point).expect("a valid peer point");
    let shared = (peer.to_projective() * *scalar)
        .to_affine()
        .to_sec1_point(false);
    shared.as_bytes()[1..33].to_vec()
}

fn software_hmac(key: &[u8; 32], input: HardwareInput<'_>) -> Vec<u8> {
    let HardwareInput::HmacMessage(message) = input else {
        panic!("linux-tpm gets the fixed HMAC message");
    };
    hmac_sha256(key, message)
}

#[expect(
    clippy::disallowed_types,
    reason = "test: the stand-in TPM computes a real HMAC-SHA256 under its known key"
)]
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut mac = <hmac::Hmac<Sha256>>::new_from_slice(key).expect("any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

impl pigeon_platform::keystore::test_opening::OpenedForTests for TestSource {}

impl FactorSource for TestSource {
    fn kind(&self) -> FactorKind {
        self.kind
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.presence_calls.fetch_add(1, Ordering::SeqCst);
        self.record('p');
        self.presence
    }

    /// A T0 adapter names its key at `create`, so no name of it is recorded
    /// (holder SL-HOLD-PS967 T3): a wrong adapter for `prepare`, with no I/O.
    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        Ok(match key {
            NewKey::Hardware(_) => Created::Hardware,
            NewKey::Stored { attempt, .. } => Created::Stored(attempt),
        })
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.remove_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        let call = self.raw_calls.fetch_add(1, Ordering::SeqCst);
        self.record('r');
        *self.last_input.lock().expect("input lock") = Some(input_bytes(input));
        let (bytes, count) = match &self.behaviour {
            Behaviour::SoftwareEcdh(scalar) => {
                let bytes = software_ecdh(scalar, input);
                let count = bytes.len();
                (bytes, count)
            }
            Behaviour::SoftwareHmac(key) => {
                let bytes = software_hmac(key, input);
                let count = bytes.len();
                (bytes, count)
            }
            Behaviour::Fixed(bytes) => (bytes.clone(), bytes.len()),
            Behaviour::WrongCount { bytes, count } => (bytes.clone(), *count),
            Behaviour::DifferentEachCall => {
                let byte = u8::try_from(call % 200).expect("small") + 1;
                (vec![byte; 32], 32)
            }
            Behaviour::Fail(error) => return Err(*error),
        };
        let buffer = out.buffer_mut();
        let written = bytes.len().min(buffer.len());
        buffer[..written].copy_from_slice(&bytes[..written]);
        Ok(count)
    }
}

/// What the counting T1 store does.
pub(crate) enum StoreBehaviour {
    /// Stores the value and returns it on every load.
    Keep,
    /// `create` fails with this error and stores nothing.
    FailCreate(FactorSourceError),
    /// Stores the value; every load fails with this error.
    FailLoad(FactorSourceError),
    /// Stores the value but returns it with its last byte flipped on every
    /// load (a store that loses or replaces the value, the same way twice).
    ReturnAnother,
    /// Stores the value, returns it on the first load and a flipped one on
    /// the second (a store that does not answer the same twice).
    ChangeOnSecondLoad,
    /// Stores the value but answers `create` with this error: a `CreateItem`
    /// whose reply came past the bound and that the store ran anyway (holder
    /// SL-HOLD-PS966 F1, the late landing).
    StallCreate(FactorSourceError),
    /// Stores the value but answers `create` as if it made a hardware key: a
    /// store that breaks the port contract and hands back no attempt.
    AnswerHardware,
    /// Stores the value but answers `create` with an attempt of another name,
    /// [`T1TestStore::OTHER_NAME`], on a profile lock of its own: a store that
    /// breaks the port contract and hands back an attempt the set-up did not
    /// record (card PS-979). It holds no item under that name.
    AnswerAnotherName,
}

/// A counting `os-keychain` store for the T1 set-up tests (cards PS-211 and
/// PS-966): it stands in for the OS credential store, not for cryptography. It
/// counts the `create`, load and `remove` calls and keeps the one item it
/// stored, so a test can prove that no item is left after a failure point,
/// and that the item left by a stalled `create` is the one the recorded name
/// removes.
pub(crate) struct T1TestStore {
    behaviour: StoreBehaviour,
    remove_fails: bool,
    /// The directory of the lock an answer of another name holds, removed with
    /// the store ([`T1TestStore::attempt_of_another_name`]).
    other_lock_directory: Mutex<Option<tempfile::TempDir>>,
    item: Mutex<Option<zeroize::Zeroizing<[u8; T1Value::LEN]>>>,
    create_calls: AtomicUsize,
    load_calls: AtomicUsize,
    remove_calls: AtomicUsize,
}

impl T1TestStore {
    /// The item name the store prepares.
    pub(crate) const ITEM_NAME: &'static [u8] = b"pigeon-test/profile";

    /// The name of the attempt [`StoreBehaviour::AnswerAnotherName`] hands
    /// back: never the recorded one.
    pub(crate) const OTHER_NAME: &'static [u8] = b"pigeon-test/another";

    /// The name of the attempt the tests record: [`Self::ITEM_NAME`].
    pub(crate) fn recorded_name() -> KeyLocator {
        KeyLocator::new(Self::ITEM_NAME.to_vec())
    }

    /// A held profile lock in a new temporary directory: what an attempt the
    /// tests mint with `RecordedAttempt::for_tests` borrows (the tests write no
    /// attempt list; holder SL-HOLD-PS967 7/6 item 3).
    pub(crate) fn held_lock() -> (tempfile::TempDir, ProfileLock) {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let lock = ProfileLock::acquire(&directory.path().join("profile.db")).expect("a lock");
        (directory, lock)
    }

    pub(crate) fn new(behaviour: StoreBehaviour) -> Self {
        Self {
            behaviour,
            remove_fails: false,
            other_lock_directory: Mutex::new(None),
            item: Mutex::new(None),
            create_calls: AtomicUsize::new(0),
            load_calls: AtomicUsize::new(0),
            remove_calls: AtomicUsize::new(0),
        }
    }

    /// The same store whose `remove` fails (a locked store) and keeps the item.
    pub(crate) fn with_failing_remove(mut self) -> Self {
        self.remove_fails = true;
        self
    }

    pub(crate) fn create_calls(&self) -> usize {
        self.create_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn load_calls(&self) -> usize {
        self.load_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn remove_calls(&self) -> usize {
        self.remove_calls.load(Ordering::SeqCst)
    }

    /// An attempt of [`Self::OTHER_NAME`] that outlives any caller's lock, for
    /// [`StoreBehaviour::AnswerAnotherName`]. `create` must hand back an attempt
    /// of the caller's lifetime, and only a `'static` one can be made here: the
    /// lock it holds is leaked (one open lock file per call, test code only),
    /// and its directory stays with the store, so it is removed with it.
    fn attempt_of_another_name(&self) -> RecordedAttempt<'static> {
        let (directory, lock) = Self::held_lock();
        *self.other_lock_directory.lock().expect("directory lock") = Some(directory);
        RecordedAttempt::for_tests(
            Box::leak(Box::new(lock)),
            KeyLocator::new(Self::OTHER_NAME.to_vec()),
        )
    }

    /// The stored value, if an item exists.
    pub(crate) fn stored(&self) -> Option<[u8; T1Value::LEN]> {
        self.item.lock().expect("item lock").as_deref().copied()
    }
}

impl pigeon_platform::keystore::test_opening::OpenedForTests for T1TestStore {}

impl FactorSource for T1TestStore {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Ok(PreparedLocator::for_tests(Self::recorded_name()))
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        let NewKey::Stored { attempt, value } = key else {
            panic!("a T1 store is given a recorded attempt and the value");
        };
        assert_eq!(
            attempt.locator().bytes(),
            Self::ITEM_NAME,
            "the item gets the recorded name"
        );
        if let StoreBehaviour::FailCreate(error) = self.behaviour {
            return Err(error);
        }
        *self.item.lock().expect("item lock") = Some(zeroize::Zeroizing::new(*value.bytes()));
        match self.behaviour {
            StoreBehaviour::StallCreate(error) => Err(error),
            StoreBehaviour::AnswerHardware => Ok(Created::Hardware),
            StoreBehaviour::AnswerAnotherName => {
                drop(attempt);
                Ok(Created::Stored(self.attempt_of_another_name()))
            }
            _ => Ok(Created::Stored(attempt)),
        }
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.remove_calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            locator.bytes(),
            Self::ITEM_NAME,
            "the locator names the item"
        );
        if self.remove_fails {
            return Err(FactorSourceError::Temporary(TemporaryReason::StoreLocked));
        }
        let removed = self.item.lock().expect("item lock").take();
        Ok(if removed.is_some() {
            Removal::Deleted
        } else {
            Removal::AbsentPending
        })
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        let load = self.load_calls.fetch_add(1, Ordering::SeqCst);
        assert!(matches!(input, HardwareInput::Stored), "T1 has no input");
        if locator.bytes() == Self::OTHER_NAME {
            // The answered name holds no item, as in a real store.
            return Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing));
        }
        assert_eq!(
            locator.bytes(),
            Self::ITEM_NAME,
            "the locator names the item"
        );
        if let StoreBehaviour::FailLoad(error) = self.behaviour {
            return Err(error);
        }
        let mut bytes = self
            .stored()
            .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))?;
        let flip = match self.behaviour {
            StoreBehaviour::ReturnAnother => true,
            StoreBehaviour::ChangeOnSecondLoad => load == 1,
            _ => false,
        };
        if flip {
            bytes[T1Value::LEN - 1] ^= 1;
        }
        out.buffer_mut().copy_from_slice(&bytes);
        Ok(T1Value::LEN)
    }
}

/// P12 (holder SL-HOLD-PS967 5/6): a T0 adapter names its key at `create`, so
/// `prepare_locator` answers a wrong adapter and reaches neither the hardware nor
/// a file. No product T0 adapter exists yet: this double carries the contract the
/// T0 adapter cards inherit (ADR 0008 section 2.7).
#[test]
fn a_t0_adapter_refuses_prepare_without_io() {
    for kind in [
        FactorKind::MacosSe,
        FactorKind::WindowsTpm,
        FactorKind::WindowsTpmRsa,
        FactorKind::LinuxTpm,
    ] {
        let source = TestSource::new(kind, Presence::NotEnforced, Behaviour::DifferentEachCall);

        let prepared = source.prepare_locator();

        assert!(matches!(
            prepared,
            Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
        ));
        let calls = (
            source.presence_calls(),
            source.raw_calls(),
            source.create_calls(),
            source.remove_calls(),
        );
        assert_eq!(calls, (0, 0, 0, 0), "{kind:?}");
        assert_eq!(source.call_order(), "", "{kind:?}");
    }
}
