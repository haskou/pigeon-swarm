// SPDX-License-Identifier: AGPL-3.0-only
//! The keystore factor port (ADR 0008 section 2.7): what a hardware or OS
//! credential-store adapter offers to `pigeon-crypto`, as bytes only. It lives
//! in this leaf crate because the keystore is an operating-system service (ADR
//! 0004 decision 1); nothing here derives, hashes or encrypts.
//!
//! Invariants (ADR 0008): [`RawOutput`] is Rust-owned, zeroized on drop,
//! written only through `&mut`, with no foreign buffer and no `Debug`,
//! `Display`, `Clone` or `Serialize` (section 2.7 rules 1 and 5); the adapter
//! never sees a label, a DST or a factor, and errors carry a class and a
//! reason, never bytes; [`FactorSource::presence`] is asked before any factor
//! call (section 2.9 rule 1); [`FactorSource::remove`] never runs because an
//! unlock failed (section 2.3 rule 1); a T1 item is created only under a
//! [`RecordedAttempt`]; [`FactorSource`] is sealed (section 2.3 rule 5 (a)),
//! the T1 store comes only from [`os_keychain_source`], and the security chip
//! of a Mac only from [`security_chip_source`]. Notes: ADR 0008
//! section 2.10.2, `keystore.rs`.

use hybrid::{HalvesWritten, HybridKey, HybridLocator};
use zeroize::ZeroizeOnDrop;

use crate::capability::Presence;
use crate::locked_memory::LockedBytes;

#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
mod absent;
mod attempt;
pub mod hybrid;
#[cfg(any(test, target_os = "macos"))]
mod keychain;
mod os_keychain;
#[cfg(target_os = "linux")]
mod secret_service;
mod security_chip;
mod selection;
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
mod t1_name;
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
mod t1_verdicts;
#[cfg(feature = "test-support")]
pub mod test_opening;

pub use crate::key_files::RecordedAttempt;
pub use attempt::{Created, NameBoot, NewKey, PreparedLocator, Removal, retires_the_record};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use os_keychain::os_keychain_source_ungated;
pub use os_keychain::{OsKeychainSource, boot_of_t1_name, os_keychain_source};
pub use security_chip::{SecurityChipSource, security_chip_source};
pub use selection::{FirstRunTier, hardware_availability, select_first_run_tier};

/// The seal of [`FactorSource`] (ADR 0008 section 2.3 rule 5 (a)): `pub` in a
/// private module, so another crate can neither name nor implement it.
mod seal {
    /// Implemented only by the adapters of this crate and, in a test build
    /// only, through [`super::test_opening`].
    pub trait Sealed {}
}

/// A factor kind of ADR 0008 section 2.8, with its byte id (the value stored
/// in the wrap header and covered by its AAD, section 2.9).
///
/// `0x00` and every byte not in the table are not kinds: [`Self::from_id`]
/// refuses them. `0x01` is withdrawn and never names a kind again.
#[repr(u8)]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorKind {
    /// `windows-tpm` (tier T0): Platform Crypto Provider ECDH.
    WindowsTpm = 0x02,
    /// `windows-tpm-rsa` (tier T0): deterministic RSA-2048 signature in the
    /// Platform Crypto Provider, its own kind (ADR 0008 section 2.4).
    WindowsTpmRsa = 0x03,
    /// `linux-tpm` (tier T0): `TPM2_HMAC` by a TPM-resident key.
    LinuxTpm = 0x04,
    /// `macos-se-hybrid` (tier T0): Secure Enclave ECDH and ML-KEM-1024
    /// decapsulation together ([`hybrid`]).
    MacosSeHybrid = 0x05,
    /// `os-keychain` (tier T1): a stored 32-byte value.
    OsKeychain = 0x10,
    /// `none` (tier T2): no factor and no source; password only.
    None = 0x20,
}

impl FactorKind {
    /// The byte id of ADR 0008 section 2.8.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// The kind of `id`, or `None` for `0x00` and every byte outside the
    /// ADR 0008 section 2.8 table.
    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            0x02 => Some(Self::WindowsTpm),
            0x03 => Some(Self::WindowsTpmRsa),
            0x04 => Some(Self::LinuxTpm),
            0x05 => Some(Self::MacosSeHybrid),
            0x10 => Some(Self::OsKeychain),
            0x20 => Some(Self::None),
            _ => None,
        }
    }
}

/// What `crypto` hands to the adapter (ADR 0008 section 2.7): constants of the
/// kind, recomputed by `crypto` at every use and never read from disk
/// (section 2.8 rule 3).
#[derive(Clone, Copy)]
pub enum HardwareInput<'a> {
    /// The SEC1 uncompressed P-256 peer point of an ECDH kind, from RFC 9380
    /// `hash_to_curve` over the kind's DST.
    EcdhPeer(&'a [u8; 65]),
    /// The fixed 32-byte message of `linux-tpm`.
    HmacMessage(&'a [u8; 32]),
    /// The SHA-256 digest of the fixed `windows-tpm-rsa` message.
    RsaDigest(&'a [u8; 32]),
    /// T1: no input; the adapter returns the stored value.
    Stored,
}

/// The Rust-owned, zeroizing buffer an adapter writes the raw hardware output
/// into (ADR 0008 section 2.7 rule 1).
///
/// `crypto` allocates it with the length of the kind's raw output (32 or 256
/// bytes) and lends it as `&mut`; the adapter writes exactly that many bytes
/// into [`Self::buffer_mut`] and returns the count. The capacity is fixed at
/// [`Self::CAPACITY`] so no adapter can grow it. A locked block of the
/// locked-allocation port (ADR 0001 section 2.7.1 rule 11), zeroized on drop;
/// no `Debug`, `Display`, `Clone` or `Serialize`.
pub struct RawOutput {
    buffer: LockedBytes<{ RawOutput::CAPACITY }>,
    length: usize,
}

impl RawOutput {
    /// The largest raw output: the RSA-2048 signature of `windows-tpm-rsa`
    /// (ADR 0008 section 2.8).
    pub const CAPACITY: usize = 256;

    /// A zeroed buffer of `length` bytes, or `None` when `length` is zero or
    /// above [`Self::CAPACITY`].
    #[must_use]
    pub fn with_length(length: usize) -> Option<Self> {
        (1..=Self::CAPACITY).contains(&length).then(|| Self {
            buffer: LockedBytes::zeroed(),
            length,
        })
    }

    /// The length `crypto` set: the number of bytes the adapter must write.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.length
    }

    /// Always `false`: a buffer is never made with length zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Where the adapter writes: exactly [`Self::len`] bytes.
    pub fn buffer_mut(&mut self) -> &mut [u8] {
        let length = self.length;
        &mut self.buffer.bytes_mut()[..length]
    }

    /// The bytes as written, for `crypto` to check and derive from.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.buffer.bytes()[..self.length]
    }
}

/// The 32-byte value of a T1 kind (`os-keychain`, ADR 0008 section 2.7 rule
/// 3): drawn by `crypto` from the OS CSPRNG at creation and handed to
/// [`FactorSource::create`], which only stores it.
///
/// A sealed secret type (section 2.7 rule 5): a locked block of the
/// locked-allocation port (ADR 0001 section 2.7.1 rule 11), zeroized on drop;
/// no `Debug`, `Display`, `Clone`, `Copy`, `Serialize`, `Deserialize`,
/// `Default`, `Eq` or `Hash`. `crypto` fills it in place, so the value never
/// sits in a stack array of the caller.
pub struct T1Value {
    bytes: LockedBytes<{ T1Value::LEN }>,
}

impl ZeroizeOnDrop for T1Value {}

impl T1Value {
    /// The length of a T1 value (ADR 0008 section 2.7 rule 3).
    pub const LEN: usize = 32;

    /// A zeroed value, for `crypto` to fill through [`Self::bytes_mut`].
    #[must_use]
    pub fn zeroed() -> Self {
        Self {
            bytes: LockedBytes::zeroed(),
        }
    }

    /// Where `crypto` writes the value it drew.
    pub fn bytes_mut(&mut self) -> &mut [u8; Self::LEN] {
        self.bytes.bytes_mut()
    }

    /// The value, for the adapter to store.
    #[must_use]
    pub fn bytes(&self) -> &[u8; Self::LEN] {
        self.bytes.bytes()
    }
}

/// The state that finds the key (ADR 0008 section 2.10): the payload of a
/// hybrid kind ([`hybrid::HybridLocator`]), the CNG key name, the TPM blobs or
/// the credential-store item name. Not a secret by itself, and never a peer
/// point, a raw output or a factor. The size cap is the reader's, per kind
/// (`pigeon-store`, `locator_max_len`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct KeyLocator {
    bytes: Vec<u8>,
}

impl KeyLocator {
    /// A locator holding `bytes`, as read from the locator file.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// The locator bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Replaces the locator bytes (the T0 [`NewKey::Hardware`] of
    /// [`FactorSource::create`]).
    pub fn set(&mut self, bytes: Vec<u8>) {
        self.bytes = bytes;
    }
}

/// Why the key is lost (ADR 0008 section 2.3 rule 1): the user recovers from
/// the seed. Only a failure classified as such by the adapter
/// is key loss; anything unclassified is [`TemporaryReason::Unclassified`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLossReason {
    /// The key or stored item does not exist (`NoEntry`, `NTE_BAD_KEYSET`).
    KeyMissing,
    /// The hardware refused the stored key (a blob that does not load, a
    /// cleared TPM, another machine).
    KeyRejected,
}

/// Why the key store is not available right now (ADR 0008 section 2.3 rule
/// 1): the user retries; nothing is sent to the seed and nothing changes.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemporaryReason {
    /// The store or keychain is locked.
    StoreLocked,
    /// The TPM or resource manager is busy, or another call asks the security chip.
    Busy,
    /// The unlocked store refused the stored key to this program. The SDK tells
    /// the user that another build stored the key, so an adapter for which that is
    /// not true (`EACCES` on `/dev/tpmrm0`) needs a reason of its own.
    PermissionDenied,
    /// The service is not reachable yet (no bus, or no D-Bus Secret Service at
    /// the first call).
    ServiceUnavailable,
    /// A Secret Service was reached but the operation did not finish: a call or
    /// the handshake timed out, the operation deadline passed, the backlog was
    /// full, or the owner the operation was pinned to left the bus (spec section
    /// 3.15.5, Bounds). That store may still hold its item. Or the security chip did
    /// not answer in its time, or an earlier question to it never got an answer.
    ServiceInterrupted,
    /// The adapter for the wrap's kind is missing or reports another kind
    /// (a wrong build or platform, ADR 0008 section 2.7 rule 4).
    WrongAdapter,
    /// The adapter returned output that cannot be a factor: a wrong length,
    /// all zero bytes, or two different factors where one is expected (ADR
    /// 0008 section 2.8 rule 2). The UI does not tell the user to unlock a key
    /// store for it.
    AdapterFault,
    /// The store that answered proved the T1 item absent and holds no mark of
    /// the store its name was prepared in: another provider, or a rebuilt or
    /// reset store. The store of the set-up may still hold the item, so this is
    /// never key loss (ADR 0008 sections 2.3 rule 1 and 3). Carries no tag,
    /// name or byte.
    AnotherStore,
    /// Any failure the adapter cannot classify (never key loss, section 2.3
    /// rule 1).
    Unclassified,
}

/// A failure of the factor source, in one of the two classes of ADR 0008
/// section 2.3 rule 1. Carries no bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FactorSourceError {
    /// The key is gone: restore from the seed.
    #[error("the device key is unavailable")]
    KeyLost(KeyLossReason),
    /// The key store is not available right now: retry.
    #[error("the key store is not available right now")]
    Temporary(TemporaryReason),
}

/// What [`FactorSource::available`] reports at first run (ADR 0008 section
/// 2.3 rule 3): only [`Availability::Absent`] moves the selection to the next
/// tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// The hardware or store is there.
    Present,
    /// There is no such hardware or store on this machine, or none in which this
    /// program may set up a key: a macOS program without an Apple-issued
    /// signature has no Keychain store (ADR 0008 section 2.3 rule 3). It says
    /// nothing of a key stored before: a read and a removal still ask the store.
    Absent,
    /// It may be there but cannot answer now; never selects a lower tier.
    Temporary(TemporaryReason),
}

/// A keystore factor adapter (ADR 0008 section 2.7).
///
/// One object answers for one kind: its [`Self::kind`], the presence report of
/// its key and the raw output all come from it, so `crypto` never takes a
/// presence claim from anywhere but the adapter that produces the factor.
///
/// Sealed: no crate outside this one can implement it in a product build.
/// `&dyn FactorSource` stays usable everywhere.
pub trait FactorSource: seal::Sealed + Send + Sync {
    /// The kind this adapter implements.
    fn kind(&self) -> FactorKind;

    /// Whether the hardware or store exists on this machine and this program may
    /// set up a key in it.
    fn available(&self) -> Availability;

    /// Whether the access policy of the key that `locator` names makes the
    /// hardware require user presence at every use (ADR 0008 section 2.5 D3,
    /// section 2.9 rule 1). Asked by `crypto` before any
    /// [`Self::raw_output`] call; [`Presence::NotEnforced`] when the adapter
    /// cannot tell.
    fn presence(&self, locator: &KeyLocator) -> Presence;

    /// The name under which the next T1 [`Self::create`] stores its value (ADR
    /// 0008 section 2.10). The
    /// caller records it durably (`crate::key_files::record_attempt`, through
    /// `pigeon-store` `KeyFiles`), which consumes the [`PreparedLocator`] and mints
    /// the [`RecordedAttempt`] that `create` takes, so a `create` whose reply is
    /// lost still leaves a name a later clean-up can remove.
    ///
    /// Adapter contract:
    /// - a T0 adapter answers [`TemporaryReason::WrongAdapter`] with no I/O: the
    ///   hardware names its key at `create`, and no name of it is ever recorded;
    /// - a T1 adapter returns a name that no earlier call returned, in the one
    ///   canonical encoding of its locator, and stores nothing secret.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class ADR 0008 section 2.3 rule 1 gives the
    /// failure; never key loss.
    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError>;

    /// Creates the key ([`NewKey::Hardware`]: the hardware makes it and the
    /// adapter writes the state that finds it into the locator) or stores the
    /// value ([`NewKey::Stored`]: the [`T1Value`] made by `crypto`, section 2.7
    /// rule 3, under exactly the name of the recorded attempt). A T1 attempt is
    /// taken by value and handed back only on success, in [`Created::Stored`];
    /// on an error it is dropped (its record is already durable), so one attempt
    /// reaches one `create`.
    ///
    /// Adapter contract:
    /// - T0: on success the locator is set and not empty;
    /// - T1: the item gets exactly the name of the attempt and the adapter never
    ///   makes a name of its own; an empty or non-canonical name is refused before
    ///   any call to the store; a name already present in the store is refused,
    ///   so one name is created at most once;
    /// - every call makes a new key or item (create-new, never overwrite), so it
    ///   never replaces the item of another profile or of an earlier set-up;
    /// - an error that the store answered leaves nothing behind. An error that
    ///   came from a bound (the store did not answer in time) may leave an item
    ///   that lands later: for T1 the recorded name finds it.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class ADR 0008 section 2.3 rule 1 gives the failure.
    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError>;

    /// Deletes the key or the stored item that `locator` names (T0: the
    /// hardware key; T1: the credential-store item), and says what it found.
    ///
    /// Never asked because an unlock failed (ADR 0008 section 2.3 rule 1).
    /// `crypto` asks it to undo a creation that failed after [`Self::create`]
    /// succeeded (section 2.8 rule 2). The caller asks it for each
    /// recorded set-up attempt that no live locator holds and to
    /// complete an explicit re-wrap away from the kind (section 2.3 rule 7 (c),
    /// section 2.10 "Changing the kind").
    ///
    /// Adapter contract: an
    /// empty or non-canonical `locator` is refused with an error and removes
    /// nothing; [`Removal::AbsentFinal`] only when the store proves the item is
    /// absent and that it can no longer appear; [`Removal::AbsentPending`] when
    /// it is absent now but may still land or be in another store.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class ADR 0008 section 2.3 rule 1 gives the failure.
    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError>;

    /// Asks the hardware for the raw output over `input` and writes it into
    /// `out`; returns the number of bytes written, which `crypto` requires to
    /// equal `out.len()`.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class ADR 0008 section 2.3 rule 1 gives the failure.
    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError>;

    /// Creates the two keys of a hybrid kind ([`hybrid`]). Every call makes two
    /// new keys. Only the adapter of a hybrid kind answers it; every other
    /// adapter keeps this refusal.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError::Temporary`] only: no key existed that could be lost.
    fn create_hybrid(&self) -> Result<HybridKey, FactorSourceError> {
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    /// Asks the chip for the two results of a hybrid kind and writes them into
    /// `out`, 64 bytes long: the x-coordinate of the P-256 result with `peer`,
    /// then the ML-KEM-1024 secret of the ciphertext of `locator`. Returns the
    /// bytes written of each half, both of which `crypto` requires to be 32.
    /// Only the adapter of a hybrid kind answers it; every other adapter keeps
    /// this refusal.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class ADR 0008 section 2.3 rule 1 gives the
    /// failure.
    fn hybrid_raw_output(
        &self,
        locator: &HybridLocator<'_>,
        peer: &[u8; hybrid::PEER_POINT_LEN],
        out: &mut RawOutput,
    ) -> Result<HalvesWritten, FactorSourceError> {
        let _ = (locator, peer, out);
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: [(u8, FactorKind); 6] = [
        (0x02, FactorKind::WindowsTpm),
        (0x03, FactorKind::WindowsTpmRsa),
        (0x04, FactorKind::LinuxTpm),
        (0x05, FactorKind::MacosSeHybrid),
        (0x10, FactorKind::OsKeychain),
        (0x20, FactorKind::None),
    ];

    #[test]
    fn every_kind_has_the_byte_id_of_the_adr_table() {
        for (id, kind) in TABLE {
            assert_eq!(kind.id(), id);
            assert_eq!(FactorKind::from_id(id), Some(kind));
        }
    }

    #[test]
    fn zero_and_every_byte_outside_the_table_is_not_a_kind() {
        for id in 0..=u8::MAX {
            let listed = TABLE.iter().any(|(listed, _)| *listed == id);
            assert_eq!(FactorKind::from_id(id).is_some(), listed, "{id:#04x}");
        }
    }

    /// `0x01` was the kind of a P-256 key alone. It is never given to another
    /// kind and nothing reads it.
    #[test]
    fn the_withdrawn_id_01_is_not_a_kind() {
        assert_eq!(FactorKind::from_id(0x01), None);
    }

    #[test]
    fn a_raw_output_has_the_length_crypto_set_and_starts_zeroed() {
        for length in [32, RawOutput::CAPACITY] {
            let mut out = RawOutput::with_length(length).expect("a valid length");
            assert_eq!(out.len(), length);
            assert!(!out.is_empty());
            assert_eq!(out.buffer_mut().len(), length);
            assert!(out.bytes().iter().all(|byte| *byte == 0));
        }
    }

    #[test]
    fn a_raw_output_of_length_zero_or_above_capacity_is_refused() {
        assert!(RawOutput::with_length(0).is_none());
        assert!(RawOutput::with_length(RawOutput::CAPACITY + 1).is_none());
    }

    #[test]
    fn the_adapter_writes_only_inside_the_length_and_crypto_reads_it_back() {
        let mut out = RawOutput::with_length(32).expect("a valid length");
        out.buffer_mut().copy_from_slice(&[0x5a; 32]);
        assert_eq!(out.bytes(), &[0x5a; 32]);
    }

    #[test]
    fn a_locator_holds_the_bytes_it_was_given_and_can_be_replaced() {
        let mut locator = KeyLocator::new(vec![1, 2, 3]);
        assert_eq!(locator.bytes(), &[1, 2, 3]);
        locator.set(vec![4]);
        assert_eq!(locator.bytes(), &[4]);
        assert_eq!(KeyLocator::default().bytes(), &[] as &[u8]);
    }

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// What to do when a buffer of these tests is not locked.
    const UNLOCKED_HINT: &str = "the buffer is not locked: RLIMIT_MEMLOCK is below the one page \
                                 this test locks: raise `ulimit -l`; the locked-memory tests \
                                 never skip";

    #[test]
    fn the_raw_output_buffer_is_a_locked_block() {
        // Binds the field type: the test stops compiling if the buffer stops
        // being the locked handle (ADR 0008 section 2.7 rule 1).
        const _: fn(RawOutput) -> LockedBytes<{ RawOutput::CAPACITY }> =
            |RawOutput { buffer, length: _ }| buffer;
        assert_zeroize_on_drop::<LockedBytes<{ RawOutput::CAPACITY }>>();
        let raw = RawOutput::with_length(32).expect("a valid length");
        assert!(raw.buffer.is_locked(), "{UNLOCKED_HINT}");
    }

    #[test]
    fn the_t1_value_is_a_locked_block() {
        // Binds the field type: the test stops compiling if the value stops
        // being the locked handle (ADR 0008 section 2.7 rules 3 and 5).
        const _: fn(T1Value) -> LockedBytes<{ T1Value::LEN }> = |T1Value { bytes }| bytes;
        assert_zeroize_on_drop::<T1Value>();
        assert_zeroize_on_drop::<LockedBytes<{ T1Value::LEN }>>();
        assert!(T1Value::zeroed().bytes.is_locked(), "{UNLOCKED_HINT}");
        assert_eq!(size_of::<T1Value>(), size_of::<usize>());
    }

    #[test]
    fn a_t1_value_starts_zeroed_and_holds_what_crypto_writes() {
        let mut value = T1Value::zeroed();
        assert_eq!(value.bytes(), &[0_u8; T1Value::LEN]);
        value.bytes_mut()[T1Value::LEN - 1] = 0xa5;
        assert_eq!(value.bytes()[T1Value::LEN - 1], 0xa5);
        assert_eq!(value.bytes()[..T1Value::LEN - 1], [0_u8; T1Value::LEN - 1]);
    }
}
