// SPDX-License-Identifier: AGPL-3.0-only
//! The keystore factor port (ADR 0008 section 2.7): what a hardware or OS
//! credential-store adapter offers to `pigeon-crypto`, as bytes only.
//!
//! The port lives here because the keystore is an operating-system service
//! and this crate is the leaf of the crate graph (ADR 0004 decision 1): the
//! adapters of the binding cards (macOS Secure Enclave, Windows TPM, Linux
//! TPM, the T1 credential stores) implement [`FactorSource`] in this crate,
//! and `pigeon-crypto` calls them. Nothing here derives, hashes or encrypts
//! (ADR 0004 section 2 rule 2): `crypto` computes every input the hardware
//! needs ([`HardwareInput`]: the RFC 9380 peer point, the fixed HMAC message,
//! the RSA digest), allocates the output buffer ([`RawOutput`]), checks the
//! raw output and runs the HKDF that turns it into the factor.
//!
//! Invariants:
//! - [`RawOutput`] is Rust-owned and zeroized on drop; the adapter only writes
//!   into it, through `&mut`, and no buffer allocated by foreign code crosses
//!   the boundary (ADR 0008 section 2.7 rule 1). It has no `Debug`,
//!   `Display`, `Clone` or `Serialize` (rule 5).
//! - The adapter never sees a label, a DST or a factor (rule 2).
//! - The adapter reports user presence for the key it uses
//!   ([`FactorSource::presence`]) before any factor call, so the no-password
//!   gate of `crypto` can refuse first (ADR 0008 section 2.9 rule 1, card
//!   PS-226).
//! - Errors carry a class and a reason, never bytes (section 2.3 rule 1).
//! - [`FactorSource::remove`] is asked only to undo a failed creation, to
//!   finish a recorded set-up attempt (card PS-966) or to complete an explicit
//!   re-wrap, never because an unlock failed (section 2.3 rule 1).
//! - A T1 item is created only under the name of a [`RecordedAttempt`]: a T1
//!   adapter prepares the name ([`PreparedLocator`]), the durable write of the
//!   attempt list records it and mints the attempt
//!   (`crate::key_files::record_attempt`), and only then is it stored (module
//!   `attempt`, cards PS-966 and PS-967).
//! - [`FactorSource`] is sealed: every adapter lives in this crate, so a
//!   product crate cannot pass an in-memory or file store where the UI says
//!   "protected by your system login" (section 2.3 rule 5 (a)). The T1 store
//!   comes from one function, [`os_keychain_source`], which takes no argument
//!   and does no I/O.

use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::capability::Presence;

#[cfg(any(test, not(target_os = "linux")))]
mod absent;
mod attempt;
mod os_keychain;
#[cfg(target_os = "linux")]
mod secret_service;
mod selection;
#[cfg(feature = "test-support")]
pub mod test_opening;

pub use crate::key_files::RecordedAttempt;
pub use attempt::{Created, NameBoot, NewKey, PreparedLocator, Removal, retires_the_record};
pub use os_keychain::{OsKeychainSource, boot_of_t1_name, os_keychain_source};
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
/// refuses them.
#[repr(u8)]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorKind {
    /// `macos-se` (tier T0): Secure Enclave ECDH.
    MacosSe = 0x01,
    /// `windows-tpm` (tier T0): Platform Crypto Provider ECDH.
    WindowsTpm = 0x02,
    /// `windows-tpm-rsa` (tier T0): deterministic RSA-2048 signature in the
    /// Platform Crypto Provider, its own kind (ADR 0008 section 2.4).
    WindowsTpmRsa = 0x03,
    /// `linux-tpm` (tier T0): `TPM2_HMAC` by a TPM-resident key.
    LinuxTpm = 0x04,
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
            0x01 => Some(Self::MacosSe),
            0x02 => Some(Self::WindowsTpm),
            0x03 => Some(Self::WindowsTpmRsa),
            0x04 => Some(Self::LinuxTpm),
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
/// [`Self::CAPACITY`] so no adapter can grow it. Heap block, zeroized on drop;
/// no `Debug`, `Display`, `Clone` or `Serialize`. The locked-allocation
/// handle of ADR 0001 rule 11 replaces the `Box` once card PS-080 is done.
pub struct RawOutput {
    buffer: Box<Zeroizing<[u8; RawOutput::CAPACITY]>>,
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
            buffer: Box::new(Zeroizing::new([0_u8; Self::CAPACITY])),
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
        &mut self.buffer[..length]
    }

    /// The bytes as written, for `crypto` to check and derive from.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.buffer[..self.length]
    }
}

/// The 32-byte value of a T1 kind (`os-keychain`, ADR 0008 section 2.7 rule
/// 3): drawn by `crypto` from the OS CSPRNG at creation and handed to
/// [`FactorSource::create`], which only stores it.
///
/// A sealed secret type (section 2.7 rule 5): heap block, zeroized on drop; no
/// `Debug`, `Display`, `Clone`, `Copy`, `Serialize`, `Deserialize`, `Default`,
/// `Eq` or `Hash`, because a bare `Zeroizing<[u8; 32]>` is `Clone` and `Debug`
/// (and `Serialize` under `zeroize`'s `serde` feature). `crypto` fills it in
/// place, so the value never sits in a stack array of the caller.
pub struct T1Value {
    bytes: Box<Zeroizing<[u8; T1Value::LEN]>>,
}

impl ZeroizeOnDrop for T1Value {}

impl T1Value {
    /// The length of a T1 value (ADR 0008 section 2.7 rule 3).
    pub const LEN: usize = 32;

    /// A zeroed value, for `crypto` to fill through [`Self::bytes_mut`].
    #[must_use]
    pub fn zeroed() -> Self {
        Self {
            bytes: Box::new(Zeroizing::new([0_u8; Self::LEN])),
        }
    }

    /// Where `crypto` writes the value it drew.
    pub fn bytes_mut(&mut self) -> &mut [u8; Self::LEN] {
        &mut self.bytes
    }

    /// The value, for the adapter to store.
    #[must_use]
    pub fn bytes(&self) -> &[u8; Self::LEN] {
        &self.bytes
    }
}

/// The state that finds the key (ADR 0008 section 2.10): the Secure Enclave
/// blob, the CNG key name, the TPM blobs or the credential-store item name.
/// Not a secret by itself, and never a peer point, an input, a raw output or
/// a factor. The size cap is the reader's (`pigeon-store`, 4096 bytes).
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
/// the seed. Only a failure classified as such by the adapter's binding card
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
    /// The TPM or resource manager is busy.
    Busy,
    /// A permission is missing (for example `EACCES` on `/dev/tpmrm0`).
    PermissionDenied,
    /// The service is not reachable yet (no D-Bus Secret Service).
    ServiceUnavailable,
    /// The adapter for the wrap's kind is missing or reports another kind
    /// (a wrong build or platform, ADR 0008 section 2.7 rule 4).
    WrongAdapter,
    /// The adapter returned output that cannot be a factor: a wrong length,
    /// all zero bytes, or two different factors where one is expected (ADR
    /// 0008 section 2.8 rule 2). The UI does not tell the user to unlock a key
    /// store for it.
    AdapterFault,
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
    /// There is no such hardware or store on this machine.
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

    /// Whether the hardware or store exists on this machine.
    fn available(&self) -> Availability;

    /// Whether the access policy of the key that `locator` names makes the
    /// hardware require user presence at every use (ADR 0008 section 2.5 D3,
    /// section 2.9 rule 1). Asked by `crypto` before any
    /// [`Self::raw_output`] call; [`Presence::NotEnforced`] when the adapter
    /// cannot tell.
    fn presence(&self, locator: &KeyLocator) -> Presence;

    /// The name under which the next T1 [`Self::create`] stores its value (ADR
    /// 0008 section 2.10, holder SL-HOLD-PS966 H1, holder SL-HOLD-PS967 T3). The
    /// caller records it durably (`crate::key_files::record_attempt`, through
    /// `pigeon-store` `KeyFiles`), which consumes the [`PreparedLocator`] and mints
    /// the [`RecordedAttempt`] that `create` takes, so a `create` whose reply is
    /// lost still leaves a name a later clean-up can remove.
    ///
    /// Adapter contract (cards PS-966 and PS-967, binding cards PS-839 and
    /// PS-840):
    /// - a T0 adapter answers [`TemporaryReason::WrongAdapter`] with no I/O: the
    ///   hardware names its key at `create`, and no name of it is ever recorded;
    /// - a T1 adapter returns a name that no earlier call returned, in the one
    ///   canonical encoding of its locator, and stores nothing secret.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class the binding card pins; never key loss.
    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError>;

    /// Creates the key ([`NewKey::Hardware`]: the hardware makes it and the
    /// adapter writes the state that finds it into the locator) or stores the
    /// value ([`NewKey::Stored`]: the [`T1Value`] made by `crypto`, section 2.7
    /// rule 3, under exactly the name of the recorded attempt). A T1 attempt is
    /// taken by value and handed back only on success, in [`Created::Stored`];
    /// on an error it is dropped (its record is already durable, holder
    /// SL-HOLD-PS967 T2), so one attempt reaches one `create`.
    ///
    /// Adapter contract (cards PS-211 and PS-966, binding cards PS-839 and
    /// PS-840):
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
    /// [`FactorSourceError`] of the class the binding card pins.
    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError>;

    /// Deletes the key or the stored item that `locator` names (T0: the
    /// hardware key; T1: the credential-store item), and says what it found.
    ///
    /// Never asked because an unlock failed (ADR 0008 section 2.3 rule 1).
    /// `crypto` asks it to undo a creation that failed after [`Self::create`]
    /// succeeded (section 2.8 rule 2, card PS-211). The caller asks it for each
    /// recorded set-up attempt that no live locator holds (card PS-966) and to
    /// complete an explicit re-wrap away from the kind (section 2.3 rule 7 (c),
    /// section 2.10 "Changing the kind").
    ///
    /// Adapter contract (binding cards PS-839 and PS-840, card PS-966): an
    /// empty or non-canonical `locator` is refused with an error and removes
    /// nothing; [`Removal::AbsentFinal`] only when the store proves the item is
    /// absent and that it can no longer appear; [`Removal::AbsentPending`] when
    /// it is absent now but may still land or be in another store.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class the binding card pins.
    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError>;

    /// Asks the hardware for the raw output over `input` and writes it into
    /// `out`; returns the number of bytes written, which `crypto` requires to
    /// equal `out.len()`.
    ///
    /// # Errors
    ///
    /// [`FactorSourceError`] of the class the binding card pins.
    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: [(u8, FactorKind); 6] = [
        (0x01, FactorKind::MacosSe),
        (0x02, FactorKind::WindowsTpm),
        (0x03, FactorKind::WindowsTpmRsa),
        (0x04, FactorKind::LinuxTpm),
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

    #[test]
    fn the_raw_output_buffer_is_a_zeroizing_heap_block() {
        // Binds the field type: the test stops compiling if the buffer stops
        // being a boxed `Zeroizing` block (ADR 0008 section 2.7 rule 1).
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        const _: fn(RawOutput) -> Box<Zeroizing<[u8; RawOutput::CAPACITY]>> =
            |RawOutput { buffer, length: _ }| buffer;
        assert_zeroize_on_drop::<Zeroizing<[u8; RawOutput::CAPACITY]>>();
    }

    #[test]
    fn the_t1_value_is_a_zeroizing_heap_block() {
        // Binds the field type: the test stops compiling if the value stops
        // being a boxed `Zeroizing` block (ADR 0008 section 2.7 rules 3 and 5).
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        const _: fn(T1Value) -> Box<Zeroizing<[u8; T1Value::LEN]>> = |T1Value { bytes }| bytes;
        assert_zeroize_on_drop::<T1Value>();
        assert_zeroize_on_drop::<Zeroizing<[u8; T1Value::LEN]>>();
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
