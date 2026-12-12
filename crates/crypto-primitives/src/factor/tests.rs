// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals and checks of the factor module, with real HKDF-SHA256 (ADR
//! 0008 sections 2.7 and 2.8). The known-answer rows of section 2.11 run
//! through the whole chain in `pigeon-crypto` (`kdf::vectors::factor_rows`) and
//! are recomputed independently in `tests/factor_vectors.rs`.
//!
//! The adapter is a counting double: it stands in for the hardware, never for
//! the cryptography of this module.

use std::sync::atomic::{AtomicUsize, Ordering};

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, KeyLossReason, NewKey, PreparedLocator, Removal,
    TemporaryReason,
};

use super::*;
use crate::test_support::assert_zeroize_on_drop;

/// What the double writes when asked for its raw output.
struct Source {
    kind: FactorKind,
    behaviour: Behaviour,
    raw_calls: AtomicUsize,
}

enum Behaviour {
    /// These bytes, with their length as the count written.
    Fixed(Vec<u8>),
    /// The bytes, with this count reported.
    WrongCount(Vec<u8>, usize),
    /// This error.
    Fail(FactorSourceError),
}

impl Source {
    fn new(kind: FactorKind, behaviour: Behaviour) -> Self {
        Self {
            kind,
            behaviour,
            raw_calls: AtomicUsize::new(0),
        }
    }

    fn raw_calls(&self) -> usize {
        self.raw_calls.load(Ordering::SeqCst)
    }
}

impl OpenedForTests for Source {}

impl FactorSource for Source {
    fn kind(&self) -> FactorKind {
        self.kind
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        Ok(match key {
            NewKey::Hardware(_) => Created::Hardware,
            NewKey::Stored { attempt, .. } => Created::Stored(attempt),
        })
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        self.raw_calls.fetch_add(1, Ordering::SeqCst);
        let (bytes, count) = match &self.behaviour {
            Behaviour::Fixed(bytes) => (bytes, bytes.len()),
            Behaviour::WrongCount(bytes, count) => (bytes, *count),
            Behaviour::Fail(error) => return Err(*error),
        };
        let buffer = out.buffer_mut();
        let written = bytes.len().min(buffer.len());
        buffer[..written].copy_from_slice(&bytes[..written]);
        Ok(count)
    }
}

fn locator() -> KeyLocator {
    KeyLocator::new(b"test locator".to_vec())
}

const PEER: [u8; 65] = [4; 65];
const MESSAGE: [u8; 32] = [7; 32];

/// The input of the right shape for each kind.
const KINDS: [(FactorKind, usize); 5] = [
    (FactorKind::MacosSe, 32),
    (FactorKind::WindowsTpm, 32),
    (FactorKind::WindowsTpmRsa, 256),
    (FactorKind::LinuxTpm, 32),
    (FactorKind::OsKeychain, 32),
];

fn input_of(kind: FactorKind) -> HardwareInput<'static> {
    match kind {
        FactorKind::MacosSe | FactorKind::WindowsTpm => HardwareInput::EcdhPeer(&PEER),
        FactorKind::WindowsTpmRsa => HardwareInput::RsaDigest(&MESSAGE),
        FactorKind::LinuxTpm => HardwareInput::HmacMessage(&MESSAGE),
        _ => HardwareInput::Stored,
    }
}

fn derive_of(source: &Source) -> Result<Factor, FactorFailure> {
    derive(source, &locator(), input_of(source.kind))
}

/// ADR 0008 section 2.8 rule 2: all zero bytes are refused before HKDF as an
/// adapter fault.
#[test]
fn an_all_zero_raw_output_is_an_adapter_fault_for_every_kind() {
    for (kind, length) in KINDS {
        let source = Source::new(kind, Behaviour::Fixed(vec![0; length]));
        assert_eq!(
            derive_of(&source).err(),
            Some(FactorFailure::AdapterFault),
            "{kind:?}"
        );
    }
}

/// Control: one non-zero byte anywhere is accepted, so the refusal above is
/// "all zero", not "contains a zero".
#[test]
fn a_raw_output_with_a_single_non_zero_byte_is_accepted() {
    for position in [0, 15, 31] {
        let mut raw = vec![0_u8; 32];
        raw[position] = 0x80;
        let source = Source::new(FactorKind::OsKeychain, Behaviour::Fixed(raw));
        assert!(derive_of(&source).is_ok(), "{position}");
    }
}

/// A count other than the kind's length is an adapter fault, and a short
/// buffer for the RSA kind too.
#[test]
fn a_raw_output_of_another_count_is_an_adapter_fault() {
    for count in [0, 31, 33, 256] {
        let source = Source::new(
            FactorKind::LinuxTpm,
            Behaviour::WrongCount(vec![0x5a; 32], count),
        );
        assert_eq!(
            derive_of(&source).err(),
            Some(FactorFailure::AdapterFault),
            "{count}"
        );
    }
    let short = Source::new(FactorKind::WindowsTpmRsa, Behaviour::Fixed(vec![0x5a; 32]));
    assert_eq!(derive_of(&short).err(), Some(FactorFailure::AdapterFault));
}

/// A kind without a row (`none`) is a wrong adapter and is never asked.
#[test]
fn a_source_of_kind_none_is_refused_without_a_raw_output_call() {
    let source = Source::new(FactorKind::None, Behaviour::Fixed(vec![0x5a; 32]));
    assert_eq!(
        derive(&source, &locator(), HardwareInput::Stored).err(),
        Some(FactorFailure::WrongAdapter)
    );
    assert_eq!(source.raw_calls(), 0);
}

/// An input of another shape than the kind's is refused before the adapter is
/// asked, for every pair of a kind and a wrong shape.
#[test]
fn an_input_of_another_shape_is_refused_before_the_adapter_is_asked() {
    let inputs = [
        HardwareInput::EcdhPeer(&PEER),
        HardwareInput::HmacMessage(&MESSAGE),
        HardwareInput::RsaDigest(&MESSAGE),
        HardwareInput::Stored,
    ];
    for (kind, length) in KINDS {
        for input in inputs {
            let source = Source::new(kind, Behaviour::Fixed(vec![0x5a; length]));
            let result = derive(&source, &locator(), input);
            if InputShape::of(&input) == InputShape::of(&input_of(kind)) {
                assert!(result.is_ok(), "{kind:?}");
                assert_eq!(source.raw_calls(), 1, "{kind:?}");
            } else {
                assert_eq!(result.err(), Some(FactorFailure::WrongAdapter), "{kind:?}");
                assert_eq!(source.raw_calls(), 0, "{kind:?}");
            }
        }
    }
}

/// The adapter's two error classes reach the caller unchanged (ADR 0008
/// section 2.3 rule 1).
#[test]
fn the_adapter_error_classes_are_kept() {
    let lost = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);
    let busy = FactorSourceError::Temporary(TemporaryReason::Busy);
    for (kind, error) in [(FactorKind::MacosSe, lost), (FactorKind::LinuxTpm, busy)] {
        let source = Source::new(kind, Behaviour::Fail(error));
        assert_eq!(derive_of(&source).err(), Some(FactorFailure::Source(error)));
    }
}

/// The same raw output under each kind's own label gives a different factor
/// (ADR 0008 section 2.8 rule 4).
#[test]
fn each_kind_derives_under_its_own_label() {
    let mut factors = Vec::new();
    for (kind, _) in KINDS
        .into_iter()
        .filter(|(kind, _)| *kind != FactorKind::WindowsTpmRsa)
    {
        let source = Source::new(kind, Behaviour::Fixed((0x20..0x40).collect()));
        let factor = derive_of(&source).expect("derives");
        factors.push(*factor.test_bytes());
    }
    factors.sort_unstable();
    factors.dedup();
    assert_eq!(factors.len(), 4);
}

/// The T1 value takes the checks of a raw output and the `os-keychain` label:
/// the same factor as a source that returns the same bytes.
#[test]
fn a_t1_value_is_the_factor_of_the_os_keychain_kind() {
    let mut value = T1Value::zeroed();
    value.bytes_mut().copy_from_slice(&[0x33; 32]);
    let from_value = of_t1_value(&value).expect("derives");
    let source = Source::new(FactorKind::OsKeychain, Behaviour::Fixed(vec![0x33; 32]));
    assert!(from_value.same_as(&derive_of(&source).expect("derives")));
    assert_eq!(
        of_t1_value(&T1Value::zeroed()).err(),
        Some(FactorFailure::AdapterFault)
    );
}

#[test]
fn same_as_tells_equal_factors_from_different_ones() {
    let one = Factor::from_test_bytes([1; 32]);
    assert!(one.same_as(&Factor::from_test_bytes([1; 32])));
    let mut last_differs = [1; 32];
    last_differs[31] = 2;
    assert!(!one.same_as(&Factor::from_test_bytes(last_differs)));
}

/// The factor is a pointer-wide handle to a locked block (no stack copy when
/// it moves). The field binding stops compiling if the field stops being the
/// `Secret` block, so the marker `impl ZeroizeOnDrop for Factor` cannot
/// outlive the real wipe.
#[test]
fn a_factor_is_held_in_zeroize_on_drop_storage() {
    const _: fn(Factor) -> Secret<[u8; FACTOR_LEN]> = |Factor(secret)| secret;
    assert_zeroize_on_drop::<Secret<[u8; FACTOR_LEN]>>();
    assert_zeroize_on_drop::<Factor>();
    assert_eq!(size_of::<Factor>(), size_of::<usize>());
}

/// Each failure says its own class in words, and none carries a byte of a
/// raw output, a factor or a locator.
#[test]
fn every_failure_has_its_own_message_without_secret_bytes() {
    let source = FactorFailure::Source(FactorSourceError::Temporary(TemporaryReason::AdapterFault));
    let messages = [
        FactorFailure::Source(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        source,
        FactorFailure::WrongAdapter,
        FactorFailure::AdapterFault,
        FactorFailure::Internal,
    ]
    .map(|failure| failure.to_string());
    assert_eq!(messages[0], messages[1]);
    assert_eq!(messages[0], "the key store reported a failure");
    assert_eq!(
        messages[2],
        "the factor source is not of the kind of the wrap"
    );
    assert_eq!(
        messages[3],
        "the factor source returned an output that cannot be a factor"
    );
    assert_eq!(messages[4], "an internal factor derivation step failed");
}
