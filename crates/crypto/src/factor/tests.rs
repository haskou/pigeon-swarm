// SPDX-License-Identifier: AGPL-3.0-only
//! The factor module's refusals and checks, with real HKDF-SHA256 (ADR 0008
//! sections 2.7 and 2.8). The known-answer rows of section 2.11 (every kind's
//! factor, the peer points, the label separation) run through this module in
//! `kdf::vectors::factor_rows`, next to the other readers of
//! `tests/vectors/factor_kat.txt`.
//!
//! The adapter is the counting [`TestSource`]: it stands in for the hardware,
//! never for the cryptography of this module.

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::{
    FactorKind, FactorSourceError, KeyLocator, KeyLossReason, TemporaryReason,
};

use super::test_source::{Behaviour, TestSource};
use super::*;
use crate::test_support::assert_zeroize_on_drop;

const KINDS: [(FactorKind, &str); 5] = [
    (FactorKind::MacosSe, "macos-se"),
    (FactorKind::WindowsTpm, "windows-tpm"),
    (FactorKind::WindowsTpmRsa, "windows-tpm-rsa"),
    (FactorKind::LinuxTpm, "linux-tpm"),
    (FactorKind::OsKeychain, "os-keychain"),
];

fn locator() -> KeyLocator {
    KeyLocator::new(b"test locator".to_vec())
}

fn source_with(kind: FactorKind, behaviour: Behaviour) -> TestSource {
    TestSource::new(kind, Presence::NotEnforced, behaviour)
}

/// ADR 0008 section 2.8 rule 2: 32 zero bytes are refused before HKDF as a
/// temporary failure with the reason `AdapterFault`, never key loss.
#[test]
fn derive_factor_rejects_an_all_zero_raw_output() {
    for (kind, name) in KINDS {
        let length = if kind == FactorKind::WindowsTpmRsa {
            256
        } else {
            32
        };
        let source = source_with(kind, Behaviour::Fixed(vec![0; length]));
        let error = derive_factor(&source, &locator()).err();
        assert_eq!(
            error,
            Some(FactorError::Temporary(TemporaryReason::AdapterFault)),
            "{name}"
        );
        assert!(!error.is_some_and(|error| error.is_key_loss()), "{name}");
    }
}

/// Control for the zero check: one non-zero byte anywhere is accepted, so the
/// refusal above is "all zero", not "contains a zero".
#[test]
fn a_raw_output_with_a_single_non_zero_byte_is_accepted() {
    for position in [0, 15, 31] {
        let mut raw = vec![0_u8; 32];
        raw[position] = 0x80;
        let source = source_with(FactorKind::OsKeychain, Behaviour::Fixed(raw));
        assert!(derive_factor(&source, &locator()).is_ok(), "{position}");
    }
}

/// ADR 0008 section 2.7 rule 1: the adapter must write exactly the kind's
/// length; any other count is an adapter fault.
#[test]
fn a_raw_output_of_another_count_is_an_adapter_fault() {
    let fault = Some(FactorError::Temporary(TemporaryReason::AdapterFault));
    for count in [0, 31, 33, 256] {
        let source = source_with(
            FactorKind::LinuxTpm,
            Behaviour::WrongCount {
                bytes: vec![0x5a; 32],
                count,
            },
        );
        assert_eq!(derive_factor(&source, &locator()).err(), fault, "{count}");
    }
    // The RSA kind needs its 256 bytes: 32 are refused.
    let short = source_with(FactorKind::WindowsTpmRsa, Behaviour::Fixed(vec![0x5a; 32]));
    assert_eq!(derive_factor(&short, &locator()).err(), fault);
}

/// ADR 0008 section 2.8 rule 2 (determinism at creation): two different
/// factors abort the creation with `AdapterFault`.
#[test]
fn creation_aborts_when_the_two_factors_differ() {
    let source = source_with(FactorKind::OsKeychain, Behaviour::DifferentEachCall);
    assert_eq!(
        derive_factor_for_creation(&source, &locator(), FactorKind::OsKeychain).err(),
        Some(FactorError::Temporary(TemporaryReason::AdapterFault))
    );
    assert_eq!(source.raw_calls(), 2, "asked exactly twice");
}

/// ADR 0008 section 2.7 rule 4: an adapter of another kind than the wrap's is
/// refused before it is asked for anything, and no other kind is tried.
#[test]
fn an_adapter_of_another_kind_is_a_temporary_failure_and_is_not_asked() {
    let source = source_with(FactorKind::WindowsTpm, Behaviour::Fixed(vec![0x5a; 32]));
    assert_eq!(
        derive_factor_of_kind(&source, &locator(), FactorKind::MacosSe).err(),
        Some(FactorError::Temporary(TemporaryReason::WrongAdapter))
    );
    assert_eq!(source.raw_calls(), 0);
}

/// `none` has no source (ADR 0008 section 2.8): an adapter claiming it is a
/// wrong adapter and is never asked for a raw output.
#[test]
fn an_adapter_of_kind_none_is_refused_without_a_raw_output_call() {
    let source = source_with(FactorKind::None, Behaviour::Fixed(vec![0x5a; 32]));
    assert_eq!(
        derive_factor(&source, &locator()).err(),
        Some(FactorError::Temporary(TemporaryReason::WrongAdapter))
    );
    assert_eq!(source.raw_calls(), 0);
}

/// The adapter's two error classes reach the caller unchanged (ADR 0008
/// section 2.3 rule 1): key loss stays key loss, a temporary failure stays
/// temporary.
#[test]
fn the_adapter_error_classes_are_kept() {
    let lost = source_with(
        FactorKind::MacosSe,
        Behaviour::Fail(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
    );
    let error = derive_factor(&lost, &locator()).err().expect("an error");
    assert_eq!(error, FactorError::KeyLost(KeyLossReason::KeyRejected));
    assert!(error.is_key_loss());
    let busy = source_with(
        FactorKind::LinuxTpm,
        Behaviour::Fail(FactorSourceError::Temporary(TemporaryReason::Busy)),
    );
    let error = derive_factor(&busy, &locator()).err().expect("an error");
    assert_eq!(error, FactorError::Temporary(TemporaryReason::Busy));
    assert!(!error.is_key_loss());
}

/// `require_kind` accepts the matching kind and refuses every other one.
#[test]
fn require_kind_accepts_only_the_adapters_own_kind() {
    let source = source_with(FactorKind::OsKeychain, Behaviour::Fixed(vec![0x5a; 32]));
    assert_eq!(require_kind(&source, FactorKind::OsKeychain), Ok(()));
    for (kind, _) in KINDS
        .into_iter()
        .filter(|(kind, _)| *kind != FactorKind::OsKeychain)
    {
        assert_eq!(
            require_kind(&source, kind),
            Err(FactorError::Temporary(TemporaryReason::WrongAdapter))
        );
    }
    assert_eq!(source.presence_calls() + source.raw_calls(), 0);
}

/// The creation check compares in constant time and tells equal from unequal.
#[test]
fn same_as_tells_equal_factors_from_different_ones() {
    let one = Factor::from_test_bytes([1; 32]);
    assert!(one.same_as(&Factor::from_test_bytes([1; 32])));
    let mut last_differs = [1; 32];
    last_differs[31] = 2;
    assert!(!one.same_as(&Factor::from_test_bytes(last_differs)));
}

/// ADR 0008 section 2.7 rule 5: the factor is a pointer-wide handle to a locked
/// block (no stack copy when it moves; `pigeon-crypto-base` pins the width of
/// `Secret`). The field binding stops compiling if the field stops being the
/// primitive layer's factor, so the marker `impl ZeroizeOnDrop for Factor`
/// cannot outlive the real wipe.
#[test]
fn a_factor_is_a_zeroizing_locked_block() {
    const _: fn(Factor) -> pigeon_crypto_primitives::factor::Factor = |Factor(inner)| inner;
    assert_zeroize_on_drop::<pigeon_crypto_primitives::factor::Factor>();
    assert_zeroize_on_drop::<Factor>();
}
