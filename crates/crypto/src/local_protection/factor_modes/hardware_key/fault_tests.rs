// SPDX-License-Identifier: AGPL-3.0-only
//! Every fault of the chip during a set-up ends it with the error of its class
//! and gives the caller nothing to store, for a new and for an existing root
//! key alike.

use pigeon_platform::keystore::{FactorSourceError, KeyLossReason, TemporaryReason};

use super::tests::SET_UPS;
use super::*;
use crate::factor::FactorError;
use crate::factor::test_chip::{Fault, TestChip};

pub(super) const ADAPTER_FAULT: LocalProtectionError =
    LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::AdapterFault));

/// Both set-ups end with `error`; the chip made one key and gave at most
/// `most_results` results. The good chip passes, so the fault alone ends them.
#[track_caller]
fn assert_ends_both_set_ups(fault: Fault, error: LocalProtectionError, most_results: usize) {
    for (name, set_up) in SET_UPS {
        assert!(set_up(&TestChip::good()).is_ok(), "{name}: the good chip");
        let chip = TestChip::new(fault);
        assert_eq!(set_up(&chip).err(), Some(error), "{name}, {fault:?}");
        let (keys, results) = chip.calls();
        assert_eq!(keys, 1, "{name}, {fault:?}: one key");
        assert!(
            results <= most_results,
            "{name}, {fault:?}: {results} results"
        );
    }
}

#[test]
fn a_chip_that_makes_no_key_ends_the_set_up_with_its_own_error() {
    for reason in [TemporaryReason::Busy, TemporaryReason::PermissionDenied] {
        let error = LocalProtectionError::Factor(FactorError::Temporary(reason));
        let fault = Fault::Create(FactorSourceError::Temporary(reason));
        assert_ends_both_set_ups(fault, error, 0);
    }
}

#[test]
fn an_empty_or_oversized_key_file_ends_the_set_up_before_the_chip_is_asked() {
    for fault in [
        Fault::EcdhKeyFile(0),
        Fault::EcdhKeyFile(1025),
        Fault::KemKeyFile(0),
        Fault::KemKeyFile(5121),
    ] {
        assert_ends_both_set_ups(fault, ADAPTER_FAULT, 0);
    }
}

#[test]
fn a_public_key_that_is_not_canonical_ends_the_set_up_before_the_chip_is_asked() {
    assert_ends_both_set_ups(Fault::PublicKeyNotReduced, ADAPTER_FAULT, 0);
}

/// The chip cannot decapsulate what was encapsulated to another key: its
/// implicit rejection answers a secret, the comparison sees that it is not ours.
#[test]
fn a_public_key_of_another_key_ends_the_set_up() {
    assert_ends_both_set_ups(Fault::PublicKeyOfAnotherKey, ADAPTER_FAULT, 2);
}

/// The same wrong secret twice gives two equal factors, so only the
/// comparison with the encapsulated secret sees it.
#[test]
fn an_ml_kem_secret_that_is_always_wrong_ends_the_set_up() {
    assert_ends_both_set_ups(Fault::KemAlwaysWrong, ADAPTER_FAULT, 2);
}

#[test]
fn a_result_that_changes_between_the_two_calls_ends_the_set_up() {
    for fault in [
        Fault::EcdhChangesAt(0),
        Fault::EcdhChangesAt(1),
        Fault::KemChangesAt(0),
        Fault::KemChangesAt(1),
    ] {
        assert_ends_both_set_ups(fault, ADAPTER_FAULT, 2);
    }
}

#[test]
fn a_short_zero_or_repeated_half_ends_the_set_up() {
    for fault in [
        Fault::Written(31, 32),
        Fault::Written(32, 31),
        Fault::Written(31, 33),
        Fault::Written(0, 64),
        Fault::Written(64, 0),
        Fault::ZeroEcdh,
        Fault::ZeroKem,
        Fault::EcdhTwice,
        Fault::KemTwice,
    ] {
        assert_ends_both_set_ups(fault, ADAPTER_FAULT, 2);
    }
}

/// The class of the chip's error is kept in the first and in the second call.
#[test]
fn a_chip_that_fails_to_answer_ends_the_set_up_with_its_own_error() {
    let busy = FactorSourceError::Temporary(TemporaryReason::Busy);
    let lost = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);
    for error in [busy, lost] {
        for call in [0, 1] {
            let expected = LocalProtectionError::Factor(error.into());
            assert_ends_both_set_ups(Fault::Result(call, error), expected, call + 1);
        }
    }
}
