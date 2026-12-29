// SPDX-License-Identifier: AGPL-3.0-only
//! The answers of the source that ask no chip, on every target, and the answers
//! of a target without one.

use super::*;
use crate::keystore::T1Value;
use crate::keystore::hybrid::CIPHERTEXT_LEN;
use crate::keystore::hybrid::tests::check_of;

fn locator() -> KeyLocator {
    HybridLocator::encode(&[7; CIPHERTEXT_LEN], &[1; 284], &[2; 3000], check_of).expect("a locator")
}

#[test]
fn the_source_function_takes_only_the_charter() {
    const SOURCE: fn(&KeyProtectionCharter) -> SecurityChipSource = security_chip_source;
    const MADE_AT_COMPILE_TIME: SecurityChipSource = security_chip_source_ungated();
    let _ = SOURCE;
    assert_eq!(MADE_AT_COMPILE_TIME.kind(), FactorKind::MacosSeHybrid);
}

#[test]
fn presence_is_not_enforced_whatever_the_locator_holds() {
    let source = security_chip_source_ungated();
    for locator in [
        locator(),
        KeyLocator::default(),
        KeyLocator::new(vec![0xFF; 8192]),
    ] {
        assert_eq!(source.presence(&locator), Presence::NotEnforced);
    }
}

#[test]
fn a_key_is_removed_with_its_file_and_a_malformed_locator_is_an_adapter_fault() {
    let source = security_chip_source_ungated();
    assert_eq!(source.remove(&locator()), Ok(Removal::AbsentFinal));

    // Damage that leaves the form: a removal does not look at the check.
    let mut damaged = locator().bytes().to_vec();
    damaged[0] ^= 1;
    let damaged = KeyLocator::new(damaged);
    assert!(HybridLocator::decode(&damaged, check_of).is_err());
    assert_eq!(source.remove(&damaged), Ok(Removal::AbsentFinal));

    let mut longer = locator().bytes().to_vec();
    longer.push(0);
    for malformed in [Vec::new(), vec![1; 100], longer] {
        assert_eq!(
            source.remove(&KeyLocator::new(malformed)),
            Err(ADAPTER_FAULT)
        );
    }
}

#[test]
fn the_calls_of_the_kinds_with_one_result_are_refused() {
    let source = security_chip_source_ungated();
    assert_eq!(source.prepare_locator().err(), Some(WRONG_ADAPTER));

    let mut new_locator = KeyLocator::default();
    let created = source.create(NewKey::Hardware(&mut new_locator));
    assert_eq!(created.err(), Some(WRONG_ADAPTER));
    assert_eq!(new_locator.bytes(), &[] as &[u8]);

    let mut out = RawOutput::with_length(32).expect("a valid length");
    assert_eq!(
        source.raw_output(&locator(), HardwareInput::EcdhPeer(&[4; 65]), &mut out),
        Err(WRONG_ADAPTER)
    );
    assert_eq!(out.bytes(), &[0; T1Value::LEN]);
}

#[test]
fn a_buffer_that_does_not_hold_the_two_halves_is_an_adapter_fault() {
    let source = security_chip_source_ungated();
    let locator = locator();
    let locator = HybridLocator::decode(&locator, check_of).expect("a locator");
    for length in [1, 32, 63, 65, 256] {
        let mut out = RawOutput::with_length(length).expect("a valid length");
        assert_eq!(
            source.hybrid_raw_output(&locator, &[4; PEER_POINT_LEN], &mut out),
            Err(ADAPTER_FAULT),
            "{length}"
        );
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn a_target_without_the_chip_is_absent_and_refuses_every_call() {
    let source = security_chip_source_ungated();
    let locator = locator();
    let locator = HybridLocator::decode(&locator, check_of).expect("a locator");
    let mut out = RawOutput::with_length(2 * HALF_LEN).expect("a valid length");
    assert_eq!(source.available(), Availability::Absent);
    assert_eq!(source.create_hybrid().err(), Some(WRONG_ADAPTER));
    assert_eq!(
        source.hybrid_raw_output(&locator, &[4; PEER_POINT_LEN], &mut out),
        Err(WRONG_ADAPTER)
    );
    assert_eq!(out.bytes(), &[0; 2 * HALF_LEN]);
}
