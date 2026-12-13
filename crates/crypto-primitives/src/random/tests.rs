// SPDX-License-Identifier: AGPL-3.0-only
//! Behaviour of the draw path with real generators: the abort cases in child
//! processes and the aborting generator. The health check over planted sources
//! is in `health_tests`.

use super::health_tests::Constant;
use super::hedge::{HedgeDomain, HedgeKey, hedged, hedged_pieces, planted};
use super::*;

/// `fill` draws from the real generator: two draws differ and are not all zero
/// (a cached, fixed or skipped draw fails one of the checks; two real 256-bit
/// draws agree with a chance of 2^-256).
#[test]
fn fill_draws_fresh_bytes_on_every_call() {
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    fill(&mut first);
    fill(&mut second);
    assert_ne!(first, second);
    assert!(!all_zero(&first) && !all_zero(&second));
    check_generator();
    check_generator();
}

#[test]
fn the_aborting_generator_fills_and_varies() {
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    AbortingRng.fill_bytes(&mut first);
    AbortingRng.fill_bytes(&mut second);
    assert_ne!(first, second);
    assert!(!all_zero(&first));
    assert_ne!(AbortingRng.next_u64(), AbortingRng.next_u64());
    assert_ne!(AbortingRng.next_u32(), AbortingRng.next_u32());
}

#[test]
fn a_planted_nonzero_block_is_used_as_is() {
    let mut block = [0_u8; BLOCK_LEN];
    planted([9; R_LEN], || nonzero_block(&mut block));
    assert_eq!(block, [9; BLOCK_LEN]);
    let mut fresh = [0_u8; BLOCK_LEN];
    nonzero_block(&mut fresh);
    assert!(!all_zero(&fresh));
}

/// The child side of the abort tests: does nothing unless the parent test set
/// the variable, then fails the way the variable names.
const CHILD_VARIABLE: &str = "PIGEON_RANDOM_ABORT_CHILD";

#[test]
fn abort_child() {
    let hedge_key = HedgeKey::from_test_bytes([1; 32]);
    match std::env::var(CHILD_VARIABLE).as_deref() {
        Ok("health") => enforce(health_check(&mut Constant(0))),
        Ok("zero-r") => {
            let mut output = [0_u8; 16];
            let _ = planted([0; 32], || {
                hedged(
                    HedgeDomain::WrapSalt,
                    &hedge_key,
                    &[],
                    &[&[0; 4]],
                    &mut output,
                )
            });
        }
        Ok("zero-r-pieces") => {
            let mut output = [0_u8; 12];
            let _ = planted([0; 32], || {
                hedged_pieces(
                    HedgeDomain::PrivatePrekeysNonce,
                    &hedge_key,
                    &[&[1]],
                    &[&[]],
                    &mut output,
                )
            });
        }
        Ok("shape-before-draw") => {
            // Each call is refused for its shape; reaching the draw with the
            // planted all-zero `R` would abort the process instead.
            let mut wrong_length = [0_u8; 15];
            let too_short = planted([0; 32], || {
                hedged(
                    HedgeDomain::WrapSalt,
                    &hedge_key,
                    &[],
                    &[&[0; 4]],
                    &mut wrong_length,
                )
            });
            assert_eq!(too_short, Err(hedge::ShapeError));
            let mut output = [0_u8; 12];
            let wrong_entry = planted([0; 32], || {
                hedged(
                    HedgeDomain::PrivatePrekeysNonce,
                    &hedge_key,
                    &[1],
                    &[&[]],
                    &mut output,
                )
            });
            assert_eq!(wrong_entry, Err(hedge::ShapeError));
        }
        Ok("zero-block") => {
            let mut block = [0_u8; BLOCK_LEN];
            planted([0; R_LEN], || nonzero_block(&mut block));
        }
        Ok("poisoned") => {
            POISONED.store(true, Ordering::SeqCst);
            let mut buffer = [0_u8; 8];
            fill(&mut buffer);
        }
        Ok("check-poisoned") => {
            POISONED.store(true, Ordering::SeqCst);
            check_generator();
        }
        _ => return,
    }
    // Reaching this line means the process was not stopped.
    std::process::exit(0);
}

fn run_child(case: &str) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "random::tests::abort_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_VARIABLE, case)
        .output()
        .expect("the test binary runs")
}

/// ADR 0013 section 3.6 and 3.7: a refused health check, an all-zero `R`, an
/// all-zero ML-DSA block and any draw after the poison flag is set end the
/// process with an abort (no exit code: killed by a signal) and the one fixed
/// line.
#[test]
fn every_refusal_aborts_the_process_with_the_fixed_line() {
    for case in [
        "health",
        "zero-r",
        "zero-r-pieces",
        "zero-block",
        "poisoned",
        "check-poisoned",
    ] {
        let output = run_child(case);
        assert!(!output.status.success(), "{case}: the process went on");
        assert_ne!(output.status.code(), Some(0), "{case}: not a normal exit");
        assert_ne!(
            output.status.code(),
            Some(101),
            "{case}: an abort, not a panic"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("the operating-system random generator failed"),
            "{case}: {stderr}"
        );
    }
}

/// A call of the wrong shape is refused before `R` is drawn (ADR 0013 section
/// 3.2): the child makes two such calls under a planted all-zero `R`, which
/// would abort it at the draw, and ends normally with no line on its error
/// stream.
#[test]
fn a_refused_shape_never_reaches_the_draw() {
    let output = run_child("shape-before-draw");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}: {stderr}", output.status);
    assert!(
        !stderr.contains("the operating-system random generator failed"),
        "{stderr}"
    );
}

/// The control of the abort cases: without the variable the child does nothing,
/// so the aborts above come from the named case and not from the harness.
#[test]
fn the_child_without_a_case_exits_normally() {
    let output = run_child("none");
    assert!(output.status.success());
}
