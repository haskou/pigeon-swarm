// SPDX-License-Identifier: AGPL-3.0-only
//! The health check and the draw primitives under planted and real sources.
//! Every test here fails by assertion, never by an abort of the process, when
//! the code under test is wrong: the module name sorts before the tests that
//! draw, so a mutation run reports an assertion failure of this module before
//! the aborts of the drawing tests cancel it.

use super::*;

pub(super) struct Constant(pub(super) u8);
impl EntropySource for Constant {
    fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()> {
        buffer.fill(self.0);
        Ok(())
    }
}

struct Failing;
impl EntropySource for Failing {
    fn try_fill(&mut self, _: &mut [u8]) -> Result<(), ()> {
        Err(())
    }
}

/// Fills the first block with the first byte and the second with the second:
/// each block of the health check alone can be the bad one.
struct Scripted([u8; 2], usize);
impl EntropySource for Scripted {
    fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()> {
        buffer.fill(self.0[self.1]);
        self.1 += 1;
        Ok(())
    }
}

/// Fills every block with zeros except the first byte, which counts up: never
/// all zero, never repeated (the accepting control).
struct Counting(u8);
impl EntropySource for Counting {
    fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()> {
        buffer.fill(0);
        self.0 = self.0.wrapping_add(1);
        buffer[0] = self.0;
        Ok(())
    }
}

/// ADR 0013 rule 3.8.3: a planted all-zero and a planted constant generator are
/// refused; a failing one too; a varying one passes.
#[test]
fn the_health_check_refuses_zero_constant_and_failing_generators() {
    assert_eq!(health_check(&mut Constant(0)), Err(Refusal::AllZero));
    assert_eq!(health_check(&mut Constant(0xa5)), Err(Refusal::Repeated));
    assert_eq!(health_check(&mut Failing), Err(Refusal::SourceError));
    assert_eq!(health_check(&mut Counting(0)), Ok(()));
    assert_eq!(health_check(&mut OperatingSystem), Ok(()));
}

/// Either block alone being all zero is refused, and two different non-zero
/// blocks pass.
#[test]
fn either_block_alone_all_zero_is_refused() {
    assert_eq!(
        health_check(&mut Scripted([0, 0xa5], 0)),
        Err(Refusal::AllZero)
    );
    assert_eq!(
        health_check(&mut Scripted([0xa5, 0], 0)),
        Err(Refusal::AllZero)
    );
    assert_eq!(health_check(&mut Scripted([1, 2], 0)), Ok(()));
}

#[test]
fn all_zero_sees_any_set_bit() {
    assert!(all_zero(&[0; 32]));
    let mut one_bit = [0_u8; 32];
    one_bit[31] = 0x80;
    assert!(!all_zero(&one_bit));
}

/// The operating-system source fills the whole buffer with fresh bytes: two
/// draws are not all zero and differ (a source that returns without writing
/// leaves zeros).
#[test]
fn the_operating_system_source_fills_its_buffer() {
    let mut first = [0_u8; 64];
    let mut second = [0_u8; 64];
    assert_eq!(OperatingSystem.try_fill(&mut first), Ok(()));
    assert_eq!(OperatingSystem.try_fill(&mut second), Ok(()));
    assert!(!all_zero(&first[..32]) && !all_zero(&first[32..]));
    assert_ne!(first, second);
}

/// The fresh `R` is drawn into the buffer it is given: a draw that leaves the
/// buffer as it was leaves zeros here.
#[test]
fn a_fresh_r_is_drawn_into_its_buffer() {
    let mut first = [0_u8; R_LEN];
    let mut second = [0_u8; R_LEN];
    fresh_r(&mut first);
    fresh_r(&mut second);
    assert!(!all_zero(&first) && !all_zero(&second));
    assert_ne!(first, second);
}
