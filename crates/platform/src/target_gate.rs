// SPDX-License-Identifier: AGPL-3.0-only
//! Which native targets may create or open a profile. Linux is the one admitted
//! native target; every other fails closed until its own owner-only files,
//! directory barrier and crash-dump control exist. `wasm32` is outside the rule
//! (the browser has its own storage port and gate).
//!
//! The rule is one pure predicate, [`target_verdict`], over
//! `std::env::consts::OS` and `FAMILY`, with no `cfg` and no other input: no
//! test switch, environment variable, feature or configuration value admits a
//! target. [`clear_this_build`] is the one reader of the constants, and its
//! [`ClearedTarget`] is the only way past a choke point (`harden_process`,
//! `ProfileLock::acquire`, the SDK's first-run check), asked as the first
//! statement, so a refused target creates and reads nothing. [`TargetRefused`]
//! carries no data (spec section 3.4) and prints one fixed line. Notes: ADR
//! 0001 section 2.7.4, `target_gate.rs`.

/// The `std::env::consts::OS` of the one admitted native target, compared byte
/// for byte.
const ADMITTED_OS: &str = "linux";

/// The `std::env::consts::FAMILY` of the targets outside the rule (`wasm32`, the
/// web client), compared byte for byte.
const OUTSIDE_THE_RULE_FAMILY: &str = "wasm";

/// What the rule says about a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetVerdict {
    /// The admitted native target: profiles may be created and opened.
    Admitted,
    /// A `wasm` target: the rule does not apply (the browser has its own
    /// storage port and its own gate).
    OutsideTheRule,
    /// Any other target, known or not: refused before any profile file is
    /// created or read.
    Refused,
}

/// The verdict of the rule for a target whose `std::env::consts::OS` is `os`
/// and whose `std::env::consts::FAMILY` is `family`.
///
/// Pure: the two arguments are its only input. The family is checked first, so
/// every `wasm` target is outside the rule whatever its `os`; then only an `os`
/// equal to the admitted name is admitted, and everything else (another unix
/// kernel, Windows, an unknown or empty name) is refused.
#[must_use]
pub fn target_verdict(os: &str, family: &str) -> TargetVerdict {
    if family == OUTSIDE_THE_RULE_FAMILY {
        TargetVerdict::OutsideTheRule
    } else if os == ADMITTED_OS {
        TargetVerdict::Admitted
    } else {
        TargetVerdict::Refused
    }
}

/// Proof that the target of this build passed the rule.
///
/// It has no public constructor, no `Default` and no `Clone`: only
/// [`clear_this_build`] makes one, so no caller outside this module can forge a
/// clearance, and a choke point that asks for one cannot be satisfied by a
/// constant.
#[derive(Debug)]
pub struct ClearedTarget {
    /// Keeps the struct from being built outside this module.
    _private: (),
}

/// The refusal of a target the rule does not admit. Holds nothing; prints one
/// fixed line with no path, no target name and no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("this platform is not supported yet: Pigeon Swarm runs only on Linux")]
pub struct TargetRefused;

/// The clearance a verdict gives: only [`TargetVerdict::Refused`] refuses.
fn clear(verdict: TargetVerdict) -> Result<ClearedTarget, TargetRefused> {
    match verdict {
        TargetVerdict::Admitted | TargetVerdict::OutsideTheRule => {
            Ok(ClearedTarget { _private: () })
        }
        TargetVerdict::Refused => Err(TargetRefused),
    }
}

/// The clearance of the target this build runs on, read from
/// `std::env::consts::OS` and `std::env::consts::FAMILY` (the only reader of
/// the two constants for the rule).
///
/// # Errors
/// [`TargetRefused`] on every native target but Linux.
pub fn clear_this_build() -> Result<ClearedTarget, TargetRefused> {
    clear(target_verdict(
        std::env::consts::OS,
        std::env::consts::FAMILY,
    ))
}

#[cfg(test)]
mod tests;
