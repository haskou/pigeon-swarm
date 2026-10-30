// SPDX-License-Identifier: AGPL-3.0-only
//! A branch no analysed unit compiles, written inside the closed set: the parser lists the invocation, no
//! unit's expansion data holds it, so the macro coverage check of the run reports it (it is not a
//! per-unit error, hence no marker).

#[cfg(all(test, not(test)))]
mod never_compiled {
    pub fn call() -> u8 {
        crate::cases::macros::reexported!()
    }
}
