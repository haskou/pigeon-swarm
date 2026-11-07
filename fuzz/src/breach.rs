// SPDX-License-Identifier: AGPL-3.0-only
//! A breached oracle and how it stops the run (crash rule, `docs/security/fuzzing.md`, "Crash rule").
//!
//! An oracle returns a [`Breach`]; the target calls [`Breach::raise`], which panics on the fuzzing thread
//! with the severity and the oracle in the message. That thread is never the adapter's worker, so the
//! panic hook of libFuzzer aborts and writes the artifact. The message names facts of the script (call
//! members, error names, counts), never a value: the only stored value is the fixed marker.

use std::fmt;

/// The class of a breach, as the crash rule ranks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Stops the slice: an unsafe precondition, a header string, key loss, a retired record, `Absent`,
    /// an `Ok` the facts do not prove, a wrong length or value, a call outside the closed list.
    High,
    /// Stops the slice: a hang past the deadline, a panic outside the worker.
    Medium,
}

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
        })
    }
}

/// One breached oracle: its severity, its name (`O1` to `O10`, as in `docs/security/fuzzing.md`) and
/// what it saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breach {
    /// How the crash rule ranks it.
    pub severity: Severity,
    /// The oracle, `O1` to `O10`.
    pub oracle: &'static str,
    /// What the oracle saw: names and counts only.
    pub detail: String,
}

impl Breach {
    /// A breach of the HIGH class.
    #[must_use]
    pub fn high(oracle: &'static str, detail: impl Into<String>) -> Self {
        Self {
            severity: Severity::High,
            oracle,
            detail: detail.into(),
        }
    }

    /// A breach of the MEDIUM class.
    #[must_use]
    pub fn medium(oracle: &'static str, detail: impl Into<String>) -> Self {
        Self {
            severity: Severity::Medium,
            oracle,
            detail: detail.into(),
        }
    }

    /// Stops the run: a panic on the calling thread, which the hook of libFuzzer turns into an abort.
    ///
    /// # Panics
    ///
    /// Always; that is its purpose.
    pub fn raise(&self) -> ! {
        panic!("{self}")
    }
}

impl fmt::Display for Breach {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} oracle {} breached: {}",
            self.severity, self.oracle, self.detail
        )
    }
}

/// Raises the first breach of `checks`, if any.
pub fn raise_first(checks: Result<(), Breach>) {
    if let Err(breach) = checks {
        breach.raise();
    }
}

/// A fault of the harness itself (a failed retire of the create chain, a profile folder that is not on
/// tmpfs): never a finding, the harness is fixed and the run repeated (crash rule, LOW row note).
///
/// # Panics
///
/// Always.
pub fn harness_fault(detail: &str) -> ! {
    panic!("HARNESS FAULT (not a finding): {detail}")
}
