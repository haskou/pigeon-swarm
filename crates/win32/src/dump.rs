// SPDX-License-Identifier: AGPL-3.0-only
//! Crash-dump control of the process on Windows (spec §3.4 invariant 4, `harden_process`).
//!
//! A crash dump holds the address space of the process, and the secret types live in it.
//! Windows has no `RLIMIT_CORE`: a crash dump comes from Windows Error Reporting (WER),
//! which machine or user policy (`LocalDumps`) may set to write a full dump. A process
//! cannot switch that policy off, so `disable_crash_dumps` applies the controls the
//! process does have, and reports which of them took:
//!
//! | Control | Win32 call | What it does |
//! |---|---|---|
//! | [`DumpControl::ErrorMode`] | `SetErrorMode` with `SEM_FAILCRITICALERRORS`, `SEM_NOGPFAULTERRORBOX` and `SEM_NOOPENFILEERRORBOX`, merged with the current mode | No fault dialog; a fault ends the process without the error-reporting prompt |
//! | [`DumpControl::ExceptionFilter`] | `SetUnhandledExceptionFilter` with a filter that returns `EXCEPTION_EXECUTE_HANDLER` | An unhandled exception ends the process at once, so the default filter, which is what starts WER and its dump, never runs |
//! | [`DumpControl::ReportingFlags`] | `WerSetFlags` with `WER_FAULT_REPORTING_FLAG_NOHEAP` and `WER_FAULT_REPORTING_NO_UI` | If a report is still made, it leaves the heap out and shows no window |
//!
//! # What this does not cover
//!
//! - A fail-fast (`__fastfail`, which Rust's `abort` uses on Windows) bypasses every
//!   exception filter and goes straight to WER, so a `LocalDumps` policy that asks for a
//!   dump gets one. The caller that needs "no dump on abort" has to avoid `abort`, or
//!   state the residual.
//! - A debugger, `procdump` run by an administrator, and a dump of the whole machine are
//!   outside the process.
//! - The three controls are process-wide and last until the process ends; there is no way
//!   to undo them, and they do not reach child processes.
//!
//! The caller decides what an incomplete report means (the CLI refuses to unlock when a
//! control that its dump matrix requires failed).

/// One of the controls `disable_crash_dumps` applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpControl {
    /// The error mode of the process (`SetErrorMode`).
    ErrorMode,
    /// The unhandled-exception filter (`SetUnhandledExceptionFilter`).
    ExceptionFilter,
    /// The reporting flags of WER (`WerSetFlags`).
    ReportingFlags,
}

/// Every control, in the order `disable_crash_dumps` applies them.
pub const ALL_CONTROLS: [DumpControl; 3] = [
    DumpControl::ErrorMode,
    DumpControl::ExceptionFilter,
    DumpControl::ReportingFlags,
];

/// Which controls of `disable_crash_dumps` took effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpControlReport {
    failed: Vec<DumpControl>,
}

impl DumpControlReport {
    /// A report in which the controls in `failed` did not take.
    #[must_use]
    pub fn new(failed: Vec<DumpControl>) -> Self {
        Self { failed }
    }

    /// Whether every control took effect.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty()
    }

    /// The controls that did not take effect, in the order they were tried.
    #[must_use]
    pub fn failed(&self) -> &[DumpControl] {
        &self.failed
    }

    /// Whether `control` took effect.
    #[must_use]
    pub fn applied(&self, control: DumpControl) -> bool {
        !self.failed.contains(&control)
    }
}

/// The error mode the process must have after the call: `current` with the three
/// "no dialog" bits set. Nothing the process already set is cleared.
#[must_use]
pub const fn merged_error_mode(current: u32) -> u32 {
    current | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
}

/// `SEM_FAILCRITICALERRORS` of `errhandlingapi.h`.
pub const SEM_FAILCRITICALERRORS: u32 = 0x0001;
/// `SEM_NOGPFAULTERRORBOX` of `errhandlingapi.h`.
pub const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
/// `SEM_NOOPENFILEERRORBOX` of `errhandlingapi.h`.
pub const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;
/// `WER_FAULT_REPORTING_FLAG_NOHEAP` of `werapi.h`.
pub const WER_FAULT_REPORTING_FLAG_NOHEAP: u32 = 1;
/// `WER_FAULT_REPORTING_NO_UI` of `werapi.h`.
pub const WER_FAULT_REPORTING_NO_UI: u32 = 32;
/// The reporting flags `disable_crash_dumps` sets.
pub const REPORTING_FLAGS: u32 = WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI;

#[cfg(windows)]
pub use crate::sys::dump::disable_crash_dumps;

#[cfg(test)]
mod tests {
    use super::{
        ALL_CONTROLS, DumpControl, DumpControlReport, REPORTING_FLAGS, SEM_FAILCRITICALERRORS,
        SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, WER_FAULT_REPORTING_FLAG_NOHEAP,
        WER_FAULT_REPORTING_NO_UI, merged_error_mode,
    };

    #[test]
    fn the_error_mode_sets_the_three_no_dialog_bits() {
        assert_eq!(merged_error_mode(0), 0x0001 | 0x0002 | 0x8000);
    }

    #[test]
    fn the_error_mode_keeps_what_the_process_had_set() {
        const SEM_NOALIGNMENTFAULTEXCEPT: u32 = 0x0004;
        let merged = merged_error_mode(SEM_NOALIGNMENTFAULTEXCEPT);
        assert_eq!(
            merged & SEM_NOALIGNMENTFAULTEXCEPT,
            SEM_NOALIGNMENTFAULTEXCEPT
        );
        assert_eq!(merged_error_mode(merged), merged, "idempotent");
    }

    #[test]
    fn the_constants_are_the_values_of_the_windows_headers() {
        assert_eq!(SEM_FAILCRITICALERRORS, 0x0001);
        assert_eq!(SEM_NOGPFAULTERRORBOX, 0x0002);
        assert_eq!(SEM_NOOPENFILEERRORBOX, 0x8000);
        assert_eq!(WER_FAULT_REPORTING_FLAG_NOHEAP, 1);
        assert_eq!(WER_FAULT_REPORTING_NO_UI, 32);
        assert_eq!(REPORTING_FLAGS, 33);
    }

    #[test]
    fn a_report_without_failures_is_complete() {
        let report = DumpControlReport::new(Vec::new());
        assert!(report.is_complete());
        assert!(ALL_CONTROLS.iter().all(|control| report.applied(*control)));
    }

    #[test]
    fn a_report_names_the_controls_that_failed() {
        let report = DumpControlReport::new(vec![DumpControl::ReportingFlags]);
        assert!(!report.is_complete());
        assert_eq!(report.failed(), [DumpControl::ReportingFlags]);
        assert!(report.applied(DumpControl::ErrorMode));
        assert!(!report.applied(DumpControl::ReportingFlags));
    }
}

/// On a Windows target the constants here are compared with the ones of the bindings.
#[cfg(all(test, windows))]
mod windows_tests {
    use super::{
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
        WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI,
    };
    use windows_sys::Win32::System::Diagnostics::Debug as debug;
    use windows_sys::Win32::System::ErrorReporting as reporting;

    #[test]
    fn the_constants_equal_the_ones_of_the_bindings() {
        assert_eq!(SEM_FAILCRITICALERRORS, debug::SEM_FAILCRITICALERRORS);
        assert_eq!(SEM_NOGPFAULTERRORBOX, debug::SEM_NOGPFAULTERRORBOX);
        assert_eq!(SEM_NOOPENFILEERRORBOX, debug::SEM_NOOPENFILEERRORBOX);
        assert_eq!(
            WER_FAULT_REPORTING_FLAG_NOHEAP,
            reporting::WER_FAULT_REPORTING_FLAG_NOHEAP
        );
        assert_eq!(
            WER_FAULT_REPORTING_NO_UI,
            reporting::WER_FAULT_REPORTING_NO_UI
        );
    }
}
