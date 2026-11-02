// SPDX-License-Identifier: AGPL-3.0-only
//! `disable_crash_dumps` on Windows. What each control does and what it does not cover is in
//! [`crate::dump`].

use windows_sys::Win32::System::Diagnostics::Debug::{
    EXCEPTION_EXECUTE_HANDLER, EXCEPTION_POINTERS, GetErrorMode, SetErrorMode,
    SetUnhandledExceptionFilter,
};
use windows_sys::Win32::System::ErrorReporting::WerSetFlags;

use crate::dump::{
    ALL_CONTROLS, DumpControl, DumpControlReport, REPORTING_FLAGS, merged_error_mode,
};

/// Applies the three controls of [`crate::dump`] and reports which of them took effect.
/// Idempotent: a second call sets the same state.
#[must_use]
pub fn disable_crash_dumps() -> DumpControlReport {
    let failed = ALL_CONTROLS
        .into_iter()
        .filter(|control| !apply(*control))
        .collect();
    DumpControlReport::new(failed)
}

fn apply(control: DumpControl) -> bool {
    match control {
        DumpControl::ErrorMode => apply_error_mode(),
        DumpControl::ExceptionFilter => install_exception_filter(),
        DumpControl::ReportingFlags => apply_reporting_flags(),
    }
}

/// Sets the three "no dialog" bits next to what the process had, and reads the mode back.
fn apply_error_mode() -> bool {
    // SAFETY: `GetErrorMode` takes no argument and only reads the mode of the process.
    let current = unsafe { GetErrorMode() };
    let wanted = merged_error_mode(current);
    // SAFETY: `SetErrorMode` takes a plain bit set and only changes the mode of the process.
    let _previous = unsafe { SetErrorMode(wanted) };
    // SAFETY: as for the first `GetErrorMode`.
    let now = unsafe { GetErrorMode() };
    now == wanted
}

/// The filter that ends the process at once. Returning `EXCEPTION_EXECUTE_HANDLER` from the
/// top-level filter makes the system terminate the process without running its default
/// filter, which is the code that starts Windows Error Reporting and its dump.
unsafe extern "system" fn terminate_without_report(_exception: *const EXCEPTION_POINTERS) -> i32 {
    EXCEPTION_EXECUTE_HANDLER
}

/// Installs [`terminate_without_report`]. `SetUnhandledExceptionFilter` returns the previous
/// filter and has no failure code, so this control always reports success.
fn install_exception_filter() -> bool {
    // SAFETY: the argument is a plain function with the signature the system calls; it
    // reads nothing and returns a constant. The previous filter is dropped, not called.
    let _previous = unsafe { SetUnhandledExceptionFilter(Some(terminate_without_report)) };
    true
}

/// `WerSetFlags` returns an `HRESULT`: success is any value that is not negative.
fn apply_reporting_flags() -> bool {
    // SAFETY: `WerSetFlags` takes a plain bit set and only changes the reporting flags of
    // the process.
    let result = unsafe { WerSetFlags(REPORTING_FLAGS) };
    result >= 0
}

#[cfg(test)]
mod tests {
    use super::disable_crash_dumps;
    use crate::dump::{ALL_CONTROLS, SEM_NOGPFAULTERRORBOX};
    use windows_sys::Win32::System::Diagnostics::Debug::GetErrorMode;

    #[test]
    fn every_control_takes_effect_on_a_normal_process() {
        let report = disable_crash_dumps();
        assert!(report.is_complete(), "{:?}", report.failed());
        assert!(ALL_CONTROLS.iter().all(|control| report.applied(*control)));
    }

    #[test]
    fn the_error_mode_has_no_fault_dialog_afterwards_and_a_second_call_changes_nothing() {
        let _ = disable_crash_dumps();
        // SAFETY: `GetErrorMode` takes no argument and only reads the mode of the process.
        let first = unsafe { GetErrorMode() };
        let _ = disable_crash_dumps();
        // SAFETY: as above.
        let second = unsafe { GetErrorMode() };
        assert_eq!(first & SEM_NOGPFAULTERRORBOX, SEM_NOGPFAULTERRORBOX);
        assert_eq!(first, second);
    }
}
