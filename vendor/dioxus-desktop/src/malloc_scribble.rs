//! Pigeon Swarm patch: the allocator of the system wipes every block it frees.
//!
//! `WipeOnFree` reaches Rust allocations only. The system webview runs part of its work in this
//! process: on macOS the handler of the custom protocol gets the request as Foundation objects
//! (`NSURLRequest`, its body `NSData`) and builds the response as `NSData`, all of them blocks of
//! the system allocator that hold an event body or an edit batch. While WebKit holds them they
//! are immutable and no API wipes them; once they are released they are ordinary freed blocks.
//! A freed block of 16 KiB or more kept every byte on macOS 27.2.1 (measured).
//!
//! macOS reads `MallocScribble` once, when the process starts, and then fills every freed block
//! with `0x55`. So the process starts itself again with the switch set, the same program with
//! the same arguments, before it has made a window or a thread. A start that already has the
//! switch goes on.

#[cfg(target_os = "macos")]
use std::ffi::OsStr;

/// The switch of the system allocator and the value that turns it on.
#[cfg(target_os = "macos")]
const SWITCH: (&str, &str) = ("MallocScribble", "1");

/// Whether the process must start again: the switch does not hold exactly its value.
#[cfg(target_os = "macos")]
fn needs_restart(current: Option<&OsStr>) -> bool {
    current != Some(OsStr::new(SWITCH.1))
}

/// Makes the allocator of the system wipe every block it frees, for the rest of the process.
///
/// On macOS, when the switch is not set, this replaces the process with the same program and
/// arguments and the switch set, and does not return. Call it first in `main`, before any
/// thread, window or secret exists. On other systems it does nothing.
///
/// # Errors
/// The error of the restart; the caller must not go on without the wipe.
pub fn scribble_freed_memory() -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    if needs_restart(std::env::var_os(SWITCH.0).as_deref()) {
        return Err(restart(&[SWITCH]));
    }
    Ok(())
}

/// Replaces the process with the same program and arguments and `variables` set. Returns only
/// when that fails. The start of the webview library on Linux uses it too (`webkit_env.rs`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn restart(variables: &[(&str, &str)]) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    let program = match std::env::current_exe() {
        Ok(program) => program,
        Err(error) => return error,
    };
    let mut arguments = std::env::args_os();
    let mut command = std::process::Command::new(program);
    if let Some(name) = arguments.next() {
        command.arg0(name);
    }
    command
        .args(arguments)
        .envs(variables.iter().copied())
        .exec()
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "macos")]
    fn only_the_exact_switch_lets_the_start_go_on() {
        use super::*;
        assert!(!needs_restart(Some(OsStr::new("1"))));
        assert!(needs_restart(None));
        assert!(needs_restart(Some(OsStr::new(""))));
        assert!(needs_restart(Some(OsStr::new("0"))));
        assert!(needs_restart(Some(OsStr::new("1 "))));
        assert_eq!(SWITCH, ("MallocScribble", "1"));
    }

    #[test]
    fn the_restart_keeps_the_program_and_the_arguments() {
        let text = include_str!("malloc_scribble.rs");
        let body = &text[text.find("fn restart(").unwrap()..text.find("#[cfg(test)]").unwrap()];
        assert!(body.contains("std::env::current_exe()"));
        assert!(body.contains("command.arg0(name);"));
        assert!(body.contains(".args(arguments)"));
        assert!(body.contains(".envs(variables.iter().copied())"));
        assert!(body.contains(".exec()"));
        assert!(!body.contains("env_remove") && !body.contains("env_clear"));
    }
}
