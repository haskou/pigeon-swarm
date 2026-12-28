//! Pigeon Swarm patch (Linux): the variables WebKitGTK reads when it starts its processes.
//!
//! - `WEBKIT_FORCE_SANDBOX`: the web process runs in the sandbox of WebKitGTK (`bwrap`: its own
//!   user, file, process and network namespaces, a filter of system calls, no capability). The
//!   GTK 3 build of WebKitGTK keeps the sandbox off unless the program asks for it. The call for
//!   it (`webkit_web_context_set_sandbox_enabled`) must come before the first web process, and
//!   `wry` starts that process inside the call that builds the webview and shows its context only
//!   afterwards, so the variable is the way that is left.
//! - `WEBKIT_DISABLE_DMABUF_RENDERER`: on a Wayland session with a graphics device, the renderer
//!   that failed there is off (<https://github.com/DioxusLabs/dioxus/issues/3667>).
//!
//! Upstream also set `GDK_BACKEND=x11`, for a window under X11, where every program of the
//! session can read its keys and its pixels. That is gone. Upstream wrote both variables into the
//! running process, after its threads had started. A library can start a thread before `main`
//! (measured: WebKitGTK of Debian does), so no place in `main` is early enough for such a write:
//! the process starts itself again with the variables set, as `malloc_scribble` does on macOS.

use std::ffi::OsStr;
#[cfg(any(test, target_os = "linux"))]
use std::ffi::OsString;

/// The switch of the sandbox and the value that turns it on.
const SANDBOX: (&str, &str) = ("WEBKIT_FORCE_SANDBOX", "1");

/// The switch of the renderer and the value that turns it off.
#[cfg(any(test, target_os = "linux"))]
const NO_DMABUF: (&str, &str) = ("WEBKIT_DISABLE_DMABUF_RENDERER", "1");

/// The variables that do not hold their value yet. `lookup` reads the environment; `device` is
/// whether the machine has a graphics device (`/dev/dri`).
#[cfg(any(test, target_os = "linux"))]
fn missing(
    lookup: impl Fn(&str) -> Option<OsString>,
    device: bool,
) -> Vec<(&'static str, &'static str)> {
    let wayland = lookup("XDG_SESSION_TYPE").as_deref() == Some(OsStr::new("wayland"));
    let mut wanted = vec![SANDBOX];
    if device && wayland {
        wanted.push(NO_DMABUF);
    }
    wanted.retain(|(name, value)| lookup(name).as_deref() != Some(OsStr::new(value)));
    wanted
}

/// Stops a window from being made on Linux when nobody asked for the sandbox.
///
/// # Panics
/// On Linux, when [`prepare_webkit_environment`] was not called.
pub(crate) fn assert_prepared() {
    let sandbox = std::env::var_os(SANDBOX.0);
    assert!(
        !cfg!(target_os = "linux") || sandbox.as_deref() == Some(OsStr::new(SANDBOX.1)),
        "the sandbox of the web process was not asked for"
    );
}

/// Has WebKitGTK run its web process in its sandbox, and keeps the renderer that fails on Wayland
/// off.
///
/// On Linux, when a variable does not hold its value, this replaces the process with the same
/// program and arguments and the variables set, and does not return. Call it first in `main`,
/// before any thread, window or secret exists. On other systems it does nothing.
///
/// # Errors
/// The error of the restart; the caller must not go on without the sandbox.
pub fn prepare_webkit_environment() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let device = std::path::Path::new("/dev/dri").exists();
        let missing = missing(|name| std::env::var_os(name), device);
        if !missing.is_empty() {
            return Err(crate::malloc_scribble::restart(&missing));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is missing in an environment that holds `set`.
    fn missing_in(set: &[(&str, &str)], device: bool) -> Vec<(&'static str, &'static str)> {
        let lookup = |name: &str| {
            let found = set.iter().find(|(key, _)| *key == name);
            found.map(|(_, value)| OsString::from(value))
        };
        missing(lookup, device)
    }

    #[test]
    fn the_sandbox_is_asked_for_in_every_session_and_the_renderer_goes_off_on_wayland() {
        let wayland = ("XDG_SESSION_TYPE", "wayland");
        for session in [None, Some("x11"), Some("tty")] {
            let set: Vec<_> = session.map(|kind| (wayland.0, kind)).into_iter().collect();
            assert_eq!(missing_in(&set, true), [SANDBOX], "{session:?}");
        }
        assert_eq!(missing_in(&[wayland], false), [SANDBOX]);
        assert_eq!(missing_in(&[wayland], true), [SANDBOX, NO_DMABUF]);
    }

    #[test]
    fn only_the_exact_values_let_the_start_go_on() {
        let wayland = ("XDG_SESSION_TYPE", "wayland");
        assert_eq!(missing_in(&[wayland, SANDBOX, NO_DMABUF], true), []);
        for value in ["", "0", "1 ", "true"] {
            assert_eq!(
                missing_in(&[(SANDBOX.0, value)], true),
                [SANDBOX],
                "{value:?}"
            );
        }
    }

    #[test]
    fn no_file_of_the_copy_chooses_the_window_system() {
        let source = include_str!("webkit_env.rs");
        let code = &source[..source.find("#[cfg(test)]\nmod tests").unwrap()];
        let lines = code
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"));
        assert!(lines.clone().count() > 20);
        assert!(!lines.into_iter().any(|line| line.contains("GDK_BACKEND")));
    }
}
