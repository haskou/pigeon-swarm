//! Pigeon Swarm patch (Linux): whether WebKitGTK can run its web process in its sandbox, and a
//! message in a window with no webview for a system where it cannot.
//!
//! `WEBKIT_FORCE_SANDBOX` (`webkit_env`) asks for the sandbox. WebKitGTK builds it with `bwrap` and
//! `xdg-dbus-proxy`. Where they fail it ends the program with no window or, in a container, goes on
//! with no sandbox. So the client looks first, with the arguments of WebKitGTK's own trial run.

#[cfg(any(test, target_os = "linux"))]
use std::process::ExitStatus;

/// The sandbox of the webview cannot run on this system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the sandbox of the webview cannot run on this system: bubblewrap (bwrap) could not make a \
     user namespace, or bwrap or xdg-dbus-proxy is missing; refusing to start without it"
)]
pub struct SandboxUnavailable;

/// The programs WebKitGTK starts for its sandbox, where the distributions build it to look.
#[cfg(target_os = "linux")]
const BWRAP: &str = "/usr/bin/bwrap";
#[cfg(target_os = "linux")]
const DBUS_PROXY: &str = "/usr/bin/xdg-dbus-proxy";

/// The trial run of WebKitGTK: the same namespaces, and a program that only ends.
#[cfg(any(test, target_os = "linux"))]
const TRIAL: [&str; 9] = [
    "--ro-bind",
    "/",
    "/",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--unshare-all",
    "/usr/bin/true",
];

/// The rule. `flatpak`: the program runs inside a Flatpak, where WebKitGTK builds its sandbox in
/// another way that was not looked at. `proxy`: `xdg-dbus-proxy` is there. `trial` runs `bwrap`, and
/// is not asked when one of the others already says no.
#[cfg(any(test, target_os = "linux"))]
fn judge(
    flatpak: bool,
    proxy: bool,
    trial: impl FnOnce() -> std::io::Result<ExitStatus>,
) -> Result<(), SandboxUnavailable> {
    if !flatpak && proxy && trial().is_ok_and(|status| status.success()) {
        Ok(())
    } else {
        Err(SandboxUnavailable)
    }
}

/// Looks whether the web process of WebKitGTK can run in its sandbox. Call it before anything of the
/// person is opened or made. On other systems than Linux it finds nothing to look at.
///
/// # Errors
/// [`SandboxUnavailable`]; the caller must not open a webview.
pub fn check_webkit_sandbox() -> Result<(), SandboxUnavailable> {
    #[cfg(target_os = "linux")]
    judge(
        std::path::Path::new("/.flatpak-info").exists(),
        std::path::Path::new(DBUS_PROXY).is_file(),
        || {
            use std::process::{Command, Stdio};
            Command::new(BWRAP)
                .args(TRIAL)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
        },
    )?;
    Ok(())
}

/// No shortcut opens the inspector of GTK on `window`. GTK binds two of them when its setting
/// `enable-inspector-keybinding` is on, which any program of the user can store. The handler of GTK
/// runs after this one whatever this one answers (measured), so the signal itself is stopped.
#[cfg(target_os = "linux")]
pub(crate) fn refuse_gtk_inspector(window: &impl gtk::prelude::IsA<gtk::Window>) {
    use gtk::prelude::{GtkWindowExt, ObjectExt};
    window.connect_enable_debugging(|window, _| {
        window.stop_signal_emission_by_name("enable-debugging");
        true
    });
}

/// Shows `text` as plain text in a window of GTK with one button, `close`, and returns when the
/// person closes it. No webview is made. Without a display, and on other systems than Linux, it
/// shows nothing.
pub fn show_plain_message(title: &str, text: &str, close: &str) {
    #[cfg(target_os = "linux")]
    {
        use gtk::prelude::DialogExt;
        if gtk::init().is_err() {
            return;
        }
        let dialog = gtk::MessageDialog::builder()
            .title(title)
            .text(text)
            .message_type(gtk::MessageType::Error)
            .build();
        dialog.add_button(close, gtk::ResponseType::Close);
        dialog.set_default_response(gtk::ResponseType::Close);
        refuse_gtk_inspector(&dialog);
        dialog.run();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (title, text, close);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn ended(code: i32) -> std::io::Result<ExitStatus> {
        use std::os::unix::process::ExitStatusExt;
        Ok(ExitStatus::from_raw(code << 8))
    }

    #[test]
    #[cfg(unix)]
    fn only_a_trial_that_ends_well_lets_the_start_go_on() {
        assert_eq!(judge(false, true, || ended(0)), Ok(()));
        assert_eq!(judge(false, true, || ended(1)), Err(SandboxUnavailable));
        let killed = || {
            use std::os::unix::process::ExitStatusExt;
            Ok(ExitStatus::from_raw(6))
        };
        assert_eq!(judge(false, true, killed), Err(SandboxUnavailable));
    }

    #[test]
    fn a_missing_program_stops_the_start() {
        let missing = || Err(std::io::ErrorKind::NotFound.into());
        assert_eq!(judge(false, true, missing), Err(SandboxUnavailable));
        let never = || panic!("the trial is not needed");
        assert_eq!(judge(false, false, never), Err(SandboxUnavailable));
    }

    #[test]
    fn a_flatpak_stops_the_start() {
        let never = || panic!("the trial is not needed");
        assert_eq!(judge(true, true, never), Err(SandboxUnavailable));
    }

    #[test]
    fn the_trial_asks_for_every_namespace_and_the_error_names_no_way_around() {
        assert!(TRIAL.contains(&"--unshare-all"));
        assert_eq!(TRIAL.last(), Some(&"/usr/bin/true"));
        let text = SandboxUnavailable.to_string();
        assert!(text.contains("refusing to start without it"), "{text}");
        for word in ["WEBKIT", "sysctl", "apparmor", "kernel."] {
            assert!(!text.contains(word), "{text}");
        }
    }
}
