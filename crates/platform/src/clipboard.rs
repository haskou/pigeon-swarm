// SPDX-License-Identifier: AGPL-3.0-only
//! The one write to the system pasteboard: a public text value, such as a
//! node ID, through [`write_public_text`]. Behind the feature `pasteboard`
//! (ADR 0004 section 2 item 1): only the desktop client enables it.
//!
//! The module has no read, no image and no clear call, and `arboard` is built
//! without its image and Wayland features: on Linux only the `X11` (and
//! `XWayland`) backend is compiled in. The text is neither logged nor kept in
//! an error.
//!
//! On macOS the system keeps the text. On `X11` the process serves the
//! selection it sets, so the connection stays open for the life of the process
//! and the text stays in process memory until another program takes the
//! selection or the process ends. After the `X11` server is lost, every later
//! write fails until the process restarts.

use std::sync::{Mutex, PoisonError};

#[cfg(test)]
mod tests;

/// The write failed: there is no pasteboard to write to (no display, or the
/// server is gone). It holds no text and no description of the library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClipboardFault {
    /// The system pasteboard is not available.
    #[error("the system pasteboard is not available")]
    Unavailable,
}

/// The connection of the process, opened by the first write and kept (see the
/// module doc).
static CONNECTION: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);

/// Puts `text` on the system pasteboard, replacing what it held.
///
/// Only the caller can keep a secret out: pass public values only. The call
/// blocks (under the process lock; on `X11` a socket connect and write, and a
/// failed write may wait 100 ms and join a thread), so it does not belong on a UI thread.
/// The text is never logged and never part of the error.
///
/// # Errors
/// [`ClipboardFault::Unavailable`] when the library reports any error.
pub fn write_public_text(text: &str) -> Result<(), ClipboardFault> {
    // The slot holds an `Option` that is always whole, so a panic of another
    // caller leaves nothing to distrust.
    let mut connection = CONNECTION.lock().unwrap_or_else(PoisonError::into_inner);
    write_through(
        &mut connection,
        arboard::Clipboard::new,
        |clipboard, text| clipboard.set_text(text),
        text,
    )
}

/// Writes `text` with `set` on the held connection, opening one with
/// `connect` when there is none, and drops the connection when the write
/// fails (it reconnects while the library's serving thread is alive).
fn write_through<S>(
    held: &mut Option<S>,
    connect: impl FnOnce() -> Result<S, arboard::Error>,
    set: impl FnOnce(&mut S, &str) -> Result<(), arboard::Error>,
    text: &str,
) -> Result<(), ClipboardFault> {
    let sink = match held {
        Some(sink) => sink,
        None => held.insert(connect().map_err(|_| ClipboardFault::Unavailable)?),
    };
    if set(sink, text).is_err() {
        *held = None;
        return Err(ClipboardFault::Unavailable);
    }
    Ok(())
}
