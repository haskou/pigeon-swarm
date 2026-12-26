// SPDX-License-Identifier: AGPL-3.0-only
//! The read, the comparison and the clear, for each selection of the system.

#[cfg(target_os = "linux")]
use arboard::{ClearExtLinux as _, GetExtLinux as _, LinuxClipboardKind};
use zeroize::Zeroizing;

use super::access::{self, PasteboardAccess};

/// The selections that can hold a pasted text: selecting a text and copying it
/// leaves it in both.
#[cfg(target_os = "linux")]
pub(super) const SELECTIONS: [LinuxClipboardKind; 2] =
    [LinuxClipboardKind::Clipboard, LinuxClipboardKind::Primary];

/// The general pasteboard, the only one that `arboard` opens on macOS.
#[cfg(target_os = "macos")]
pub(super) const SELECTIONS: [(); 1] = [()];

/// What happened to one selection. For the tests only: the public function
/// drops it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    /// It could not be read, or it holds no text.
    Unreadable,
    /// It holds another text and was left alone.
    AnotherText,
    /// It held the pasted text and was cleared.
    Cleared,
    /// It holds the pasted text and the clear failed.
    NotCleared,
}

/// Runs [`clear_where_allowed`] on the pasteboard of the system, through a
/// handle of its own that ends with the call. The error is that of the
/// connection, for the tests only like [`Outcome`].
pub(super) fn clear_on_the_system(pasted: &str) -> Result<Vec<Outcome>, arboard::Error> {
    clear_where_allowed(
        access::of_the_system,
        pasted,
        &SELECTIONS,
        arboard::Clipboard::new,
        read_text,
        clear,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn read_text(
    clipboard: &mut arboard::Clipboard,
    selection: LinuxClipboardKind,
) -> Result<String, arboard::Error> {
    clipboard.get().clipboard(selection).text()
}

#[cfg(target_os = "macos")]
pub(super) fn read_text(
    clipboard: &mut arboard::Clipboard,
    _general: (),
) -> Result<String, arboard::Error> {
    clipboard.get_text()
}

#[cfg(target_os = "linux")]
fn clear(
    clipboard: &mut arboard::Clipboard,
    selection: LinuxClipboardKind,
) -> Result<(), arboard::Error> {
    clipboard.clear_with().clipboard(selection)
}

#[cfg(target_os = "macos")]
fn clear(clipboard: &mut arboard::Clipboard, _general: ()) -> Result<(), arboard::Error> {
    clipboard.clear()
}

/// Runs [`clear_where_held`] only when `ask` answers that a read is always
/// allowed. With every other answer it opens no connection, reads nothing and
/// clears nothing, and gives no outcome: no read causes a question that the
/// person did not start. It asks once in each call, before all else.
pub(super) fn clear_where_allowed<C, S: Copy>(
    ask: impl FnOnce() -> PasteboardAccess,
    pasted: &str,
    selections: &[S],
    connect: impl FnOnce() -> Result<C, arboard::Error>,
    read: impl Fn(&mut C, S) -> Result<String, arboard::Error>,
    clear: impl Fn(&mut C, S) -> Result<(), arboard::Error>,
) -> Result<Vec<Outcome>, arboard::Error> {
    match ask() {
        PasteboardAccess::AlwaysAllow => clear_where_held(pasted, selections, connect, read, clear),
        PasteboardAccess::Default
        | PasteboardAccess::Ask
        | PasteboardAccess::AlwaysDeny
        | PasteboardAccess::Unknown
        | PasteboardAccess::Missing => Ok(Vec::new()),
    }
}

/// Reads each of `selections` once and clears those that hold `pasted`. The
/// clear follows the comparison directly, to keep the time short in which a new
/// copy of the user would be lost. A selection that cannot be read does not stop
/// the next one. A blank `pasted` opens no connection and gives no outcome: it
/// would match a blank pasteboard. A failed connection is the one error.
pub(super) fn clear_where_held<C, S: Copy>(
    pasted: &str,
    selections: &[S],
    connect: impl FnOnce() -> Result<C, arboard::Error>,
    read: impl Fn(&mut C, S) -> Result<String, arboard::Error>,
    clear: impl Fn(&mut C, S) -> Result<(), arboard::Error>,
) -> Result<Vec<Outcome>, arboard::Error> {
    if solid(pasted).next().is_none() {
        return Ok(Vec::new());
    }
    let mut connection = connect()?;
    let one = |&selection: &S| {
        let Ok(held) = read(&mut connection, selection).map(Zeroizing::new) else {
            return Outcome::Unreadable;
        };
        if !solid(&held).eq(solid(pasted)) {
            return Outcome::AnotherText;
        }
        match clear(&mut connection, selection) {
            Ok(()) => Outcome::Cleared,
            Err(_) => Outcome::NotCleared,
        }
    };
    Ok(selections.iter().map(one).collect())
}

/// The characters of `text` that are not white space.
fn solid(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars().filter(|character| !character.is_whitespace())
}
