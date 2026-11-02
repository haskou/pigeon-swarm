// SPDX-License-Identifier: AGPL-3.0-only
//! Wide strings for the system calls, and the last system error as a plain number.

use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;

/// `path` as a NUL-terminated UTF-16 string.
///
/// # Errors
/// `InvalidInput` when the path contains a NUL, which the system would read as the end of
/// the string and so act on a shorter path than the caller named.
pub(crate) fn path_to_wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// A UTF-8 string as a NUL-terminated UTF-16 string. The caller passes text it built; a
/// NUL inside is refused like in [`path_to_wide`].
pub(crate) fn text_to_wide(text: &str) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "text contains a NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// The `GetLastError` value of the calling thread, `0` when it is not a valid code.
pub(crate) fn last_error_code() -> u32 {
    io::Error::last_os_error()
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{path_to_wide, text_to_wide};
    use std::path::Path;

    #[test]
    fn a_path_becomes_a_nul_terminated_utf16_string() {
        assert_eq!(path_to_wide(Path::new("ab")).unwrap(), [0x61, 0x62, 0]);
    }

    #[test]
    fn a_path_with_a_nul_is_refused() {
        let error = path_to_wide(Path::new("a\0b")).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn text_outside_the_basic_plane_becomes_a_surrogate_pair() {
        assert_eq!(text_to_wide("\u{1F600}").unwrap(), [0xD83D, 0xDE00, 0]);
        assert!(text_to_wide("a\0").is_err());
    }
}
