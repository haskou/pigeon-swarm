// SPDX-License-Identifier: AGPL-3.0-only
//! The file list the reviewed digest of the key adapter is built on (PS-785 criterion 14, PS-796
//! criterion 13).
//!
//! The digest of `tests/it/keys_digest.rs` pins the bytes of every file below `src/keys/`, because
//! `src/keys/mod.rs` switches `disallowed_types` and `disallowed_methods` off for the whole adapter
//! (under `cfg_attr(not(pigeon_keys_audit), ...)`) and rustc cannot forbid an in-module edit. Two things
//! would put code into the adapter that the digest does not hash, and [`files_below`] refuses both:
//!
//! - a symbolic link below `src/keys/` (or `src/keys/` itself as a link): the compiler reads the target,
//!   which can live anywhere;
//! - a path that is not valid UTF-8: the digest keys a file by its path as text, and two different
//!   non-UTF-8 names would collapse into one lossy string.
//!
//! What this module used to scan for in Rust text (macros defined outside the adapter and expanded in it,
//! `include!`, `path` attributes, `cfg` predicates, the rows of `clippy.toml`) is held by the compiler now:
//! the key-type lint driver (`tools/guards/keylint`, `just guards`) checks every macro expansion, file and
//! `cfg` of `src/keys`, and the audit clippy pass checks the non-key rows of `clippy.toml` against it
//! (ADR 0001, PS-785 amendment).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Why an input of the key adapter cannot be read or is refused.
#[derive(Debug)]
pub enum InputError {
    /// A symbolic link where the digest needs a plain file or directory.
    Symlink(PathBuf),
    /// Neither a file, a directory nor a link (a socket, a device, a pipe).
    NotAFileOrDirectory(PathBuf),
    /// A path that is not valid UTF-8.
    NonUtf8Path(PathBuf),
    /// The file system refused a read.
    Io(PathBuf, std::io::Error),
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symlink(path) => write!(formatter, "{} is a symbolic link", path.display()),
            Self::NotAFileOrDirectory(path) => {
                write!(formatter, "{} is not a file or directory", path.display())
            }
            Self::NonUtf8Path(path) => {
                write!(formatter, "{} is not a valid UTF-8 path", path.display())
            }
            Self::Io(path, error) => write!(formatter, "{}: {error}", path.display()),
        }
    }
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> InputError + '_ {
    move |error| InputError::Io(path.to_path_buf(), error)
}

/// Every file below `directory`, as sorted paths relative to `base` with `/`. A symbolic link anywhere,
/// `directory` itself included, and a path that is not valid UTF-8 are refused: the compiler would read
/// the target of a link, which the digest does not hash, and the digest names a file by its path text.
pub fn files_below(base: &Path, directory: &Path) -> Result<Vec<String>, InputError> {
    let mut found = Vec::new();
    walk(base, directory, &mut found)?;
    found.sort();
    Ok(found)
}

fn walk(base: &Path, path: &Path, found: &mut Vec<String>) -> Result<(), InputError> {
    let kind = fs::symlink_metadata(path)
        .map_err(io_error(path))?
        .file_type();
    if kind.is_symlink() {
        return Err(InputError::Symlink(path.to_path_buf()));
    }
    if kind.is_dir() {
        for entry in fs::read_dir(path).map_err(io_error(path))? {
            walk(base, &entry.map_err(io_error(path))?.path(), found)?;
        }
        return Ok(());
    }
    if !kind.is_file() {
        return Err(InputError::NotAFileOrDirectory(path.to_path_buf()));
    }
    let relative = path.strip_prefix(base).unwrap_or(path);
    let text = relative
        .to_str()
        .ok_or_else(|| InputError::NonUtf8Path(path.to_path_buf()))?;
    found.push(text.replace('\\', "/"));
    Ok(())
}
