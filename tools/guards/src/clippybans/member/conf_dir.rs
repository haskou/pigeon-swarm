// SPDX-License-Identifier: AGPL-3.0-only
//! The `CLIPPY_CONF_DIR` half of [`Rule::ClippyBans`] (PS-791, PS-789, ADR 0004
//! section 8): clippy reads the variable from the environment, so a value exported
//! by a shell, a setup script or a build file would lint a run against another
//! `clippy.toml` and drop the ban list every member carries.
//!
//! Holder: a text scan, because the variable is a text artifact (a build file, a
//! script, a configuration file). The scan is positive and closed, so nothing has
//! to be recognised as an export:
//! - Per file, a line that names the variable is allowed only when it equals the
//!   file's allowed line, compared after trimming spaces, tabs and carriage
//!   returns only: `unexport ...` in the `justfile` ([`ALLOWED_LINES`]). The allowed line may repeat any
//!   number of times. Any other line that names it fails, a comment included, so trailing text, a
//!   later `export`, a mention in a comment and an allowed line in the wrong file
//!   all fail without the scan parsing comments, quotes or here-documents.
//! - The allowed line must exist, so removing it fails.
//! - The self-test that proves the lines take effect has to spell the variable many
//!   times. It is the one file at [`SELFTEST_PATH`], accepted only while it exists and
//!   the SHA-256 of its bytes is [`SELFTEST_SHA256`]: a missing file, an edit, or a copy
//!   at another path, fails. Changing the file means changing the digest in a reviewed
//!   change. It holds the variable proof only: the clippy rows have their own file,
//!   `tools/dev/clippy-rows-selftest.sh`, which never spells the variable and is not pinned.
//! - The scan reads the named files, every file of `.cargo/` and `.config/`, and
//!   every non-Rust file under `tools/` except [`SKIPPED_DIRECTORIES`]. `./dev`
//!   forwards only three variables into the container, so a host export cannot
//!   reach a clippy run; the image `ENV`, cargo `[env]` and nextest are the channels
//!   the scan covers.
//!
//! Not covered by the text: a name built by concatenation or indirection (the
//! behavioural proof for the known entries is the fake-cargo self-test), and a new
//! script that starts clippy without being added to that self-test.

use crate::clippybans::WORKSPACE_LABEL;
use crate::error::{Error, FileAction};
use crate::report::{Report, Rule};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// The environment variable that points clippy at another configuration directory.
const VARIABLE: &str = "CLIPPY_CONF_DIR";

/// Files that may hold exactly one line naming the variable, and that line.
const ALLOWED_LINES: &[(&str, &str)] = &[("justfile", "unexport CLIPPY_CONF_DIR")];

/// The self-test that spells the variable, relative to the workspace root.
const SELFTEST_PATH: &str = "tools/dev/clippy-conf-dir-selftest.sh";

/// SHA-256 of the bytes of [`SELFTEST_PATH`] as reviewed. Update it, in a reviewed
/// change, with `sha256sum tools/dev/clippy-conf-dir-selftest.sh`.
const SELFTEST_SHA256: &str = "5c02c2b430b66883b4f3062b4563769c784e0e640e19ca4d8d02ee7e2437f66e";

/// Build files at the workspace root that could set the variable. A file that does
/// not exist is skipped; the one in [`ALLOWED_LINES`] must exist.
const NAMED_FILES: &[&str] = &[
    "justfile",
    "dev",
    "Dockerfile",
    "tools/dev/Dockerfile",
    ".env",
    ".envrc",
    "Makefile",
];

/// Directories scanned file by file, with everything in them.
const WHOLE_DIRECTORIES: &[&str] = &[".cargo", ".config"];

/// Directory scanned for everything except Rust sources and [`SKIPPED_DIRECTORIES`].
const TOOLS_DIRECTORY: &str = "tools";

/// Directories of `tools/` the scan does not enter: the guard fixtures name
/// anything on purpose, and build output is not a build file. A script a recipe
/// could run must therefore never live under one of these names.
const SKIPPED_DIRECTORIES: &[&str] = &["fixtures", "target", "node_modules"];

/// Which files a directory walk collects.
#[derive(Clone, Copy)]
struct Walk {
    /// Directory names the walk does not enter.
    skipped: &'static [&'static str],
    /// Leave Rust sources out: they cannot set the variable for a clippy run,
    /// and the test helpers that start one remove it.
    skip_rust: bool,
}

/// Runs the scan; every violation is pushed to `report`.
///
/// # Errors
/// If a scanned file or directory cannot be read.
pub(in crate::clippybans) fn conf_dir_scan(
    workspace_root: &Path,
    report: &mut Report,
) -> Result<(), Error> {
    let mut files: Vec<PathBuf> = NAMED_FILES
        .iter()
        .map(|name| workspace_root.join(name))
        .collect();
    for directory in WHOLE_DIRECTORIES {
        let walk = Walk {
            skipped: &[],
            skip_rust: false,
        };
        collect(&workspace_root.join(directory), walk, &mut files)?;
    }
    let walk = Walk {
        skipped: SKIPPED_DIRECTORIES,
        skip_rust: true,
    };
    collect(&workspace_root.join(TOOLS_DIRECTORY), walk, &mut files)?;
    files.sort();
    files.dedup();
    for path in files.into_iter().filter(|path| path.is_file()) {
        let shown = shown_path(workspace_root, &path);
        if shown == SELFTEST_PATH {
            continue;
        }
        let bytes = read_bytes(&path)?;
        scan_text(&shown, &String::from_utf8_lossy(&bytes), report);
    }
    check_selftest(workspace_root, report)?;
    for (allowed_path, allowed_line) in ALLOWED_LINES {
        check_presence(workspace_root, allowed_path, allowed_line, report)?;
    }
    Ok(())
}

/// The SHA-256 of `data` as 64 lowercase hex digits (the `RustCrypto` `sha2` crate; no
/// hand-written primitive). The bytes are hashed as they are, without newline or
/// whitespace normalisation, so a changed byte changes the digest.
fn hex_digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            // Writing to a `String` cannot fail.
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// The bytes of `path`.
fn read_bytes(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::io(FileAction::Read, path, source))
}

/// `path` relative to the root, with `/` separators on every platform.
fn shown_path(workspace_root: &Path, path: &Path) -> String {
    path.strip_prefix(workspace_root)
        .unwrap_or(path)
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// `line` without leading and trailing spaces, tabs and carriage returns. Other
/// characters, such as a no-break space, are not trimmed: a shell would read them
/// as part of the name, and the allowed line would then not remove the variable.
fn trimmed(line: &str) -> &str {
    line.trim_matches(|character| matches!(character, ' ' | '\t' | '\r'))
}

/// Reports every line of `text` that names the variable and is not the one line
/// the file `shown` may hold.
fn scan_text(shown: &str, text: &str, report: &mut Report) {
    let allowed = allowed_line(shown);
    for (index, line) in text.split('\n').enumerate() {
        if line.contains(VARIABLE) && Some(trimmed(line)) != allowed {
            report.push(
                Rule::ClippyBans,
                WORKSPACE_LABEL,
                format!(
                    "{shown}:{}: names {VARIABLE}, which points clippy at a file other than the member's clippy.toml; \
                     only {} may hold one line, `{}`",
                    index + 1,
                    allowed_files(),
                    allowed_text()
                ),
            );
        }
    }
}

/// The one line `shown` may hold, if it may hold one.
fn allowed_line(shown: &str) -> Option<&'static str> {
    ALLOWED_LINES
        .iter()
        .find(|(path, _)| *path == shown)
        .map(|(_, line)| *line)
}

/// The allowed files as one phrase for a message.
fn allowed_files() -> String {
    let paths: Vec<String> = ALLOWED_LINES
        .iter()
        .map(|(path, _)| format!("`{path}`"))
        .collect();
    paths.join(" and ")
}

/// The allowed lines as one phrase for a message.
fn allowed_text() -> String {
    let lines: Vec<&str> = ALLOWED_LINES.iter().map(|(_, line)| *line).collect();
    lines.join("` and `")
}

/// The file `path` must hold the line `line`: removing it would let the variable
/// through again.
fn check_presence(
    workspace_root: &Path,
    path: &str,
    line: &str,
    report: &mut Report,
) -> Result<(), Error> {
    let full = workspace_root.join(path);
    let present = if full.is_file() {
        let bytes = read_bytes(&full)?;
        String::from_utf8_lossy(&bytes)
            .split('\n')
            .any(|candidate| trimmed(candidate) == line)
    } else {
        false
    };
    if !present {
        report.push(
            Rule::ClippyBans,
            WORKSPACE_LABEL,
            format!(
                "{path}: lacks the line `{line}`, which keeps {VARIABLE} out of every clippy run"
            ),
        );
    }
    Ok(())
}

/// The self-test file must exist and be the reviewed bytes. A missing file is a violation: the
/// pin would otherwise pass with nothing behind it, and the lines the scan allows would have no
/// proof that they take effect.
fn check_selftest(workspace_root: &Path, report: &mut Report) -> Result<(), Error> {
    let full = workspace_root.join(SELFTEST_PATH);
    if !full.is_file() {
        report.push(
            Rule::ClippyBans,
            WORKSPACE_LABEL,
            format!(
                "{SELFTEST_PATH}: the self-test that proves {VARIABLE} never reaches clippy is missing; \
                 it is pinned by digest and must exist (restore it, or move the pin in \
                 tools/guards/src/clippybans/member/conf_dir.rs in a reviewed change)"
            ),
        );
        return Ok(());
    }
    let actual = hex_digest(&read_bytes(&full)?);
    if actual != SELFTEST_SHA256 {
        report.push(
            Rule::ClippyBans,
            WORKSPACE_LABEL,
            format!(
                "{SELFTEST_PATH}: the file is pinned by digest because it spells {VARIABLE}; its SHA-256 is {actual}, \
                 the reviewed one is {SELFTEST_SHA256} (update the digest in tools/guards/src/clippybans/member/conf_dir.rs \
                 in a reviewed change)"
            ),
        );
    }
    Ok(())
}

/// Every file under `directory` that `walk` collects. A symlink to a file is
/// collected (its target is read); a symlink to a directory is not followed.
fn collect(directory: &Path, walk: Walk, files: &mut Vec<PathBuf>) -> Result<(), Error> {
    if !directory.is_dir() {
        return Ok(());
    }
    let listing = |source| Error::io(FileAction::List, directory, source);
    for entry in std::fs::read_dir(directory).map_err(listing)? {
        let entry = entry.map_err(listing)?;
        let path = entry.path();
        let kind = entry.file_type().map_err(listing)?;
        if kind.is_dir() {
            let name = entry.file_name();
            if !walk.skipped.iter().any(|skipped| name == *skipped) {
                collect(&path, walk, files)?;
            }
        } else if (kind.is_file() || (kind.is_symlink() && path.is_file()))
            && !(walk.skip_rust && path.extension().is_some_and(|extension| extension == "rs"))
        {
            files.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ALLOWED_LINES, SKIPPED_DIRECTORIES, trimmed};

    #[test]
    fn the_skipped_directories_are_the_reviewed_three() {
        assert_eq!(SKIPPED_DIRECTORIES, ["fixtures", "target", "node_modules"]);
    }

    #[test]
    fn only_the_justfile_holds_an_allowed_line() {
        assert_eq!(ALLOWED_LINES, [("justfile", "unexport CLIPPY_CONF_DIR")]);
    }

    #[test]
    fn trimming_removes_spaces_tabs_and_carriage_returns_only() {
        assert_eq!(trimmed("\t  x \r"), "x");
        assert_eq!(trimmed("x\u{a0}"), "x\u{a0}");
    }
}
