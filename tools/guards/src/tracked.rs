// SPDX-License-Identifier: AGPL-3.0-only
//! The file set of every source scan: the files git tracks under a scan root.
//!
//! One `git ls-files -z -s` run per scan root lists them (file discovery, not a scan of Rust
//! source). A scan reads every tracked `*.rs` below a member or a tooling package, so a file no
//! module reaches is read too; an untracked file is not in the set, and the gate tree is a
//! checkout (ADR 0004 section 10). The listing is an error, never "no files", when git cannot
//! run, exits non-zero (a root outside a git work tree included), prints a path that is not UTF-8
//! or a mode the guard does not know, or lists nothing. Paths are compared component by component
//! and byte for byte, with no case or Unicode fold.

use crate::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

/// What a tracked entry is, by its git mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    /// A regular file (mode 100644 or 100755).
    File,
    /// A symbolic link (mode 120000): the guard does not follow it.
    Symlink,
    /// A gitlink (mode 160000): files of another repository, which the guard cannot see.
    Gitlink,
}

/// One tracked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The path below the scan root, `/`-separated.
    pub(crate) path: String,
    /// What the entry is.
    pub(crate) kind: EntryKind,
}

impl Entry {
    /// A regular file whose name ends in `.rs`.
    pub(crate) fn is_rust(&self) -> bool {
        self.kind == EntryKind::File && Path::new(&self.path).extension().is_some_and(|e| e == "rs")
    }
}

/// The tracked entries of one scan root.
pub(crate) struct Tracked {
    root: PathBuf,
    entries: Vec<Entry>,
}

/// The real location of `path`: canonical when it exists, `path` itself otherwise.
pub(crate) fn resolve(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Whether `path` is `tree` or lies below it; the empty `tree` is the root. Whole components only.
pub(crate) fn within(path: &str, tree: &str) -> bool {
    tree.is_empty()
        || path == tree
        || path
            .strip_prefix(tree)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl Tracked {
    /// Lists the tracked entries below `root`.
    ///
    /// # Errors
    /// If git cannot list them (see the module doc).
    pub(crate) fn list(root: &Path) -> Result<Self, Error> {
        let root = resolve(root);
        let fail = |reason: String| Error::TrackedFiles {
            root: root.clone(),
            reason,
        };
        let output = Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["ls-files", "-z", "-s"])
            .output()
            .map_err(|source| fail(format!("cannot run git: {source}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(fail(format!(
                "git ls-files exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        let entries = parse(&output.stdout).map_err(fail)?;
        if entries.is_empty() {
            return Err(fail("git tracks no file here".to_owned()));
        }
        Ok(Self { root, entries })
    }

    /// The scan root, canonical.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// `directory` below the scan root, `/`-separated (empty for the root itself).
    ///
    /// # Errors
    /// If `directory` is outside the scan root or a component is not UTF-8.
    pub(crate) fn relative(&self, directory: &Path) -> Result<String, Error> {
        let outside = || Error::TrackedFiles {
            root: self.root.clone(),
            reason: format!("{} is outside the scan root", directory.display()),
        };
        let relative = directory.strip_prefix(&self.root).map_err(|_| outside())?;
        let parts: Option<Vec<&str>> = relative.iter().map(|part| part.to_str()).collect();
        Ok(parts.ok_or_else(outside)?.join("/"))
    }

    /// The entries at or below `directory` (a result of [`Tracked::relative`]).
    pub(crate) fn under<'a>(&'a self, directory: &'a str) -> impl Iterator<Item = &'a Entry> {
        self.entries
            .iter()
            .filter(move |entry| within(&entry.path, directory))
    }

    /// Whether `path`, below the package at `directory`, lies in a package of its own: a tracked
    /// `Cargo.toml` sits in a folder between them.
    pub(crate) fn in_nested_package(&self, directory: &str, path: &str) -> bool {
        self.entries.iter().any(|entry| {
            entry.path.rsplit_once('/').is_some_and(|(folder, name)| {
                name == "Cargo.toml"
                    && folder != directory
                    && within(folder, directory)
                    && within(path, folder)
            })
        })
    }
}

/// The entries of the output of `git ls-files -z -s`: `<mode> <object> <stage>\t<path>` records.
fn parse(stdout: &[u8]) -> Result<Vec<Entry>, String> {
    let text = std::str::from_utf8(stdout)
        .map_err(|error| format!("a tracked path is not UTF-8: {error}"))?;
    let mut entries = Vec::new();
    for record in text.split_terminator('\0') {
        let (meta, path) = record
            .split_once('\t')
            .ok_or_else(|| format!("malformed record `{record}`"))?;
        let kind = match meta.split(' ').next().unwrap_or_default() {
            "100644" | "100755" => EntryKind::File,
            "120000" => EntryKind::Symlink,
            "160000" => EntryKind::Gitlink,
            other => {
                return Err(format!(
                    "mode {other} of `{path}` is not one the guard knows"
                ));
            }
        };
        entries.push(Entry {
            path: path.to_owned(),
            kind,
        });
    }
    // A conflicted index lists a path once per stage.
    entries.dedup_by(|next, kept| next.path == kept.path);
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::{EntryKind, parse, within};

    #[test]
    fn parses_modes_and_paths_with_spaces() {
        let entries =
            parse(b"100644 aa 0\ta b.rs\x00120000 bb 0\tlink\x00160000 cc 0\tsub\x00100755 dd 0\tx.rs\x00")
                .unwrap();
        let shape: Vec<(&str, EntryKind)> = entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry.kind))
            .collect();
        assert_eq!(
            shape,
            [
                ("a b.rs", EntryKind::File),
                ("link", EntryKind::Symlink),
                ("sub", EntryKind::Gitlink),
                ("x.rs", EntryKind::File),
            ]
        );
        assert!(entries[0].is_rust() && !entries[1].is_rust());
    }

    #[test]
    fn a_malformed_record_a_foreign_mode_and_a_non_utf8_path_are_errors() {
        assert!(parse(b"no-tab-here\x00").is_err());
        assert!(parse(b"040000 aa 0\tdir\x00").is_err());
        assert!(parse(b"100644 aa 0\t\xff.rs\x00").is_err());
    }

    #[test]
    fn a_conflicted_path_is_listed_once() {
        let entries =
            parse(b"100644 aa 1\tx.rs\x00100644 bb 2\tx.rs\x00100644 cc 3\tx.rs\x00").unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn within_compares_whole_components_byte_for_byte() {
        assert!(within("tools/guards/a.rs", "tools/guards"));
        assert!(within("tools/guards", "tools/guards"));
        assert!(within("anything", ""));
        assert!(!within("tools/guards-x/a.rs", "tools/guards"));
        assert!(!within("Tools/guards/a.rs", "tools/guards"));
    }
}
