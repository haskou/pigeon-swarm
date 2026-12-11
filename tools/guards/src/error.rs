// SPDX-License-Identifier: AGPL-3.0-only
//! Why a guard run could not complete. A rule violation is not an error:
//! it is a [`crate::Violation`] in the report. An error means the guard
//! could not look, so it must never be read as a pass.

use std::path::PathBuf;

/// What the guard was doing with a file when the operating system refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAction {
    /// Reading a file's contents.
    Read,
    /// Listing a directory.
    List,
    /// Reading a directory entry's type.
    Inspect,
    /// Resolving a crate directory.
    OpenCrateDirectory,
}

impl std::fmt::Display for FileAction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            FileAction::Read => "read",
            FileAction::List => "list",
            FileAction::Inspect => "inspect",
            FileAction::OpenCrateDirectory => "open crate directory",
        })
    }
}

/// A run that could not complete.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `cargo` could not be started (for `metadata` or `config get`).
    #[error("cannot run cargo: {0}")]
    CargoNotStarted(#[source] std::io::Error),
    /// `cargo metadata` exited with an error.
    #[error("cargo metadata failed for {manifest}:\n{stderr}")]
    CargoMetadataFailed {
        /// The manifest it was run on.
        manifest: PathBuf,
        /// Its standard error, unchanged.
        stderr: String,
    },
    /// `cargo metadata` with dependencies (the kinds of locked packages)
    /// exited with an error, typically because a locked package is not in
    /// the local cargo cache.
    #[error(
        "cargo metadata --offline --locked failed for {manifest} (the macro-rng rule needs the manifests of the locked packages: run `cargo fetch --locked` first):\n{stderr}"
    )]
    DependencyMetadataFailed {
        /// The manifest it was run on.
        manifest: PathBuf,
        /// Its standard error, unchanged.
        stderr: String,
    },
    /// A package of `Cargo.lock` is not in the metadata the kinds come from,
    /// so the guard cannot tell whether it is a procedural macro.
    #[error(
        "{name} {version} is in Cargo.lock but not in the dependency metadata: the guard cannot tell whether it is a procedural macro"
    )]
    PackageNotInMetadata {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// `cargo metadata` printed something that is not JSON.
    #[error("cargo metadata output is not JSON: {0}")]
    MetadataNotJson(#[source] serde_json::Error),
    /// A required field is absent from the metadata.
    #[error("cargo metadata: missing {expected} field `{field}`")]
    MissingField {
        /// The field name.
        field: String,
        /// The JSON type it must have.
        expected: &'static str,
    },
    /// A field has the wrong JSON type.
    #[error("cargo metadata: field `{field}` is not a {expected}: {found}")]
    WrongFieldType {
        /// The field name.
        field: String,
        /// The JSON type it must have.
        expected: &'static str,
        /// The value found, as JSON.
        found: String,
    },
    /// The workspace has no members, so every rule would pass vacuously.
    #[error("no workspace members found: nothing to check")]
    NoMembers,
    /// A member id appears twice in `workspace_members`.
    #[error("cargo metadata: workspace member `{0}` is listed twice")]
    DuplicateMemberId(String),
    /// A member id has no package entry, or more than one.
    #[error("cargo metadata: workspace member `{0}` does not have exactly one package entry")]
    MemberPackageCount(String),
    /// Two members share a package name.
    #[error("cargo metadata: two workspace members are named `{0}`")]
    DuplicateMemberName(String),
    /// A manifest path without a parent directory.
    #[error("cargo metadata: manifest path {0} has no parent directory")]
    BadManifestPath(PathBuf),
    /// A member without targets, so nothing of it would be scanned.
    #[error("{crate_name}: cargo metadata lists no targets")]
    NoTargets {
        /// The member.
        crate_name: String,
    },
    /// A member directory without Rust files, so the source checks would
    /// pass vacuously.
    #[error(
        "{crate_name}: no tracked Rust file found under {}: the source checks would pass vacuously",
        directory.display()
    )]
    NoRustFiles {
        /// The member.
        crate_name: String,
        /// Its directory.
        directory: PathBuf,
    },
    /// The tracked files of a scan root cannot be listed, so no source scan could say what it read.
    #[error("cannot list the tracked files of {}: {reason}", root.display())]
    TrackedFiles {
        /// The scan root.
        root: PathBuf,
        /// What went wrong.
        reason: String,
    },
    /// `cargo config get` exited with an error. Its standard error is not repeated: it can quote a
    /// line of a config file, and a config can hold a token.
    #[error(
        "cargo config get failed at {} ({status}): run `cargo -Zunstable-options config get` there with RUSTC_BOOTSTRAP=1 to see why",
        root.display()
    )]
    CargoConfigFailed {
        /// The folder it was run in.
        root: PathBuf,
        /// Its exit status.
        status: String,
    },
    /// `cargo config get --format json` printed something that is not a JSON object.
    #[error("cargo config get output is not a JSON object: {0}")]
    CargoConfigNotJson(#[source] serde_json::Error),
    /// A file or directory the guard must read cannot be read.
    #[error("cannot {action} {}: {source}", path.display())]
    Io {
        /// What the guard was doing.
        action: FileAction,
        /// The file or directory.
        path: PathBuf,
        /// The operating system error.
        #[source]
        source: std::io::Error,
    },
    /// `Cargo.lock` is not in the format the guard reads.
    #[error("{}:{line}: malformed Cargo.lock: {reason}", path.display())]
    MalformedLock {
        /// The lock file.
        path: PathBuf,
        /// 1-based line.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// A `dependencies` entry of `Cargo.lock` names no package, or more than one.
    #[error("{}:{line}: Cargo.lock: {reason}", path.display())]
    LockDependency {
        /// The lock file.
        path: PathBuf,
        /// 1-based line of the package.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// `tools/guards/keylint/suppression-sites.txt` does not parse. The lint-suppression scan cannot
    /// tell which files may suppress a guarded lint, so the run stops.
    #[error("tools/guards/keylint/suppression-sites.txt is not a valid table: {0}")]
    SuppressionSites(String),
}

impl Error {
    /// An [`Error::Io`] for `path`.
    pub(crate) fn io(action: FileAction, path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Error::Io {
            action,
            path: path.into(),
            source,
        }
    }
}
