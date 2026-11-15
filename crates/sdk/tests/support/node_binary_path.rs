// SPDX-License-Identifier: AGPL-3.0-only
//! Which `pigeon-node` binary the tests run: the path of the prebuilt node, read
//! from `PIGEON_NODE_BIN` and checked against the target directory. Split from
//! `node_process.rs` so that the tests of the check run in one test binary
//! (`tests/node_binary_path.rs`) and not in every binary that starts a node.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Variable that names the prebuilt `pigeon-node` the tests run. The recipes
/// (`just node-prebuild`, `just card-test`, `tools/dev/mutants-hand.sh`) build the
/// binary first and export its path; a test never builds it.
pub(crate) const NODE_BINARY_VARIABLE: &str = "PIGEON_NODE_BIN";

/// The target directory the prebuilt binary lies in (the name cargo uses).
pub(crate) const TARGET_DIRECTORY_VARIABLE: &str = "CARGO_TARGET_DIR";

/// Where `just node-prebuild` puts the node, below the target directory. It is the
/// only path the tests accept: `<target>/debug/pigeon-node` is linked by the test
/// build with the `test-support` features unified, so it is not the product node.
const PREBUILT_NODE_COMPONENTS: [&str; 2] = ["prebuilt", "pigeon-node"];

/// Why a prebuilt `pigeon-node` cannot be used. A test run that cannot find
/// its node stops at once: there is no fallback to another binary or to a build.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NodeBinaryError {
    /// A variable the tests need is not set.
    Unset(&'static str),
    /// The path does not exist or cannot be resolved.
    Missing(PathBuf),
    /// The path resolves to something that is not a file.
    NotAFile(PathBuf),
    /// The binary is not exactly `<target directory>/prebuilt/pigeon-node`: another
    /// file of the target directory, a place outside it, or a link to either.
    NotThePrebuiltPath { binary: PathBuf, expected: PathBuf },
}

impl std::fmt::Display for NodeBinaryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unset(variable) => write!(
                formatter,
                "{variable} is not set: run the tests through `just test` or `just node-prebuild` first"
            ),
            Self::Missing(path) => write!(formatter, "no pigeon-node at {}", path.display()),
            Self::NotAFile(path) => write!(formatter, "{} is not a file", path.display()),
            Self::NotThePrebuiltPath { binary, expected } => write!(
                formatter,
                "{} is not the prebuilt node {}",
                binary.display(),
                expected.display()
            ),
        }
    }
}

/// Resolves the prebuilt binary. The target directory and the binary are
/// canonicalized (so `..` and links cannot step out), and the binary must equal
/// `<target directory>/prebuilt/pigeon-node` exactly. The expected path is built by
/// joining names to the canonical target directory and is not canonicalized
/// again: that would follow a link there and accept it. Never accepts any other path.
pub(crate) fn resolve_node_binary(
    binary: Option<OsString>,
    target_directory: Option<OsString>,
) -> Result<PathBuf, NodeBinaryError> {
    let binary = binary.ok_or(NodeBinaryError::Unset(NODE_BINARY_VARIABLE))?;
    let target_directory =
        target_directory.ok_or(NodeBinaryError::Unset(TARGET_DIRECTORY_VARIABLE))?;
    let target = Path::new(&target_directory)
        .canonicalize()
        .map_err(|_| NodeBinaryError::Missing(PathBuf::from(&target_directory)))?;
    let binary = Path::new(&binary)
        .canonicalize()
        .map_err(|_| NodeBinaryError::Missing(PathBuf::from(&binary)))?;
    let expected = PREBUILT_NODE_COMPONENTS
        .iter()
        .fold(target, |path, name| path.join(name));
    if binary != expected {
        return Err(NodeBinaryError::NotThePrebuiltPath { binary, expected });
    }
    if !binary.is_file() {
        return Err(NodeBinaryError::NotAFile(binary));
    }
    Ok(binary)
}
