// SPDX-License-Identifier: AGPL-3.0-only
//! The real `pigeon-node` binary as a child process, for the tests that put the
//! `sdk` on the real wire. The `sdk` cannot depend on the node crate (ADR 0004:
//! `sdk` and `node` never see each other), so the tests run the binary, the way
//! an operator does, and talk to it over TCP on the loopback address.
//!
//! The binary is built before the run, by a separate build the recipes make, and
//! its path is read from `PIGEON_NODE_BIN`: a test never starts a build.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    ffi::OsString,
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{OnceLock, mpsc},
    time::Duration,
};

use pigeon_platform::clock::{Clock as _, SystemClock};

/// How long to wait for a node to say where it listens.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Variable that names the prebuilt `pigeon-node` the tests run. The recipes
/// (`just node-prebuild`, `just card-test`, `tools/dev/mutants-hand.sh`) build the
/// binary first and export its path; a test never builds it.
const NODE_BINARY_VARIABLE: &str = "PIGEON_NODE_BIN";

/// The target directory the prebuilt binary lies in (the name cargo uses).
const TARGET_DIRECTORY_VARIABLE: &str = "CARGO_TARGET_DIR";

/// Where `just node-prebuild` puts the node, below the target directory. It is the
/// only path the tests accept: `<target>/debug/pigeon-node` is linked by the test
/// build with the `test-support` features unified, so it is not the product node.
const PREBUILT_NODE_COMPONENTS: [&str; 2] = ["prebuilt", "pigeon-node"];

/// Why a prebuilt `pigeon-node` cannot be used. A test run that cannot find
/// its node stops at once: there is no fallback to another binary or to a build.
#[derive(Debug, PartialEq, Eq)]
enum NodeBinaryError {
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
fn resolve_node_binary(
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

/// Path of the prebuilt `pigeon-node` (`PIGEON_NODE_BIN`). Panics, naming the
/// reason, when it is unset, missing or not `<CARGO_TARGET_DIR>/prebuilt/pigeon-node`.
fn node_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        resolve_node_binary(
            std::env::var_os(NODE_BINARY_VARIABLE),
            std::env::var_os(TARGET_DIRECTORY_VARIABLE),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    })
}

/// A `pigeon-node` child process with its own data directory. Killed when
/// dropped.
pub struct NodeProcess {
    child: Child,
    stdout: mpsc::Receiver<String>,
    stderr_lines: mpsc::Receiver<String>,
    _data: tempfile::TempDir,
}

fn pump(reader: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(reader).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    receiver
}

impl NodeProcess {
    /// Starts a node that takes new mailboxes (up to 16) on a loopback TCP
    /// port of its choosing.
    pub fn spawn() -> Self {
        Self::spawn_with(&["--allow-new-mailboxes", "--max-mailboxes", "16"])
    }

    /// Starts a node with `extra` flags on a loopback TCP port of its choosing.
    pub fn spawn_with(extra: &[&str]) -> Self {
        // The node refuses a data directory that others can reach, and
        // `tempdir()` makes `0777 & !umask`.
        let data = pigeon_platform::data_dir::private_tempdir().unwrap();
        let mut child = Command::new(node_binary())
            .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
            .args(extra)
            .arg("--data-dir")
            .arg(data.path())
            .env("NO_COLOR", "1")
            .env("RUST_LOG", "warn")
            // The node refuses to start with a TLS key log (PS-097).
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start pigeon-node");
        let stdout = pump(child.stdout.take().unwrap());
        let stderr_lines = pump(child.stderr.take().unwrap());
        Self {
            child,
            stdout,
            stderr_lines,
            _data: data,
        }
    }

    /// The loopback TCP address of the node, ending in `/p2p/<peer-id>`.
    pub fn address(&self) -> String {
        let deadline = SystemClock.now() + START_TIMEOUT;
        while let Ok(left) = deadline.duration_since(SystemClock.now()) {
            let Ok(line) = self.stdout.recv_timeout(left) else {
                break;
            };
            if let Some(address) = line.strip_prefix("LISTEN ")
                && address.contains("127.0.0.1")
                && address.contains("/tcp/")
            {
                return address.to_owned();
            }
        }
        panic!("the node did not report a loopback TCP address");
    }

    /// Everything the node has written to its error stream so far.
    pub fn error_output(&self) -> String {
        let mut text = String::new();
        while let Ok(line) = self.stderr_lines.try_recv() {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        NODE_BINARY_VARIABLE, NodeBinaryError, TARGET_DIRECTORY_VARIABLE, resolve_node_binary,
    };
    use std::{
        ffi::OsString,
        path::{Path, PathBuf},
    };

    // Files and folders come from `tempfile`: the clippy.toml of this crate bans
    // `std::fs::write` and `create_dir` outside the key-file store (PS-868). A
    // builder with no random part gives the exact names the recipe uses.
    fn text(path: &Path) -> OsString {
        path.as_os_str().to_owned()
    }

    fn named_dir_in(parent: &Path, name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(name)
            .rand_bytes(0)
            .tempdir_in(parent)
            .unwrap()
    }

    fn named_file_in(parent: &Path, name: &str) -> tempfile::NamedTempFile {
        tempfile::Builder::new()
            .prefix(name)
            .rand_bytes(0)
            .tempfile_in(parent)
            .unwrap()
    }

    /// A target directory with `prebuilt/pigeon-node` in it, as the recipe makes it.
    struct Layout {
        target: tempfile::TempDir,
        prebuilt: tempfile::TempDir,
        node: tempfile::NamedTempFile,
    }

    fn new_layout() -> Layout {
        let target = tempfile::tempdir().unwrap();
        let prebuilt = named_dir_in(target.path(), "prebuilt");
        let node = named_file_in(prebuilt.path(), "pigeon-node");
        Layout {
            target,
            prebuilt,
            node,
        }
    }

    fn resolve(binary: &Path, target: &Path) -> Result<PathBuf, NodeBinaryError> {
        resolve_node_binary(Some(text(binary)), Some(text(target)))
    }

    #[test]
    fn the_prebuilt_node_in_the_target_directory_is_accepted() {
        let layout = new_layout();
        let resolved = resolve(layout.node.path(), layout.target.path()).unwrap();
        assert_eq!(resolved, layout.node.path().canonicalize().unwrap());
    }

    #[test]
    fn an_unset_binary_variable_is_refused_by_name() {
        let layout = new_layout();
        assert_eq!(
            resolve_node_binary(None, Some(text(layout.target.path()))),
            Err(NodeBinaryError::Unset(NODE_BINARY_VARIABLE))
        );
    }

    #[test]
    fn an_unset_target_directory_is_refused_by_name() {
        let layout = new_layout();
        assert_eq!(
            resolve_node_binary(Some(text(layout.node.path())), None),
            Err(NodeBinaryError::Unset(TARGET_DIRECTORY_VARIABLE))
        );
    }

    #[test]
    fn a_missing_file_is_refused() {
        let target = tempfile::tempdir().unwrap();
        let binary = target.path().join("prebuilt").join("pigeon-node");
        assert!(matches!(
            resolve(&binary, target.path()),
            Err(NodeBinaryError::Missing(_))
        ));
    }

    #[test]
    fn a_cargo_output_binary_under_the_target_directory_is_refused() {
        let layout = new_layout();
        let debug = named_dir_in(layout.target.path(), "debug");
        let linked_by_the_test_build = named_file_in(debug.path(), "pigeon-node");
        assert!(matches!(
            resolve(linked_by_the_test_build.path(), layout.target.path()),
            Err(NodeBinaryError::NotThePrebuiltPath { .. })
        ));
    }

    #[test]
    fn another_file_of_the_prebuilt_directory_is_refused() {
        let layout = new_layout();
        let other = named_file_in(layout.prebuilt.path(), "other-node");
        assert!(matches!(
            resolve(other.path(), layout.target.path()),
            Err(NodeBinaryError::NotThePrebuiltPath { .. })
        ));
    }

    #[test]
    fn a_binary_outside_the_target_directory_is_refused() {
        let layout = new_layout();
        let elsewhere = new_layout();
        assert!(matches!(
            resolve(elsewhere.node.path(), layout.target.path()),
            Err(NodeBinaryError::NotThePrebuiltPath { .. })
        ));
    }

    #[test]
    fn a_path_that_climbs_out_of_the_target_directory_is_refused() {
        let outer = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir_in(outer.path()).unwrap();
        let sibling_prebuilt = named_dir_in(outer.path(), "prebuilt");
        let outside = named_file_in(sibling_prebuilt.path(), "pigeon-node");
        let climbing = target
            .path()
            .join("..")
            .join("prebuilt")
            .join(outside.path().file_name().unwrap());
        assert!(matches!(
            resolve(&climbing, target.path()),
            Err(NodeBinaryError::NotThePrebuiltPath { .. })
        ));
    }

    #[test]
    fn a_directory_in_place_of_the_binary_is_refused() {
        let target = tempfile::tempdir().unwrap();
        let prebuilt = named_dir_in(target.path(), "prebuilt");
        let directory = named_dir_in(prebuilt.path(), "pigeon-node");
        assert!(matches!(
            resolve(directory.path(), target.path()),
            Err(NodeBinaryError::NotAFile(_))
        ));
    }

    #[test]
    fn a_sibling_whose_name_starts_like_the_target_directory_is_refused() {
        let outer = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir_in(outer.path()).unwrap();
        let target_name = target.path().file_name().unwrap().to_str().unwrap();
        let sibling = tempfile::Builder::new()
            .prefix(target_name)
            .tempdir_in(outer.path())
            .unwrap();
        let prebuilt = named_dir_in(sibling.path(), "prebuilt");
        let binary = named_file_in(prebuilt.path(), "pigeon-node");
        assert!(matches!(
            resolve(binary.path(), target.path()),
            Err(NodeBinaryError::NotThePrebuiltPath { .. })
        ));
    }
}
