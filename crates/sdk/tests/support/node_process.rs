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
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, OnceLock, mpsc},
    time::Duration,
};

use pigeon_platform::clock::{Clock as _, SystemClock};

// The resolution of the binary path has its own file: its tests run once, in
// `tests/node_binary_path.rs`, and not in every test binary that starts a node.
#[path = "node_binary_path.rs"]
mod binary_path;
use binary_path::{NODE_BINARY_VARIABLE, TARGET_DIRECTORY_VARIABLE, resolve_node_binary};

/// How long to wait for a node to say where it listens.
const START_TIMEOUT: Duration = Duration::from_secs(30);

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
    /// Every line of both streams, kept for the scans that read the logs.
    log: Arc<Mutex<Vec<u8>>>,
    data: tempfile::TempDir,
}

fn pump(
    reader: impl std::io::Read + Send + 'static,
    log: Arc<Mutex<Vec<u8>>>,
) -> mpsc::Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(reader).lines().map_while(Result::ok) {
            {
                let mut kept = log.lock().unwrap();
                kept.extend_from_slice(line.as_bytes());
                kept.push(b'\n');
            }
            // The receiver may be gone: the log keeps the line all the same.
            let _ = sender.send(line);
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
        let log = Arc::new(Mutex::new(Vec::new()));
        let stdout = pump(child.stdout.take().unwrap(), Arc::clone(&log));
        let stderr_lines = pump(child.stderr.take().unwrap(), Arc::clone(&log));
        Self {
            child,
            stdout,
            stderr_lines,
            log,
            data,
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

    /// The data directory of the node: its databases are files in it.
    pub fn data_dir(&self) -> &Path {
        self.data.path()
    }

    /// Everything the node has written to both streams so far, as bytes.
    pub fn log_bytes(&self) -> Vec<u8> {
        self.log.lock().unwrap().clone()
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
