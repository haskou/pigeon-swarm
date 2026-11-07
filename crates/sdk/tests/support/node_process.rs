// SPDX-License-Identifier: AGPL-3.0-only
//! The real `pigeon-node` binary as a child process, for the tests that put the
//! `sdk` on the real wire. The `sdk` cannot depend on the node crate (ADR 0004:
//! `sdk` and `node` never see each other), so the tests run the binary, the way
//! an operator does, and talk to it over TCP on the loopback address.
//!
//! The binary is built on demand with the cargo that runs the tests, so a run of
//! `cargo test -p pigeon-sdk` alone finds it too.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{OnceLock, mpsc},
    time::Duration,
};

use pigeon_platform::clock::{Clock as _, SystemClock};

/// How long to wait for a node to say where it listens.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Path of `pigeon-node` next to the test binaries, built first if needed.
fn node_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let test_binary = std::env::current_exe().unwrap();
        // <target>/<profile>/deps/<test binary> -> <target>/<profile>
        let profile_dir = test_binary.parent().and_then(Path::parent).unwrap();
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.args(["build", "--locked", "-p", "pigeon-node"]);
        if profile_dir
            .file_name()
            .is_some_and(|name| name == "release")
        {
            build.arg("--release");
        }
        let status = build
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .expect("cannot run cargo to build pigeon-node");
        assert!(status.success(), "cargo build -p pigeon-node failed");
        let binary = profile_dir.join("pigeon-node");
        assert!(binary.exists(), "no pigeon-node at {}", binary.display());
        binary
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
        let data = tempfile::tempdir().unwrap();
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
