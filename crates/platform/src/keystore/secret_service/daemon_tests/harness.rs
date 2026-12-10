// SPDX-License-Identifier: AGPL-3.0-only
//! What the daemon tests stand on: a real `dbus-daemon` and `gnome-keyring-daemon`
//! in the per-test session of `tools/dev/secret-service/session.sh`.
//!
//! Planting, locking and reading back go through `tools/dev/secret-service/control.py`,
//! so the oracle shares no code with the adapter and the test code holds no bus
//! call site. A test outside that session panics: it must never skip and it must
//! never touch the real keyring of a developer.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use tempfile::TempDir;

/// Set by `session.sh`; its absence means a run outside the session.
const SESSION_MARKER: &str = "PIGEON_SECRET_SERVICE_SESSION";
/// Set for a re-run of the same test inside a child with another environment.
const CHILD_MARKER: &str = "PIGEON_SECRET_SERVICE_CHILD";

/// Where the test module sits, for `--exact`.
const MODULE: &str = "keystore::secret_service::daemon_tests::";

/// Panics outside the session of the recipe (never a skip).
pub(super) fn require_the_session() {
    assert!(
        std::env::var_os(SESSION_MARKER).is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
}

/// True in a child started by [`run_in_child`].
pub(super) fn in_child() -> bool {
    std::env::var_os(CHILD_MARKER).is_some()
}

/// Runs `test` again in a child process with its environment changed: the adapter
/// reads the process environment and the variables of this process stay as they are.
pub(super) fn run_in_child(test: &str, set: &[(&str, &OsStr)], removed: &[&str]) -> Output {
    let mut command =
        pigeon_test_support::files::command(std::env::current_exe().expect("the test binary"));
    command
        .args([
            "--exact",
            &format!("{MODULE}{test}"),
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_MARKER, "1");
    for (name, value) in set {
        command.env(name, value);
    }
    for name in removed {
        command.env_remove(name);
    }
    command.output().expect("the child can be started")
}

/// Asserts that a child test passed, and shows its output when it did not.
pub(super) fn assert_child_passed(output: &Output) {
    assert!(
        output.status.success(),
        "child: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The control script, from this crate's manifest directory.
fn control_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev/secret-service/control.py")
}

/// Runs the control script against the bus at `address` (`None`: the session bus).
/// Its stderr reaches the stderr of the test on success too, so the lines of its
/// first-call race repeats (ADR 0008 section 2.7 Create) reach the log of a run.
fn run_control(address: Option<&str>, arguments: &[&str]) -> String {
    let mut command = pigeon_test_support::files::command("python3");
    command.arg("-I").arg(control_script()).args(arguments);
    if let Some(address) = address {
        command.env("DBUS_SESSION_BUS_ADDRESS", address);
    }
    let output = command.output().expect("python3 can be started");
    assert!(
        output.status.success(),
        "control {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).expect("the control script prints text")
}

/// The control commands of one bus.
#[derive(Clone, Copy)]
pub(super) struct Control<'a> {
    address: Option<&'a str>,
}

/// The control commands of the session bus.
pub(super) const SESSION: Control<'static> = Control { address: None };

impl<'a> Control<'a> {
    /// The control commands of the bus at `address`.
    pub(super) const fn on(address: &'a str) -> Self {
        Self {
            address: Some(address),
        }
    }

    fn run(self, arguments: &[&str]) -> String {
        run_control(self.address, arguments)
    }

    /// Starts `gnome-keyring-daemon` and creates or unlocks the login collection,
    /// which becomes the default.
    pub(super) fn start_keyring(self) {
        self.run(&["start-keyring"]);
    }

    /// Starts `gnome-keyring-daemon` with no login collection: no default.
    pub(super) fn start_keyring_without_login(self) {
        self.run(&["start-keyring", "--no-login"]);
    }

    /// Starts `gnome-keyring-daemon` on the storage under `directory`, with its own
    /// login collection, as another provider of the same bus name would have.
    pub(super) fn start_keyring_storing_in(self, directory: &Path) {
        let directory = directory.to_str().expect("a UTF-8 temporary path");
        self.run(&["start-keyring", "--data-home", directory]);
    }

    /// Stops every `gnome-keyring-daemon` and waits until they are gone.
    pub(super) fn stop_keyring(self) {
        self.run(&["stop-keyring"]);
    }

    /// Locks the login collection.
    pub(super) fn lock_login(self) {
        self.run(&["lock"]);
    }

    /// Plants an item with `replace = false`, past the adapter, and returns its path.
    pub(super) fn plant(self, collection: &str, account: &str, value: &[u8]) -> String {
        let hex = hex_of(value);
        self.run(&["plant", collection, account, &hex])
            .trim()
            .to_owned()
    }

    /// The items of account `account` in the whole store: (unlocked, locked).
    pub(super) fn matches(self, account: &str) -> (Vec<String>, Vec<String>) {
        unlocked_and_locked(&self.run(&["search", account]))
    }

    /// The store marks in the whole store: (unlocked, locked).
    pub(super) fn marks(self) -> (Vec<String>, Vec<String>) {
        unlocked_and_locked(&self.run(&["marks"]))
    }

    /// Plants a store mark of tag `tag` with an empty secret, past the adapter, and
    /// returns its path.
    pub(super) fn plant_mark(self, collection: &str, tag: &str) -> String {
        self.run(&["plant-mark", collection, tag]).trim().to_owned()
    }

    /// How many items of this application the whole store holds.
    pub(super) fn item_count(self) -> usize {
        self.run(&["count"])
            .trim()
            .parse()
            .expect("the control script prints a count")
    }

    /// The stored value of the unlocked item at `path`, read past the adapter.
    pub(super) fn read_value(self, path: &str) -> Vec<u8> {
        bytes_of_hex(self.run(&["read", path]).trim())
    }

    /// The label and the sorted attributes of the item at `path`.
    pub(super) fn describe(self, path: &str) -> Vec<String> {
        self.run(&["describe", path])
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// The `unlocked <path>` and `locked <path>` lines of a search: (unlocked, locked).
fn unlocked_and_locked(listed: &str) -> (Vec<String>, Vec<String>) {
    let select = |prefix: &str| -> Vec<String> {
        listed
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .map(str::to_owned)
            .collect()
    };
    (select("unlocked "), select("locked "))
}

/// `bytes` in lowercase hex.
pub(super) fn hex_of(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("a write to a string does not fail");
    }
    hex
}

fn bytes_of_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
        .collect()
}

/// A second `dbus-daemon` with no service directory.
pub(super) struct PrivateBus {
    child: Child,
    address: String,
    _directory: TempDir,
}

impl PrivateBus {
    /// A bus on the socket file `<directory>/bus`.
    pub(super) fn at_path(directory: TempDir) -> Self {
        let listen = format!("unix:path={}", directory.path().join("bus").display());
        Self::listening(&listen, directory)
    }

    /// A bus on a name of the abstract namespace.
    pub(super) fn abstract_name(name: &str) -> Self {
        let directory = tempfile::tempdir().expect("a temporary directory");
        Self::listening(&format!("unix:abstract={name}"), directory)
    }

    fn listening(listen: &str, directory: TempDir) -> Self {
        let config = directory.path().join("bus.conf");
        pigeon_test_support::files::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>{listen}</listen>\
                 <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>"
            ),
        )
        .expect("the bus configuration");
        let mut child = pigeon_test_support::files::command("dbus-daemon")
            .arg("--nofork")
            .arg("--print-address=1")
            .arg(format!("--config-file={}", config.display()))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon is in the derived image");
        let stdout = child.stdout.take().expect("a piped stdout");
        let mut address = String::new();
        BufReader::new(stdout)
            .read_line(&mut address)
            .expect("the bus prints its address");
        assert!(!address.trim().is_empty(), "the bus did not start");
        Self {
            child,
            address: address.trim().to_owned(),
            _directory: directory,
        }
    }

    /// The address as the bus printed it.
    pub(super) fn address(&self) -> &str {
        &self.address
    }

    /// Stops the bus process until the guard drops.
    pub(super) fn stop(&self) -> Stopped {
        let process = i32::try_from(self.child.id()).expect("a process id");
        send_signal(process, Signal::STOP);
        wait_for_stopped_state(process);
        Stopped(vec![process])
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        // `kill` works on a stopped process too; a bus already gone is no failure here.
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// Stopped processes; they continue when the guard drops, also on a panic, so
/// the session ends cleanly.
pub(super) struct Stopped(Vec<i32>);

impl Drop for Stopped {
    fn drop(&mut self) {
        for process in &self.0 {
            send_signal(*process, Signal::CONT);
        }
    }
}

fn send_signal(process: i32, signal: Signal) {
    let pid = Pid::from_raw(process).expect("a process id is not zero");
    kill_process(pid, signal).expect("the process of this user takes the signal");
}

/// The processes whose name starts with `prefix`.
pub(super) fn processes_named(prefix: &str) -> Vec<i32> {
    fs::read_dir("/proc")
        .expect("/proc is readable")
        .filter_map(|entry| {
            let entry = entry.expect("a /proc entry");
            let process: i32 = entry.file_name().to_str()?.parse().ok()?;
            let name = fs::read_to_string(entry.path().join("comm")).ok()?;
            name.starts_with(prefix).then_some(process)
        })
        .collect()
}

fn state_of(process: i32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

fn wait_for_stopped_state(process: i32) {
    let started = Instant::now();
    while state_of(process) != Some('T') {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "process {process} did not stop"
        );
        std::thread::yield_now();
    }
}

/// Stops every `gnome-keyring-daemon` (`/proc/<pid>/comm` holds 15 bytes of the
/// name) and asserts that each is in state `T`. Every process: `pgrep -n` can pick
/// the wrong one and give a false pass. A zombie of an earlier
/// test is left out: the container has no init that reaps it, and it can never stop.
pub(super) fn stop_every_keyring_process() -> Stopped {
    let processes: Vec<i32> = processes_named("gnome-keyring-d")
        .into_iter()
        .filter(|process| state_of(*process) != Some('Z'))
        .collect();
    assert!(!processes.is_empty(), "no gnome-keyring process to stop");
    for process in &processes {
        send_signal(*process, Signal::STOP);
    }
    for process in &processes {
        wait_for_stopped_state(*process);
    }
    Stopped(processes)
}

/// The socket file of the listener that the derived image starts as another uid
/// before it drops to the caller (`tools/dev/wasm/Dockerfile`).
pub(super) const FOREIGN_SOCKET_PATH: &str = "/tmp/pigeon-foreign-uid/bus";
/// The abstract name of that listener.
pub(super) const FOREIGN_SOCKET_NAME: &str = "pigeon-foreign-uid-bus";
const FOREIGN_BYTE_COUNT: &str = "/tmp/pigeon-foreign-uid/bytes";

/// The bytes the listener of the other uid has received so far.
pub(super) fn foreign_bytes_seen() -> u64 {
    let text = fs::read_to_string(FOREIGN_BYTE_COUNT)
        .expect("the listener of the other uid runs in the derived image; this test never skips");
    text.trim().parse().expect("a byte count")
}

/// Waits until the listener of the other uid has seen `expected` bytes in total.
pub(super) fn wait_for_foreign_bytes(expected: u64) {
    let started = Instant::now();
    while foreign_bytes_seen() < expected {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the listener of the other uid did not count the control byte"
        );
        std::thread::yield_now();
    }
}
