// SPDX-License-Identifier: AGPL-3.0-only
//! Opening a profile raises the
//! stored Argon2id memory cost on the product path (ADR 0002 section 2.5).
//!
//! An integration test is built against the product variant of `pigeon-sdk`
//! (no `cfg(test)` in the library), so `Profile::open_or_create_in` with
//! `ProfileEnvironment::with_unlock_budget` runs here with the real memory reading and the real suspend-counting clock,
//! exactly as a client does. The unit tests of the crate cannot reach that
//! wiring: their `Environment::for_open` reads unknown memory on purpose, so a
//! product probe that always answered "unknown" survived the whole suite.
//!
//! Everything is real: the profile is created and opened through the public
//! API, Argon2id runs at its production cost, and the wrap is read back from
//! the key file on disk. No crypto is replaced by a double.
//!
//! A profile is created at the floor of 256 MiB (ADR 0002 section 2.1), and the
//! header reader refuses anything below it (section 2.3, `MemoryBelowFloor`),
//! so there is no stored value under the floor to plant: the raise that this
//! test proves goes from the floor to a larger 64 MiB step.
//!
//! # The unlock time budget
//!
//! The raise of section 2.5 step 3 keeps the unlock within a time budget: the
//! measured derivation at the floor, scaled to the first step, must fit it. At
//! the default of 1000 ms a host that derives 256 MiB in more than 800 ms is
//! never raised, which is the policy working, not a fault. So the test opens at
//! the largest budget the validated configuration accepts (3000 ms, a limit of
//! 2400 ms for the derivation at the floor), reads back the very time that the
//! unlock handed to the raise policy (`pigeon_crypto::kdf_timing`), and gives
//! every open one verdict on its own measurement:
//!
//! - raised: the stored cost is above the floor;
//! - no measurement: the unlock timed nothing, so it read no memory, which is
//!   the product fault of an unlock path that reads no memory;
//! - not raised: the derivation fitted the budget and the cost stayed at the
//!   floor, which is the product fault of this test;
//! - host too slow: the derivation did not fit the budget, so no raise was
//!   allowed; the host is the reason.
//!
//! Over several opens the first of this list that any open shows wins, and every
//! verdict but "raised" fails the test with its own message.
//!
//! # One process per open
//!
//! ADR 0002 section 2.5 step 1 allows at most one raise attempt per process
//! start, and the product keeps that attempt in the process (one gate for every
//! environment), so a test that opens the profile again in its own process would
//! be judged by an attempt it had already spent. Every open of the loop below
//! therefore runs in a fresh child process: this test binary, started again with
//! `--exact` on the main test and the database path in the environment (the
//! pattern of `os_keychain_profile_daemon.rs`). The child opens the profile once
//! and prints one marker line; when that open raised, it opens a second time in
//! the same process, and the parent proves that this second open measured nothing
//! and left the stored cost as it was (at most one attempt per process start).
//! A child that fails, prints no marker or prints two is a failure of this
//! harness and panics with the child's stderr: it is never a verdict and never a
//! pass. The marker holds a process id, times and memory costs, never a password.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_sdk::new_device_draft::ProfileEnvironment;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use pigeon_crypto::kdf_timing;
use pigeon_platform::memory::{MemInfo, MemoryProbe, SystemMemoryProbe};
use pigeon_sdk::{Profile, UnlockBudget};

const PASSWORD: &[u8] = b"sdk raise on open test password";
/// A canonical provisioning seed: 64 characters of `[0-9a-z]` (spec section 3.2).
const SEED: &[u8] = pigeon_crypto::mothers::provisioning_a();

const KIB_PER_MIB: u32 = 1024;
/// The memory cost a new profile is written with: 256 MiB (ADR 0002 section 2.1).
const FLOOR_KIB: u32 = 256 * KIB_PER_MIB;
/// The raise moves in steps of 64 MiB (ADR 0002 section 2.3).
const STEP_KIB: u32 = 64 * KIB_PER_MIB;
/// The first step above the floor: 320 MiB.
const FIRST_STEP_KIB: u32 = FLOOR_KIB + STEP_KIB;
/// The reader's cap: 1 GiB (ADR 0002 section 2.3).
const CAP_KIB: u32 = 1024 * KIB_PER_MIB;

const BYTES_PER_MIB: u64 = 1024 * 1024;
/// A raised `m` never passes total RAM divided by 8 (ADR 0002 section 2.5 step 3).
const TOTAL_RAM_DIVISOR: u64 = 8;
/// Free RAM needed beyond twice the raised matrix: 1 GiB (ADR 0002 section 2.5 step 3).
const FREE_RAM_HEADROOM_BYTES: u64 = 1024 * BYTES_PER_MIB;

/// Opens that may raise before the test gives up. The raise is one attempt per
/// process start (ADR 0002 section 2.5 step 1) and every open runs in its own
/// child process, so each open has an attempt of its own; the time budget of
/// step 3 reads the clock around the Argon2 call, so a machine that is busy for
/// one derivation can still raise at the next.
const OPENS_BEFORE_GIVING_UP: usize = 3;

/// The bytes of the key file that sit before `m`: the key file version (1),
/// then the wrapped root key up to its KDF header (version, mode, kind, flags:
/// 4), then `alg` and `version` of the header (2). The layout is in
/// `local_protection/format.rs` of `pigeon-crypto`.
const MEMORY_OFFSET: usize = 1 + 4 + 2;
/// The mode byte of a password-only wrap, at offset 2 of the key file.
const MODE_PASSWORD_ONLY: u8 = 0x03;
/// `alg` 1 (Argon2id over the NFKC password) and `version` 0x13 of the KDF
/// header (ADR 0002 section 2.3), at offsets 5 and 6 of the key file.
const KDF_ALGORITHM: u8 = 1;
const ARGON2_VERSION: u8 = 0x13;

/// The key file beside the profile database at `database_path`.
fn key_file_of(database_path: &Path) -> PathBuf {
    let mut key_file_name = database_path.file_name().unwrap().to_owned();
    key_file_name.push(".rootkey");
    database_path.with_file_name(key_file_name)
}

/// The Argon2id memory cost, in KiB, that the key file of the profile at
/// `database_path` stores in its KDF header.
fn stored_memory_kib(database_path: &Path) -> u32 {
    let bytes = std::fs::read(key_file_of(database_path)).unwrap();
    assert_eq!(bytes[2], MODE_PASSWORD_ONLY, "not a password-only wrap");
    assert_eq!(bytes[5], KDF_ALGORITHM, "not an Argon2id header");
    assert_eq!(bytes[6], ARGON2_VERSION, "not Argon2 version 0x13");
    let memory: [u8; 4] = bytes[MEMORY_OFFSET..MEMORY_OFFSET + 4].try_into().unwrap();
    u32::from_le_bytes(memory)
}

/// Fails, with the reason, when this machine could never let an unlock take the
/// first step above the floor, so a host that is too small shows up as such and
/// not as a broken raise. The reading is the real one of the product.
fn assert_the_machine_allows_a_raise() {
    let first_step_bytes = u64::from(FIRST_STEP_KIB) * 1024;
    let reading = SystemMemoryProbe
        .read()
        .expect("this target reports no memory, so no raise is ever tried: run on Linux");
    assert!(
        reading.total / TOTAL_RAM_DIVISOR >= first_step_bytes,
        "host too small to raise: total RAM {} MiB / 8 is below the first step of {} MiB",
        reading.total / BYTES_PER_MIB,
        first_step_bytes / BYTES_PER_MIB,
    );
    assert!(
        reading.available >= 2 * first_step_bytes + FREE_RAM_HEADROOM_BYTES,
        "host too busy to raise: {} MiB available, the first step needs {} MiB",
        reading.available / BYTES_PER_MIB,
        (2 * first_step_bytes + FREE_RAM_HEADROOM_BYTES) / BYTES_PER_MIB,
    );
}

/// What one open of the profile showed.
#[derive(Clone, Copy, Debug)]
struct Open {
    /// The memory cost the key file stores after the open.
    stored_kib: u32,
    /// The derivation time the unlock handed to the raise policy, or `None`
    /// when it handed none.
    elapsed: Option<Duration>,
    /// A memory reading taken right after the open.
    reading: Option<MemInfo>,
}

/// The verdict on one open, or on all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// The stored cost is above the floor.
    Raised,
    /// The unlock timed no derivation: it read no memory.
    NoMeasurement,
    /// The derivation fitted the budget and the cost stayed at the floor.
    NotRaised,
    /// The derivation did not fit the budget, so no raise was allowed.
    HostTooSlow,
}

/// ADR 0002 section 2.5 step 3, in the integer nanoseconds of `plan_upgrade`:
/// `last * first step / floor <= budget`.
fn derivation_fits_the_budget(elapsed: Duration, budget: Duration) -> bool {
    elapsed.as_nanos() * u128::from(FIRST_STEP_KIB) <= budget.as_nanos() * u128::from(FLOOR_KIB)
}

/// The longest derivation at the floor that still lets the first step fit
/// `budget`, in whole milliseconds, for the failure messages.
fn limit_millis(budget: Duration) -> u128 {
    budget.as_nanos() * u128::from(FLOOR_KIB) / u128::from(FIRST_STEP_KIB) / 1_000_000
}

/// The verdict on one open, from that open's own measurement and nothing else.
/// A stored cost at the floor is never "raised", whatever was measured.
fn verdict_of(open: &Open, budget: Duration) -> Verdict {
    if open.stored_kib > FLOOR_KIB {
        return Verdict::Raised;
    }
    match open.elapsed {
        None => Verdict::NoMeasurement,
        Some(elapsed) if derivation_fits_the_budget(elapsed, budget) => Verdict::NotRaised,
        Some(_) => Verdict::HostTooSlow,
    }
}

/// The verdict on all the opens: raised wins; then a missing measurement in any
/// open; then a fitting derivation that was not raised in any open; the host is
/// too slow only when every open was.
fn verdict_of_all(opens: &[Open], budget: Duration) -> Verdict {
    let verdicts: Vec<Verdict> = opens.iter().map(|open| verdict_of(open, budget)).collect();
    [Verdict::Raised, Verdict::NoMeasurement, Verdict::NotRaised]
        .into_iter()
        .find(|verdict| verdicts.contains(verdict))
        .unwrap_or(Verdict::HostTooSlow)
}

/// The measured derivation times of `opens`, in milliseconds, for a message.
fn measured_millis(opens: &[Open]) -> String {
    opens
        .iter()
        .map(|open| {
            open.elapsed
                .map_or("none".to_owned(), |e| e.as_millis().to_string())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// A memory reading as text, for a message.
fn reading_text(reading: Option<MemInfo>) -> String {
    reading.map_or("unreadable".to_owned(), |reading| {
        format!(
            "{} MiB available of {} MiB",
            reading.available / BYTES_PER_MIB,
            reading.total / BYTES_PER_MIB
        )
    })
}

/// The failure text of `opens` at `budget`, or `None` when one open raised. No
/// text holds more than times, sizes and the verdict: no password, salt or key.
fn failure_message(opens: &[Open], budget: Duration) -> Option<String> {
    let measured = measured_millis(opens);
    let limit = limit_millis(budget);
    let budget_millis = budget.as_millis();
    match verdict_of_all(opens, budget) {
        Verdict::Raised => None,
        Verdict::NoMeasurement => Some(format!(
            "{OPENS_BEFORE_GIVING_UP} opens left the stored memory cost at the floor and an open \
             timed no derivation (measured ms: {measured}): the unlock path read no memory, so \
             no raise is ever tried (ADR 0002 section 2.5)"
        )),
        Verdict::NotRaised => Some(format!(
            "{OPENS_BEFORE_GIVING_UP} opens left the stored memory cost at the floor: the \
             product open does not raise it (ADR 0002 section 2.5); the derivation took \
             {measured} ms against a limit of {limit} ms for a budget of {budget_millis} ms; \
             memory after the last open: {}",
            reading_text(opens.last().and_then(|open| open.reading))
        )),
        Verdict::HostTooSlow => Some(format!(
            "host too slow for the unlock time budget: the 256 MiB derivation took {measured} ms, \
             above the {limit} ms that a budget of {budget_millis} ms allows for the first 64 MiB \
             step (ADR 0002 section 2.5 step 3); no raise was allowed, which is the policy and \
             not a fault of the product"
        )),
    }
}

/// Fails with the message of [`failure_message`] unless an open raised.
fn assert_raised(opens: &[Open], budget: Duration) {
    if let Some(message) = failure_message(opens, budget) {
        panic!("{message}");
    }
}

// ---- one process per open ------------------------------------------------------

/// The environment variable that makes this binary run as the child of one open:
/// the path of the database it opens. The only thing the parent passes down.
const CHILD_DATABASE: &str = "PIGEON_RAISE_ON_OPEN_CHILD_DATABASE";
/// The function name of the main test, which the child runs again with `--exact`.
/// A renamed test leaves the child running no test, which `marker_of` refuses.
const MAIN_TEST_FUNCTION: &str =
    "opening_a_profile_on_the_product_path_raises_the_stored_argon2id_memory_cost";

/// The name that `--exact` takes for the main test. It is derived, not typed: the
/// module path without its first segment (the crate name of this binary) joined
/// with the function name, so it is `name` in a binary of its own and
/// `module::name` when a merge makes this file a module.
fn main_test_name() -> String {
    match module_path!().split_once("::") {
        Some((_crate_name, module)) => format!("{module}::{MAIN_TEST_FUNCTION}"),
        None => MAIN_TEST_FUNCTION.to_owned(),
    }
}
/// The first word of the one line a child prints.
const MARKER_WORD: &str = "raise-on-open-marker";

/// What an open in a child showed: the derivation time that the unlock handed to
/// the raise policy and the memory cost stored afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChildOpen {
    elapsed: Option<Duration>,
    stored_kib: u32,
}

/// The one line a child prints: its process id, its first open and, when the
/// first open raised, its second open in the same process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Marker {
    process_id: u32,
    first: ChildOpen,
    second: Option<ChildOpen>,
}

impl ChildOpen {
    /// `<elapsed nanoseconds or none>,<stored KiB>`.
    fn text(self) -> String {
        let elapsed = self
            .elapsed
            .map_or("none".to_owned(), |elapsed| elapsed.as_nanos().to_string());
        format!("{elapsed},{}", self.stored_kib)
    }

    fn parse(text: &str) -> Option<Self> {
        let (elapsed, stored_kib) = text.split_once(',')?;
        let elapsed = match elapsed {
            "none" => None,
            nanos => Some(Duration::from_nanos(nanos.parse().ok()?)),
        };
        Some(Self {
            elapsed,
            stored_kib: stored_kib.parse().ok()?,
        })
    }
}

impl Marker {
    fn line(&self) -> String {
        let second = self.second.map_or("skipped".to_owned(), ChildOpen::text);
        format!(
            "{MARKER_WORD} pid={} first={} second={second}",
            self.process_id,
            self.first.text()
        )
    }

    /// The marker in `line`, or `None` when it is not a well-formed one.
    fn parse(line: &str) -> Option<Self> {
        let mut words = line.split_whitespace();
        if words.next()? != MARKER_WORD {
            return None;
        }
        let process_id = words.next()?.strip_prefix("pid=")?.parse().ok()?;
        let first = ChildOpen::parse(words.next()?.strip_prefix("first=")?)?;
        let second = match words.next()?.strip_prefix("second=")? {
            "skipped" => None,
            text => Some(ChildOpen::parse(text)?),
        };
        words.next().is_none().then_some(Self {
            process_id,
            first,
            second,
        })
    }
}

/// The marker of a child's standard output, or the reason there is none: no line
/// of the marker, or more than one. With `--nocapture` the test harness prints
/// `test <name> ... ` without a line break before the output of the test, so the
/// marker is taken from its first word to the end of the line.
fn marker_of(stdout: &str) -> Result<Marker, String> {
    let lines: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.find(MARKER_WORD).map(|start| &line[start..]))
        .collect();
    match lines.as_slice() {
        [line] => Marker::parse(line).ok_or_else(|| "the marker line is malformed".to_owned()),
        [] => Err("the child printed no marker line".to_owned()),
        more => Err(format!("the child printed {} marker lines", more.len())),
    }
}

/// One open of the profile in this process, as the product does it.
fn open_in_this_process(database_path: &Path, budget: UnlockBudget) -> ChildOpen {
    kdf_timing::reset();
    drop(
        Profile::open_or_create_in(
            database_path,
            PASSWORD,
            SEED,
            &ProfileEnvironment::for_open().with_unlock_budget(budget),
        )
        .unwrap(),
    );
    ChildOpen {
        elapsed: kdf_timing::take_unlock_elapsed(),
        stored_kib: stored_memory_kib(database_path),
    }
}

/// The child: opens the profile that the parent made, prints one marker line and
/// returns. It never creates a profile, so a wrong path is a failure and not an
/// open of an empty profile. When its first open raised, it opens a second time
/// in this same process, the open that the parent judges.
fn run_as_the_child(database_path: &Path) {
    assert!(
        database_path.exists() && key_file_of(database_path).exists(),
        "child mode never creates a profile: there is none at the given path"
    );
    let budget = UnlockBudget::new(UnlockBudget::MAX).unwrap();
    let before_kib = stored_memory_kib(database_path);
    let first = open_in_this_process(database_path, budget);
    let second =
        (first.stored_kib > before_kib).then(|| open_in_this_process(database_path, budget));
    let marker = Marker {
        process_id: std::process::id(),
        first,
        second,
    };
    println!("{}", marker.line());
}

/// Runs one open in a fresh child process of this binary and returns its marker.
/// A child that fails or leaves no single marker is an infrastructure failure
/// and panics with its stderr: it is not a verdict and never a pass.
fn open_in_a_child(database_path: &Path) -> Marker {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &main_test_name(),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_DATABASE, database_path)
        .output()
        .expect("the test binary can be started");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "infrastructure failure: the child of an open exited with {}: {stderr}",
        output.status
    );
    marker_of(&String::from_utf8_lossy(&output.stdout))
        .unwrap_or_else(|reason| panic!("infrastructure failure: {reason}: {stderr}"))
}

/// ADR 0002 section 2.5 step 1, at most one raise attempt per process start: a
/// child whose first open raised (the stored cost rose above `before_kib`) made
/// a second open in the same process, which must have handed the raise policy no
/// measurement and left the stored cost where the first one put it. A child that
/// raised and shows no second open is an infrastructure failure.
fn assert_the_second_open_did_not_raise(before_kib: u32, marker: &Marker) {
    if marker.first.stored_kib <= before_kib {
        return;
    }
    let second = marker
        .second
        .expect("infrastructure failure: the child raised but its marker has no second open");
    assert!(
        second.elapsed.is_none() && second.stored_kib == marker.first.stored_kib,
        "a second open in the process that raised ran another attempt (measured {:?}, stored {} \
         KiB after {} KiB): at most one raise attempt per process start (ADR 0002 section 2.5 \
         step 1)",
        second.elapsed,
        second.stored_kib,
        marker.first.stored_kib,
    );
}

/// ADR 0002 section 2.5: the product `open` stores a
/// raised wrap, so the next start unlocks with the larger cost. Every open runs
/// in its own process (see the module documentation); the parent never opens the
/// profile again after it made it.
#[test]
fn opening_a_profile_on_the_product_path_raises_the_stored_argon2id_memory_cost() {
    if let Some(database_path) = std::env::var_os(CHILD_DATABASE) {
        run_as_the_child(Path::new(&database_path));
        return;
    }
    // The raise needs the memory reading of the machine, and only the Linux
    // probe gives one (`pigeon_platform::memory`): where the reading is
    // unknown the product never tries a raise (ADR 0002 section 2.5), so
    // there is no raise to prove. On Linux a missing reading still fails, in
    // `assert_the_machine_allows_a_raise`.
    if std::env::consts::OS != "linux" && SystemMemoryProbe.read().is_none() {
        eprintln!(
            "note: this target reports no memory, so no raise is ever tried here; run this test through ./dev"
        );
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let database_path = directory.path().join("profile.db");
    let budget = UnlockBudget::new(UnlockBudget::MAX).unwrap();
    assert_the_machine_allows_a_raise();

    drop(
        Profile::open_or_create_in(
            &database_path,
            PASSWORD,
            SEED,
            &ProfileEnvironment::for_open().with_unlock_budget(budget),
        )
        .unwrap(),
    );
    assert_eq!(
        stored_memory_kib(&database_path),
        FLOOR_KIB,
        "a new profile is written at the floor"
    );

    let mut process_ids = vec![std::process::id()];
    let mut opens = Vec::new();
    for _ in 0..OPENS_BEFORE_GIVING_UP {
        let before_kib = stored_memory_kib(&database_path);
        let marker = open_in_a_child(&database_path);
        assert_a_new_process(&mut process_ids, &marker);
        assert_the_second_open_did_not_raise(before_kib, &marker);
        let open = Open {
            stored_kib: stored_memory_kib(&database_path),
            elapsed: marker.first.elapsed,
            reading: SystemMemoryProbe.read(),
        };
        opens.push(open);
        if open.stored_kib > FLOOR_KIB {
            break;
        }
    }

    assert_raised(&opens, budget.get());
    let raised_to = opens.last().unwrap().stored_kib;
    assert!(
        raised_to <= CAP_KIB && raised_to.is_multiple_of(STEP_KIB),
        "the raised cost of {raised_to} KiB is outside the 64 MiB steps up to 1 GiB"
    );
    // The next start, a process of its own, unlocks with the raised wrap and
    // keeps the profile.
    let before_kib = stored_memory_kib(&database_path);
    let marker = open_in_a_child(&database_path);
    assert_a_new_process(&mut process_ids, &marker);
    assert_the_second_open_did_not_raise(before_kib, &marker);
    assert!(stored_memory_kib(&database_path) >= raised_to);
}

/// Every child is a process of its own: its id is not this process's and not
/// that of an earlier child.
fn assert_a_new_process(process_ids: &mut Vec<u32>, marker: &Marker) {
    assert!(
        !process_ids.contains(&marker.process_id),
        "infrastructure failure: an open ran in process {}, which already ran one",
        marker.process_id
    );
    process_ids.push(marker.process_id);
}

// ---- the verdict, as a specification --------------------------------------------

const DEFAULT_BUDGET: Duration = Duration::from_millis(1000);
const MAX_BUDGET: Duration = UnlockBudget::MAX;

fn open_at(stored_kib: u32, elapsed: Option<Duration>) -> Open {
    Open {
        stored_kib,
        elapsed,
        reading: None,
    }
}

/// An open that stored `stored_kib` after a derivation of `millis` ms.
fn open_after(stored_kib: u32, millis: u64) -> Open {
    open_at(stored_kib, Some(Duration::from_millis(millis)))
}

/// K2: the limit is `budget * 256 / 320`, to the nanosecond, at both budgets.
#[test]
fn a_derivation_fits_the_budget_up_to_exactly_four_fifths_of_it() {
    for budget in [DEFAULT_BUDGET, MAX_BUDGET] {
        let limit = budget * FLOOR_KIB / FIRST_STEP_KIB;
        assert_eq!(limit * FIRST_STEP_KIB, budget * FLOOR_KIB, "limit is exact");
        assert!(derivation_fits_the_budget(limit, budget));
        assert!(!derivation_fits_the_budget(
            limit + Duration::from_nanos(1),
            budget
        ));
    }
    assert_eq!(limit_millis(DEFAULT_BUDGET), 800);
    assert_eq!(limit_millis(MAX_BUDGET), 2400);
}

/// K2: a derivation one nanosecond over the limit is the host, not the product.
#[test]
fn a_derivation_one_nanosecond_over_the_limit_is_a_slow_host() {
    let over = Duration::from_millis(2400) + Duration::from_nanos(1);
    let at_limit = Duration::from_millis(2400);
    assert_eq!(
        verdict_of(&open_at(FLOOR_KIB, Some(over)), MAX_BUDGET),
        Verdict::HostTooSlow
    );
    assert_eq!(
        verdict_of(&open_at(FLOOR_KIB, Some(at_limit)), MAX_BUDGET),
        Verdict::NotRaised
    );
}

/// K5: a stored cost at the floor is never accepted, whatever was measured.
#[test]
fn a_stored_cost_at_the_floor_is_never_a_raise() {
    for elapsed in [
        None,
        Some(Duration::ZERO),
        Some(Duration::from_millis(1)),
        Some(Duration::from_millis(2400)),
        Some(Duration::from_millis(60_000)),
    ] {
        let open = open_at(FLOOR_KIB, elapsed);
        assert_ne!(
            verdict_of(&open, MAX_BUDGET),
            Verdict::Raised,
            "{elapsed:?}"
        );
        assert!(
            failure_message(&[open], MAX_BUDGET).is_some(),
            "{elapsed:?}"
        );
    }
    assert_eq!(
        verdict_of(&open_at(FLOOR_KIB + STEP_KIB, None), MAX_BUDGET),
        Verdict::Raised
    );
}

/// K3: a fitting derivation that was not raised names the product, with the
/// measured time and a fresh memory reading.
#[test]
fn a_fitting_derivation_without_a_raise_is_reported_as_a_product_fault_with_its_numbers() {
    let open = Open {
        reading: Some(MemInfo {
            available: 5000 * BYTES_PER_MIB,
            total: 16_000 * BYTES_PER_MIB,
        }),
        ..open_after(FLOOR_KIB, 900)
    };
    let message = failure_message(&[open], MAX_BUDGET).unwrap();
    assert!(
        message.contains("the product open does not raise it"),
        "{message}"
    );
    assert!(message.contains("900 ms"), "{message}");
    assert!(message.contains("limit of 2400 ms"), "{message}");
    assert!(message.contains("budget of 3000 ms"), "{message}");
    assert!(
        message.contains("5000 MiB available of 16000 MiB"),
        "{message}"
    );
    assert!(!message.contains("host too slow"), "{message}");
}

/// K4: an unlock that timed nothing is the unreadable memory fault, never the host.
#[test]
fn an_open_without_a_measurement_is_reported_as_the_unreadable_memory_fault() {
    let message = failure_message(&[open_at(FLOOR_KIB, None)], MAX_BUDGET).unwrap();
    assert!(
        message.contains("the unlock path read no memory"),
        "{message}"
    );
    assert!(message.contains("read no memory"), "{message}");
    assert!(!message.contains("host too slow"), "{message}");
}

/// K6: a host that derives too slowly is its own failure, with every measured
/// time, the limit and the budget.
#[test]
fn a_slow_host_message_carries_every_time_the_limit_and_the_budget() {
    let opens = [
        open_after(FLOOR_KIB, 2500),
        open_after(FLOOR_KIB, 3100),
        open_after(FLOOR_KIB, 7436),
    ];
    let message = failure_message(&opens, MAX_BUDGET).unwrap();
    assert!(
        message.starts_with("host too slow for the unlock time budget"),
        "{message}"
    );
    assert!(message.contains("2500, 3100, 7436 ms"), "{message}");
    assert!(message.contains("above the 2400 ms"), "{message}");
    assert!(message.contains("budget of 3000 ms"), "{message}");
}

/// K6: the check that the main test calls panics on a slow host.
#[test]
#[should_panic(expected = "host too slow for the unlock time budget")]
fn the_assertion_panics_when_every_open_was_too_slow() {
    assert_raised(
        &[open_after(FLOOR_KIB, 2500), open_after(FLOOR_KIB, 9000)],
        MAX_BUDGET,
    );
}

/// K6b: the check panics, with the memory fault text, when an open timed nothing.
#[test]
#[should_panic(expected = "the unlock path read no memory")]
fn the_assertion_panics_when_an_open_measured_nothing() {
    assert_raised(&[open_at(FLOOR_KIB, None)], MAX_BUDGET);
}

/// The check panics, with the product text, when the derivation fitted.
#[test]
#[should_panic(expected = "the product open does not raise it")]
fn the_assertion_panics_when_a_fitting_derivation_was_not_raised() {
    assert_raised(&[open_after(FLOOR_KIB, 100)], MAX_BUDGET);
}

/// A raise passes, also after opens that were slow, silent or not raised.
#[test]
fn the_assertion_passes_when_an_open_raised() {
    assert_raised(
        &[
            open_after(FLOOR_KIB, 9000),
            open_at(FLOOR_KIB, None),
            open_after(FLOOR_KIB, 100),
            open_after(FLOOR_KIB + STEP_KIB, 100),
        ],
        MAX_BUDGET,
    );
}

/// The precedence over several opens: raised, then no measurement, then not
/// raised, then slow (every open slow).
#[test]
fn the_verdict_over_several_opens_follows_the_precedence() {
    let slow = open_after(FLOOR_KIB, 9000);
    let silent = open_at(FLOOR_KIB, None);
    let fitting = open_after(FLOOR_KIB, 100);
    let raised = open_after(FLOOR_KIB + STEP_KIB, 100);
    assert_eq!(
        verdict_of_all(&[slow, slow, slow], MAX_BUDGET),
        Verdict::HostTooSlow
    );
    assert_eq!(
        verdict_of_all(&[slow, fitting], MAX_BUDGET),
        Verdict::NotRaised
    );
    assert_eq!(
        verdict_of_all(&[slow, silent], MAX_BUDGET),
        Verdict::NoMeasurement
    );
    assert_eq!(
        verdict_of_all(&[fitting, silent], MAX_BUDGET),
        Verdict::NoMeasurement
    );
    assert_eq!(
        verdict_of_all(&[silent, slow, raised], MAX_BUDGET),
        Verdict::Raised
    );
}

// ---- the child harness, as a specification --------------------------------------

fn child_open(stored_kib: u32, millis: Option<u64>) -> ChildOpen {
    ChildOpen {
        elapsed: millis.map(Duration::from_millis),
        stored_kib,
    }
}

#[test]
fn a_marker_line_is_read_back_field_by_field() {
    let marker = Marker {
        process_id: 4242,
        first: child_open(FIRST_STEP_KIB, Some(900)),
        second: Some(child_open(FIRST_STEP_KIB, None)),
    };
    assert_eq!(Marker::parse(&marker.line()), Some(marker));
    let skipped = Marker {
        second: None,
        ..marker
    };
    assert_eq!(Marker::parse(&skipped.line()), Some(skipped));
    let silent = Marker {
        first: child_open(FLOOR_KIB, None),
        ..skipped
    };
    assert_eq!(Marker::parse(&silent.line()), Some(silent));
}

#[test]
fn a_malformed_marker_line_is_not_read() {
    for line in [
        "",
        "raise-on-open-marker",
        "raise-on-open-marker pid=1 first=none,262144",
        "raise-on-open-marker pid=x first=none,262144 second=skipped",
        "raise-on-open-marker pid=1 first=soon,262144 second=skipped",
        "raise-on-open-marker pid=1 first=none,262144 second=skipped extra",
    ] {
        assert_eq!(Marker::parse(line), None, "{line:?}");
    }
}

#[test]
fn the_marker_is_found_after_the_name_that_the_test_harness_prints() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FLOOR_KIB, Some(100)),
        second: None,
    };
    let after_the_name = format!("running 1 test\ntest x ... {}\nok\n", marker.line());
    assert_eq!(marker_of(&after_the_name), Ok(marker));
    let on_its_own_line = format!("running 1 test\n{}\ntest result: ok\n", marker.line());
    assert_eq!(marker_of(&on_its_own_line), Ok(marker));
}

#[test]
fn a_child_with_no_marker_or_two_is_no_marker() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FLOOR_KIB, Some(100)),
        second: None,
    };
    assert!(marker_of("").is_err());
    assert!(marker_of("running 1 test\n").is_err());
    let twice = format!("{}\n{}\n", marker.line(), marker.line());
    assert!(marker_of(&twice).is_err());
}

#[test]
fn a_second_open_that_measured_nothing_and_changed_nothing_passes() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FIRST_STEP_KIB, Some(900)),
        second: Some(child_open(FIRST_STEP_KIB, None)),
    };
    assert_the_second_open_did_not_raise(FLOOR_KIB, &marker);
}

#[test]
#[should_panic(expected = "at most one raise attempt per process start")]
fn a_second_open_that_measured_a_derivation_fails() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FIRST_STEP_KIB, Some(900)),
        second: Some(child_open(FIRST_STEP_KIB, Some(1100))),
    };
    assert_the_second_open_did_not_raise(FLOOR_KIB, &marker);
}

#[test]
#[should_panic(expected = "at most one raise attempt per process start")]
fn a_second_open_that_raised_again_fails() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FIRST_STEP_KIB, Some(900)),
        second: Some(child_open(FIRST_STEP_KIB + STEP_KIB, None)),
    };
    assert_the_second_open_did_not_raise(FLOOR_KIB, &marker);
}

#[test]
#[should_panic(expected = "the child raised but its marker has no second open")]
fn a_child_that_raised_without_a_second_open_is_an_infrastructure_failure() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FIRST_STEP_KIB, Some(900)),
        second: None,
    };
    assert_the_second_open_did_not_raise(FLOOR_KIB, &marker);
}

#[test]
fn a_child_that_did_not_raise_has_no_second_open_to_judge() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FLOOR_KIB, Some(100)),
        second: None,
    };
    assert_the_second_open_did_not_raise(FLOOR_KIB, &marker);
}

#[test]
#[should_panic(expected = "already ran one")]
fn two_opens_in_one_process_are_refused() {
    let marker = Marker {
        process_id: 7,
        first: child_open(FLOOR_KIB, None),
        second: None,
    };
    assert_a_new_process(&mut vec![1, 7], &marker);
}
