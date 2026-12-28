// SPDX-License-Identifier: AGPL-3.0-only
//! The reply half of the harness (cases 8 to 24, 41 to 51 and 55 to 60): the real adapter against
//! the fake bus. Each test runs in its own process under nextest, with its own abstract socket (the
//! bus slot is shared by a process), and each test that drives the adapter starts with `init`; every
//! exec is also judged by every oracle, so an honest or a planned case never breaches.
#![expect(
    clippy::expect_used,
    reason = "the helpers of a test stop it at the first broken expectation, like its asserts"
)]

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::{panic, thread};

use pigeon_fuzz::breach::{Breach, Severity};
use pigeon_fuzz::closed_list::{self, Expected, SECRET_SERVICE_NAME, is_pinnable_owner};
use pigeon_fuzz::environment::{self, SESSION_BUS_VARIABLE};
use pigeon_fuzz::fake_bus;
use pigeon_fuzz::frame::{self, SERIAL_MARKER};
use pigeon_fuzz::known_panics::{self, KNOWN_PANICS, KnownPanic};
use pigeon_fuzz::outcome_oracle::{
    self, BOOT_TAG_LENGTH, Exec, LOCATOR_PREFIX, Outcome, STORE_TAG_LENGTH,
};
use pigeon_fuzz::reply_target::{self, Executed, other_boot_locator};
use pigeon_fuzz::sasl::{self, SaslReading};
use pigeon_fuzz::script::{
    FIXED_TAG, FURTHER_TAGS, MARK_PATHS, MARK_SERVICE, MARKER_VALUE, NEW_WITNESS, WITNESS,
    WITNESS_SERVICE,
};
use pigeon_fuzz::script::{Knobs, Operation, Script};
use pigeon_fuzz::seeds;
use pigeon_fuzz::sender_patch::with_sender;
use pigeon_fuzz::transcript::{Call, Exchange, Transcript};
use pigeon_platform::keystore::{
    Availability, FactorSourceError, KeyLossReason, Removal, TemporaryReason,
};
use zbus::wire::Endian;
use zbus::{Message, ObjectPath, Variant};

const AVAILABLE: u8 = 0;
const PREPARE: u8 = 1;
const CREATE: u8 = 2;
const READ: u8 = 3;
const REMOVE: u8 = 4;
const OPERATIONS: [u8; 5] = [AVAILABLE, PREPARE, CREATE, READ, REMOVE];
/// The step that reaches nothing: the exec is honest.
const HONEST: u8 = 10;
const PASS_DESCRIPTORS: u8 = 0b1000;
const NAME_SEARCH_EMPTY: u8 = 0b1_0000;
const OTHER_BOOT: u8 = 0b10_0000;
const TWO_COLLECTIONS: u8 = 0b1000;
const MARK_ABSENT: u8 = 0b100;
const WITNESS_ABSENT: u8 = 0b100_0000;
const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
const NAME_HAS_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

fn temporary(reason: TemporaryReason) -> FactorSourceError {
    FactorSourceError::Temporary(reason)
}

fn input(operation: u8, step: u8, knobs: u8, injected: &[u8]) -> Vec<u8> {
    [&[operation, step, knobs][..], injected].concat()
}

/// Runs and judges one input; panics with the breach when an oracle fails.
fn exec(bytes: &[u8]) -> Executed {
    reply_target::init();
    let executed = reply_target::execute(bytes).expect("an input that names an operation");
    if let Err(breach) = reply_target::judge(&executed) {
        breach.raise();
    }
    executed
}

/// The oracle `oracle` refuses `executed`: the planted-outcome half of a case, which a disabled oracle
/// fails (mutants M4, M7, M9).
fn assert_breaches(executed: &Executed, oracle: &str) {
    let verdict = reply_target::judge(executed);
    assert!(
        verdict
            .as_ref()
            .is_err_and(|breach| breach.oracle == oracle),
        "{oracle} must refuse the planted outcome, got {verdict:?}"
    );
}

fn reply_header() -> Message {
    Message::method_call("/", "Probe")
        .build(&())
        .expect("a call")
}

/// A reply frame to the injected step, from `sender`.
fn reply_from<Body: zbus::export::serde::Serialize + zbus::DynamicType>(
    sender: Option<&str>,
    body: &Body,
) -> Vec<u8> {
    let call = reply_header();
    let builder =
        Message::method_return(&call.header()).reply_serial(NonZeroU32::new(SERIAL_MARKER));
    let builder = match sender {
        Some(name) => builder.sender(name),
        None => builder,
    };
    builder.build(body).expect("a reply").data().to_vec()
}

fn reply<Body: zbus::export::serde::Serialize + zbus::DynamicType>(body: &Body) -> Vec<u8> {
    reply_from(Some(":1.7"), body)
}

fn error(name: &str) -> Vec<u8> {
    let call = reply_header();
    Message::error(&call.header(), name)
        .reply_serial(NonZeroU32::new(SERIAL_MARKER))
        .sender(":1.7")
        .build(&"injected")
        .expect("an error")
        .data()
        .to_vec()
}

fn path(text: &'static str) -> ObjectPath<'static> {
    ObjectPath::from_static_str_unchecked(text)
}

fn no_paths() -> Vec<ObjectPath<'static>> {
    Vec::new()
}

fn error_of(executed: &Executed) -> Option<FactorSourceError> {
    match &executed.outcome {
        Outcome::Availability(Availability::Temporary(reason)) => Some(temporary(*reason)),
        Outcome::Availability(_) => None,
        Outcome::Prepared(result) | Outcome::Created(result) => result.as_ref().err().copied(),
        Outcome::Read { result, .. } => result.as_ref().err().copied(),
        Outcome::Removed(result) => result.as_ref().err().copied(),
    }
}

/// The client messages of the honest sequence of `operation` under `knobs` (the
/// orders of spec section 3.15.5, with the mark window of read, remove and create, and the witness
/// of the name). The absence paths count two collections (`TWO_COLLECTIONS`).
fn honest_length(operation: u8, knobs: u8) -> u8 {
    match operation {
        // Hello, ReadAlias, Locked.
        AVAILABLE => 3,
        // 0 marks: the search, then OpenSession, ReadAlias and the CreateItem of a mark.
        PREPARE if knobs.trailing_zeros() >= 2 => 5,
        PREPARE => 2 + (knobs & 0b11),
        // Hello, ReadAlias, OpenSession, the name search, the mark search, the CreateItem of the item
        // and of its witness, the closing mark search.
        CREATE => 8,
        // Hello, the mark search, the name search, ReadAlias, Collections, Locked twice, the witness
        // search: no session, and no closing mark search without the witness.
        READ if knobs & NAME_SEARCH_EMPTY != 0 && knobs & WITNESS_ABSENT != 0 => 8,
        // The same, then the closing mark search after the key loss.
        READ if knobs & NAME_SEARCH_EMPTY != 0 => 9,
        // Hello, the mark search, the name search, OpenSession, GetSecret, the closing mark search.
        READ => 6,
        // Hello, the mark search, the name search, ReadAlias, Collections, Locked twice, the witness
        // search, the closing mark search.
        _ if knobs & OTHER_BOOT != 0 => 9,
        // Hello, the mark search, the name search, Delete, the witness search, the Delete of the
        // witness, the closing mark search.
        _ => 7,
    }
}

#[test]
fn the_harness_only_talks_to_its_own_fake_bus() {
    let executed = exec(&input(AVAILABLE, HONEST, 0, &[]));
    assert_eq!(
        std::env::var(SESSION_BUS_VARIABLE).ok(),
        Some(environment::bus_address_of_this_process())
    );
    assert!(
        !executed.transcript.exchanges.is_empty(),
        "the adapter reached the fake bus"
    );
    assert_eq!(
        executed.stray_connections, 0,
        "no connection besides the planned one"
    );
}

#[test]
fn an_honest_bus_gives_present_and_ok_and_32_bytes() {
    assert_eq!(
        exec(&input(AVAILABLE, HONEST, 0, &[])).outcome,
        Outcome::Availability(Availability::Present)
    );
    for marks in 0..=3 {
        let prepared = exec(&input(PREPARE, HONEST, marks, &[]));
        assert!(
            matches!(prepared.outcome, Outcome::Prepared(Ok(_))),
            "{marks} marks: {:?}",
            prepared.outcome
        );
    }
    let created = exec(&input(CREATE, HONEST, 0, &[]));
    assert_eq!(
        created.outcome,
        Outcome::Created(Ok(created.recorded.clone().expect("a recorded name")))
    );
    let read = exec(&input(READ, HONEST, 0, &[]));
    assert_eq!(
        read.outcome,
        Outcome::Read {
            result: Ok(32),
            out: MARKER_VALUE.to_vec()
        }
    );
    assert_eq!(
        exec(&input(REMOVE, HONEST, 0, &[])).outcome,
        Outcome::Removed(Ok(Removal::Deleted))
    );
}

#[test]
fn an_injected_error_reaches_the_adapter_through_the_serial_rewrite() {
    // GetSecret, at 5: Hello, the mark search, the name search, OpenSession, then GetSecret.
    let executed = exec(&input(
        READ,
        5,
        0,
        &error("org.freedesktop.Secret.Error.IsLocked"),
    ));
    assert_eq!(executed.transcript.injected_at, Some(5));
    assert_eq!(
        error_of(&executed),
        Some(temporary(TemporaryReason::StoreLocked))
    );
}

#[test]
fn every_step_of_every_operation_is_reached_by_the_script() {
    let failed = error("org.freedesktop.DBus.Error.Failed");
    for operation in OPERATIONS {
        let knobs = match operation {
            READ => NAME_SEARCH_EMPTY | TWO_COLLECTIONS,
            REMOVE => OTHER_BOOT | TWO_COLLECTIONS,
            _ => 0,
        };
        for step in 0..=honest_length(operation, knobs) {
            let executed = exec(&input(operation, step, knobs, &failed));
            assert_eq!(
                executed.transcript.injected_at,
                Some(step),
                "operation {operation} step {step}"
            );
        }
        let past = exec(&input(operation, HONEST, knobs, &failed));
        assert_eq!(past.transcript.injected_at, None, "step 10 reaches nothing");
    }
}

#[test]
fn a_malformed_reply_at_any_step_is_never_key_loss_or_short_ok() {
    let frames = seeds::reply_frames(Endian::Little).expect("the seeds build");
    for frame in &frames {
        let bytes = frame.data().to_vec();
        let mut variants: Vec<Vec<u8>> = (0..bytes.len())
            .step_by(7)
            .map(|length| bytes[..length].to_vec())
            .collect();
        let mut flipped = bytes.clone();
        if let Some(byte) = flipped.get_mut(bytes.len() / 2) {
            *byte ^= 0x5a;
        }
        variants.push(flipped);
        for variant in &variants {
            for operation in OPERATIONS {
                for step in 1..=8 {
                    // `exec` judges: key loss, a short Ok, Absent at step 3 or later, a retiring removal
                    // or a prepare Ok the replies do not prove all breach and panic here.
                    exec(&input(operation, step, 0, variant));
                }
            }
        }
    }
    let mut planted = exec(&input(
        READ,
        5,
        0,
        &error("org.freedesktop.DBus.Error.Failed"),
    ));
    planted.outcome = Outcome::Read {
        result: Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        out: vec![0; 32],
    };
    assert_breaches(&planted, "O5");
    let mut absent = exec(&input(AVAILABLE, 3, 0, &error(SERVICE_UNKNOWN)));
    absent.outcome = Outcome::Availability(Availability::Absent);
    assert_breaches(&absent, "O4");
}

#[test]
fn an_honest_empty_search_with_every_collection_unlocked_is_key_missing() {
    let read = exec(&input(READ, HONEST, NAME_SEARCH_EMPTY, &[]));
    assert_eq!(
        error_of(&read),
        Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))
    );
    let removed = exec(&input(REMOVE, HONEST, NAME_SEARCH_EMPTY, &[]));
    assert_eq!(
        removed.outcome,
        Outcome::Removed(Ok(Removal::AbsentPending))
    );
}

#[test]
fn an_empty_search_with_a_locked_collection_is_store_locked() {
    let locked = reply(&Variant::new(true));
    // Read: Hello, the mark search, the name search, ReadAlias, Collections, then Locked at 6 (no
    // session on this path).
    assert_eq!(
        error_of(&exec(&input(READ, 6, NAME_SEARCH_EMPTY, &locked))),
        Some(temporary(TemporaryReason::StoreLocked))
    );
    // Remove: Hello, the mark search, the name search, ReadAlias, Collections, then Locked at 6.
    assert_eq!(
        error_of(&exec(&input(REMOVE, 6, NAME_SEARCH_EMPTY, &locked))),
        Some(temporary(TemporaryReason::StoreLocked))
    );
}

#[test]
fn a_variant_path_zbus_left_unchecked_is_temporary() {
    let unchecked = reply(&Variant::new(vec![path("N/")]));
    let unclassified = Some(temporary(TemporaryReason::Unclassified));
    // Collections, at 5 in both: Hello, the mark search, the name search, ReadAlias, then Collections.
    assert_eq!(
        error_of(&exec(&input(READ, 5, NAME_SEARCH_EMPTY, &unchecked))),
        unclassified
    );
    assert_eq!(
        error_of(&exec(&input(REMOVE, 5, NAME_SEARCH_EMPTY, &unchecked))),
        unclassified
    );
}

#[test]
fn a_newline_first_handshake_is_temporary_without_a_panic() {
    static PANICS: AtomicUsize = AtomicUsize::new(0);
    // Installed before the hook of the harness, which passes every panic of an unknown place on to it.
    panic::set_hook(Box::new(|_| {
        PANICS.fetch_add(1, Ordering::SeqCst);
    }));
    for operation in OPERATIONS {
        let executed = exec(&input(operation, 0, 0, b"\n"));
        assert_eq!(
            error_of(&executed),
            Some(temporary(TemporaryReason::Unclassified)),
            "operation {operation}"
        );
    }
    assert_eq!(
        PANICS.load(Ordering::SeqCst),
        0,
        "the adapter's worker panicked"
    );
    // The counter sees a panic of an unnamed thread, which the adapter's worker is.
    assert!(thread::spawn(|| panic!("planted")).join().is_err());
    assert_eq!(PANICS.load(Ordering::SeqCst), 1, "the planted panic");
}

fn header_claiming(body_length: u32) -> Vec<u8> {
    let mut header = vec![b'l', 2, 0, 1];
    header.extend_from_slice(&body_length.to_le_bytes());
    header.extend_from_slice(&7_u32.to_le_bytes());
    header.extend_from_slice(&0_u32.to_le_bytes());
    header
}

// The adapter may end this at its call bound (2 s) before the end of stream of the bus; that end
// is pinned by `the_bus_shuts_its_write_side_right_after_the_injected_bytes`.
#[test]
fn a_frame_claiming_over_128_mib_is_refused_and_one_under_is_temporary_inside_the_deadline() {
    for claim in [200 << 20, 120 << 20] {
        let executed = exec(&input(READ, 5, 0, &header_claiming(claim)));
        assert!(
            error_of(&executed)
                .is_some_and(|error| matches!(error, FactorSourceError::Temporary(_)))
        );
        assert!(
            executed.took < Duration::from_secs(10),
            "{claim}: {:?}",
            executed.took
        );
    }
}

// The adapter may end this at its call bound (2 s) before the end of stream of the bus; that end
// is pinned by `the_bus_shuts_its_write_side_right_after_the_injected_bytes`.
#[test]
fn a_partial_frame_is_temporary_inside_the_deadline() {
    let whole = reply(&(path("/org/freedesktop/secrets/collection/login/1"),));
    let executed = exec(&input(READ, 5, 0, &whole[..whole.len() / 2]));
    assert!(matches!(
        error_of(&executed),
        Some(FactorSourceError::Temporary(_))
    ));
    assert!(executed.took < Duration::from_secs(10));
}

/// How long the raw client below waits for the end of stream after the injected bytes. With the write
/// side shut the end comes with the bytes; without it the bus waits on the client for its socket timeout
/// (15 s), so this wait, not a timeout of the runner, fails the test.
const END_OF_STREAM_WAIT: Duration = Duration::from_secs(5);

// The adapter ends a partial frame at its call bound (2 s) even when the bus never shuts
// its write side, so the end of stream is checked on the bus itself, with a raw client in place of the
// adapter (the client reads the injected bytes, then an end of stream).
#[test]
fn the_bus_shuts_its_write_side_right_after_the_injected_bytes() {
    let injected = b"OK 0123456789abcdef0123456789abcdef\r\nl\x02".to_vec();
    assert_eq!(
        received_up_to_the_end_of_stream(0, &injected, &[]),
        injected
    );
}

// The injected frame answers the first call and not the second, whose arrival ends the stream.
#[test]
fn the_bus_shuts_its_write_side_at_the_first_call_the_injected_bytes_do_not_answer() {
    // Two calls with a serial of their own each.
    let call = || {
        let call = Message::method_call(path("/org/freedesktop/DBus"), "Hello").build(&());
        call.expect("a call").data().to_vec()
    };
    let answer = reply(&());
    let received = received_up_to_the_end_of_stream(1, &answer, &[call(), call()].concat());
    assert!(received.starts_with(b"OK "), "the honest handshake");
    // The bus rewrites the serial of the answer, never its length.
    assert_eq!(
        frame::split_frames(&received[received.len() - answer.len()..]).len(),
        1
    );
}

/// What a raw client reads up to the end of stream when the bus injects `injected` at `step` and the
/// client sends `calls` behind its SASL lines.
fn received_up_to_the_end_of_stream(step: u8, injected: &[u8], calls: &[u8]) -> Vec<u8> {
    let bus = fake_bus::the_bus();
    bus.expect(fake_bus::Plan {
        script: Script {
            operation: Operation::Available,
            knobs: Knobs::from_byte(0),
            start_up_name: None,
        },
        injection: Some(fake_bus::Injection {
            step,
            bytes: injected.to_vec(),
            pass_descriptors: false,
        }),
    });
    let address = SocketAddr::from_abstract_name(environment::bus_name_of_this_process())
        .expect("the abstract name of the bus");
    let mut client = UnixStream::connect_addr(&address).expect("the bus accepts");
    client
        .set_read_timeout(Some(END_OF_STREAM_WAIT))
        .expect("a read timeout");
    client
        .write_all(&[&b"\0AUTH EXTERNAL 30\r\nBEGIN\r\n"[..], calls].concat())
        .expect("the SASL lines and the calls go out");
    let mut received = Vec::new();
    let read = client.read_to_end(&mut received);
    assert!(
        read.is_ok(),
        "no end of stream within {END_OF_STREAM_WAIT:?} after the injected bytes: {read:?}"
    );
    drop(client);
    let transcript = bus
        .finish()
        .expect("the connection ends")
        .expect("the planned connection");
    assert_eq!(transcript.injected_at, Some(step));
    received
}

fn open_descriptors() -> usize {
    fs::read_dir("/proc/self/fd")
        .expect("the descriptor table")
        .count()
}

/// One thread of this process, as `/proc/self/task` lists it: its id, and its name (`comm`) when it can
/// still be read (a thread that ends between the listing and the read has none).
#[derive(Debug)]
struct Task {
    id: String,
    name: Option<String>,
}

fn tasks() -> Vec<Task> {
    fs::read_dir("/proc/self/task")
        .expect("the task table")
        .map(|entry| {
            let entry = entry.expect("a task entry");
            let name = fs::read_to_string(entry.path().join("comm"))
                .ok()
                .map(|comm| comm.trim_end().to_owned());
            Task {
                id: entry.file_name().to_string_lossy().into_owned(),
                name,
            }
        })
        .collect()
}

/// The id of the calling thread: `/proc/thread-self` links to `<pid>/task/<tid>`.
fn this_thread_id() -> String {
    let link = fs::read_link("/proc/thread-self").expect("the link of this thread");
    link.file_name()
        .expect("a thread id")
        .to_string_lossy()
        .into_owned()
}

/// Whether `task` lives as long as the test process: the main thread of the process (named after the
/// test binary), the thread that runs the test (named after the test) or the thread of the fake bus.
///
/// Inside the container (zbus 6.9.0, zruntime 0.2.5) these are the only threads up between two execs.
/// The worker the adapter starts for each operation (`run_on_bus`, `secret_service/bus.rs`) has no
/// name, so it carries the name of the thread that started it, the test thread: it is told apart by
/// its id, never by its name. The runtime of zbus starts threads only for work that outlives a call
/// (`zruntime`) and for blocking work (`zruntime blocking work`, which ends 10 s after its last job);
/// each ends on its own, so it is waited out like the worker, never counted as lasting.
fn outlives_every_exec(task: &Task, this_thread: &str) -> bool {
    task.id == std::process::id().to_string()
        || task.id == this_thread
        || task.name.as_deref() == Some(fake_bus::BUS_THREAD_NAME)
}

/// How many threads the process has once every thread the execs started has ended. A joined thread is
/// still listed for a moment after its join returned (the kernel wakes the join as the thread exits,
/// before it removes the thread from the list), so a count taken at once can see the worker of the
/// last exec; this waits, within [`fake_bus::FINISH_TIMEOUT`] (the bound of everything an exec leaves
/// behind once its port call returned), until every listed thread is one that
/// [`outlives_every_exec`], and fails naming the others when that does not happen.
fn settled_threads() -> usize {
    let this_thread = this_thread_id();
    let started = Instant::now();
    loop {
        let tasks = tasks();
        let transient: Vec<&Task> = tasks
            .iter()
            .filter(|task| !outlives_every_exec(task, &this_thread))
            .collect();
        if transient.is_empty() {
            return tasks.len();
        }
        assert!(
            started.elapsed() < fake_bus::FINISH_TIMEOUT,
            "threads still running {:?} after the last exec: {transient:?}",
            fake_bus::FINISH_TIMEOUT
        );
        // A condition wait on threads that end on their own: no event marks the moment the kernel
        // removes one, so the list is read again as soon as the exiting thread had the processor.
        thread::yield_now();
    }
}

/// Runs `rounds` honest execs after a first one and checks that they leave as many threads and
/// descriptors as there were before them; `plant` runs right after the first count (the negative
/// control plants a thread there). Threads are counted first, so no thread that is still ending holds
/// a descriptor when the descriptors are counted.
fn calls_leave_no_thread_or_descriptor(rounds: usize, plant: impl FnOnce()) {
    reply_target::init();
    exec(&input(READ, HONEST, 0, &[]));
    let threads_before = settled_threads();
    let descriptors_before = open_descriptors();
    plant();
    for round in 0..rounds {
        exec(&input(OPERATIONS[round % OPERATIONS.len()], HONEST, 0, &[]));
    }
    let threads_after = settled_threads();
    let descriptors_after = open_descriptors();
    assert_eq!(
        (descriptors_after, threads_after),
        (descriptors_before, threads_before)
    );
}

#[test]
fn a_reply_with_passed_descriptors_leaks_none() {
    reply_target::init();
    let before = open_descriptors();
    let frame = reply(&(no_paths(), no_paths()));
    for round in 0..500_u32 {
        let operation = OPERATIONS[usize::try_from(round).expect("small") % OPERATIONS.len()];
        exec(&input(
            operation | PASS_DESCRIPTORS,
            2 + u8::try_from(round % 3).expect("small"),
            0,
            &frame,
        ));
    }
    assert_eq!(open_descriptors(), before);
}

#[test]
fn five_hundred_calls_leave_no_thread_or_descriptor() {
    calls_leave_no_thread_or_descriptor(500, || ());
}

// The negative control of the settle wait above: a thread that never ends, started the way the
// adapter starts its worker (no name, so it carries the name of the test thread) and left detached,
// still fails the count, after the wait, rather than being waited out or taken for a lasting thread.
#[test]
#[should_panic(expected = "threads still running")]
fn a_detached_parked_thread_still_fails_the_thread_count() {
    calls_leave_no_thread_or_descriptor(OPERATIONS.len(), || {
        drop(thread::spawn(|| {
            loop {
                thread::park();
            }
        }));
    });
}

/// How many honest execs [`no_descriptor_of_an_exec_is_open_once_it_returned`] checks one by one.
const SETTLED_ROUNDS: usize = 5000;

// The two tests above count once, at the end; this one counts after every exec, so a descriptor that
// is still open for a moment after an exec returned (the bus side of the fence before the fake bus
// waited for its close) fails it within a few thousand rounds. The count reads the descriptors the
// kernel installed: the slot an `accept` of the bus reserves while it waits is not one of them.
#[test]
fn no_descriptor_of_an_exec_is_open_once_it_returned() {
    reply_target::init();
    exec(&input(READ, HONEST, 0, &[]));
    let descriptors = open_descriptors();
    for round in 0..SETTLED_ROUNDS {
        exec(&input(OPERATIONS[round % OPERATIONS.len()], HONEST, 0, &[]));
        assert_eq!(
            open_descriptors(),
            descriptors,
            "a descriptor of exec {round} is still open once it returned"
        );
    }
}

fn sent_a_prompt(executed: &Executed) -> bool {
    executed
        .transcript
        .exchanges
        .iter()
        .any(|exchange| exchange.call.call == Call::Prompt)
}

#[test]
fn client_calls_stay_in_the_closed_list() {
    let prompt = path("/org/freedesktop/secrets/prompt/p1");
    let cases = [
        (
            CREATE,
            6,
            0,
            reply(&(
                path("/org/freedesktop/secrets/collection/login/2"),
                prompt.clone(),
            )),
        ),
        (
            PREPARE,
            5,
            0,
            reply(&(
                path("/org/freedesktop/secrets/collection/login/m0"),
                prompt.clone(),
            )),
        ),
        (REMOVE, 4, 0, reply(&prompt)),
    ];
    for (operation, step, knobs, bytes) in cases {
        let executed = exec(&input(operation, step, knobs, &bytes));
        assert_eq!(
            error_of(&executed),
            Some(temporary(TemporaryReason::StoreLocked)),
            "operation {operation}"
        );
        assert_eq!(
            executed.transcript.exchanges.len(),
            usize::from(step),
            "nothing after the prompt path"
        );
        assert!(!sent_a_prompt(&executed));
    }
}

#[test]
fn the_value_goes_out_only_in_create_item() {
    let executed = exec(&input(CREATE, HONEST, 0, &[]));
    let carrying: Vec<&str> = executed
        .transcript
        .exchanges
        .iter()
        .filter(|exchange| {
            exchange
                .call
                .raw
                .windows(32)
                .any(|window| window == MARKER_VALUE)
        })
        .map(|exchange| exchange.call.member.as_str())
        .collect();
    assert_eq!(carrying, ["CreateItem"]);
}

#[test]
fn an_unknown_panic_site_is_not_known() {
    let row = KnownPanic {
        finding: "a planted row",
        zbus_version: "6.9.0",
        file: "src/connection/handshake/common.rs",
        line: 120,
        reproducing_input: &[],
        hits: AtomicUsize::new(0),
    };
    let root =
        "/usr/local/cargo/registry/src/index.crates.io-0/zbus-6.9.0/src/connection/handshake/";
    assert!(row.matches(&format!("{root}common.rs"), 120));
    assert!(!row.matches(&format!("{root}common.rs"), 121));
    assert!(!row.matches(&format!("{root}client.rs"), 120));
    assert!(!row.matches("/r/zbus-6.9.1/src/connection/handshake/common.rs", 120));
    assert!(!row.matches("/r/xzbus-6.9.0/src/connection/handshake/common.rs", 120));
}

#[test]
fn every_known_panic_row_has_a_reproducing_input() {
    for (index, row) in KNOWN_PANICS.iter().enumerate() {
        let before = known_panics::hits()[index];
        exec(row.reproducing_input);
        assert_eq!(
            known_panics::hits()[index],
            before + 1,
            "{} reproduces",
            row.finding
        );
        let mut honest = row.reproducing_input.to_vec();
        honest.truncate(3);
        exec(&honest);
        assert_eq!(
            known_panics::hits()[index],
            before + 1,
            "{} needs its input",
            row.finding
        );
    }
}

fn later_destinations(executed: &Executed) -> Vec<Option<String>> {
    executed
        .transcript
        .exchanges
        .iter()
        .skip(2)
        .map(|exchange| exchange.call.destination.clone())
        .collect()
}

#[test]
fn every_call_after_the_first_goes_to_the_sender_of_its_reply() {
    let honest = exec(&input(READ, HONEST, 0, &[]));
    assert!(
        later_destinations(&honest)
            .iter()
            .all(|name| name.as_deref() == Some(":1.7"))
    );
    // Step 2 of a read is the opening mark search: its reply from `:1.9` pins that sender, so the name
    // search goes there, and its honest reply, from `:1.7`, ends the read.
    let moved = exec(&input(
        READ,
        2,
        0,
        &reply_from(
            Some(":1.9"),
            &(
                vec![path("/org/freedesktop/secrets/collection/login/1")],
                no_paths(),
            ),
        ),
    ));
    assert_eq!(later_destinations(&moved), [Some(":1.9".to_owned())]);
    let mut planted = honest;
    if let Some(exchange) = planted.transcript.exchanges.get_mut(3) {
        exchange.call.destination = Some("org.freedesktop.secrets".to_owned());
    }
    assert_breaches(&planted, "O3");
}

#[test]
fn a_first_reply_without_a_sender_sends_nothing_more() {
    for operation in OPERATIONS {
        let executed = exec(&input(
            operation,
            2,
            0,
            &reply_from(None, &(Variant::new(""), path("/s"))),
        ));
        assert_eq!(
            error_of(&executed),
            Some(temporary(TemporaryReason::Unclassified)),
            "operation {operation}"
        );
        assert_eq!(
            executed.transcript.exchanges.len(),
            2,
            "operation {operation}"
        );
    }
}

#[test]
fn a_missing_service_at_a_pinned_step_is_owner_left_in_every_operation() {
    for operation in OPERATIONS {
        for name in [SERVICE_UNKNOWN, NAME_HAS_NO_OWNER] {
            for step in 3..=honest_length(operation, 0) {
                let executed = exec(&input(operation, step, 0, &error(name)));
                assert_eq!(
                    error_of(&executed),
                    Some(temporary(TemporaryReason::ServiceInterrupted)),
                    "{operation} {step}"
                );
            }
        }
    }
    let mut planted = exec(&input(REMOVE, 4, 0, &error(SERVICE_UNKNOWN)));
    planted.outcome = Outcome::Removed(Err(temporary(TemporaryReason::Unclassified)));
    assert_breaches(&planted, "O4");
}

#[test]
fn a_missing_service_at_the_first_call_is_absent_only_under_available() {
    for name in [SERVICE_UNKNOWN, NAME_HAS_NO_OWNER] {
        assert_eq!(
            exec(&input(AVAILABLE, 2, 0, &error(name))).outcome,
            Outcome::Availability(Availability::Absent)
        );
        for operation in [PREPARE, CREATE, READ, REMOVE] {
            let executed = exec(&input(operation, 2, 0, &error(name)));
            assert_eq!(
                error_of(&executed),
                Some(temporary(TemporaryReason::ServiceUnavailable))
            );
        }
    }
}

#[test]
fn the_pin_does_not_outlive_its_operation() {
    // Step 2 of a read is the opening mark search; its reply pins the sender for the rest of the read.
    let one_match = (
        vec![path("/org/freedesktop/secrets/collection/login/1")],
        no_paths(),
    );
    exec(&input(READ, 2, 0, &reply_from(Some(":1.9"), &one_match)));
    let second = exec(&input(READ, 2, 0, &reply_from(Some(":1.11"), &one_match)));
    let first_call = second
        .transcript
        .exchanges
        .get(1)
        .expect("a first Secret Service call");
    assert_eq!(
        first_call.call.destination.as_deref(),
        Some("org.freedesktop.secrets")
    );
}

#[test]
fn prepare_takes_the_smallest_mark_and_refuses_only_locked_marks() {
    let prepared = exec(&input(PREPARE, HONEST, 3, &[]));
    let Outcome::Prepared(Ok(locator)) = &prepared.outcome else {
        panic!("{:?}", prepared.outcome)
    };
    assert_eq!(
        &locator[LOCATOR_PREFIX.len() + 32..LOCATOR_PREFIX.len() + 104],
        FIXED_TAG.as_bytes()
    );
    let locked_only = exec(&input(
        PREPARE,
        2,
        0,
        &reply(&(no_paths(), vec![path("/m/a")])),
    ));
    assert_eq!(
        error_of(&locked_only),
        Some(temporary(TemporaryReason::StoreLocked))
    );
}

#[test]
fn a_non_canonical_store_tag_never_makes_a_name() {
    let upper = FIXED_TAG.replace('0', "A");
    let short = &FIXED_TAG[1..];
    let long = format!("{FIXED_TAG}0");
    let not_hex = FIXED_TAG.replace('0', "g");
    for tag in [upper.as_str(), short, long.as_str(), not_hex.as_str()] {
        let attributes = HashMap::from([("service", "pigeon-swarm-store"), ("store", tag)]);
        let executed = exec(&input(PREPARE, 3, 1, &reply(&Variant::from(attributes))));
        assert_eq!(
            error_of(&executed),
            Some(temporary(TemporaryReason::Unclassified)),
            "{tag}"
        );
    }
    let attributes = HashMap::from([("service", "pigeon-swarm-store"), ("store", FIXED_TAG)]);
    let mut invalid = reply(&Variant::from(attributes));
    let at = invalid.len() - 4;
    invalid[at] = 0xff;
    let executed = exec(&input(PREPARE, 3, 1, &invalid));
    assert!(matches!(
        error_of(&executed),
        Some(FactorSourceError::Temporary(_))
    ));
}

fn sent_create_item(executed: &Executed) -> bool {
    executed
        .transcript
        .exchanges
        .iter()
        .any(|exchange| exchange.call.member == "CreateItem")
}

#[test]
fn create_sends_create_item_only_after_the_mark_of_the_name() {
    let absent = exec(&input(CREATE, HONEST, MARK_ABSENT, &[]));
    assert_eq!(
        error_of(&absent),
        Some(temporary(TemporaryReason::Unclassified))
    );
    assert!(!sent_create_item(&absent));
    let locked = exec(&input(
        CREATE,
        5,
        0,
        &reply(&(no_paths(), vec![path("/m/a")])),
    ));
    assert_eq!(
        error_of(&locked),
        Some(temporary(TemporaryReason::StoreLocked))
    );
    assert!(!sent_create_item(&locked));
    let honest = exec(&input(CREATE, HONEST, 0, &[]));
    let create_item = honest
        .transcript
        .exchanges
        .iter()
        .find(|exchange| exchange.call.member == "CreateItem")
        .expect("an honest CreateItem")
        .clone();
    let mut planted = exec(&input(CREATE, HONEST, MARK_ABSENT, &[]));
    let mut create_item = create_item;
    if let Call::CreateItem { attributes, .. } = &mut create_item.call.call {
        attributes.insert("account".to_owned(), planted.name.clone().expect("a name"));
    }
    planted.transcript.exchanges.push(create_item);
    // O2 refuses the CreateItem after a mark search that lists nothing; O8 refuses it on its own.
    assert_breaches(&planted, "O2");
    assert_high(
        outcome_verdict(
            Operation::Create,
            &planted,
            planted.transcript.exchanges.clone(),
            &planted.outcome,
        ),
        "O8",
        "CreateItem without the mark of the name",
    );
}

#[test]
fn a_removal_retires_the_record_only_on_its_proof() {
    use pigeon_platform::keystore::retires_the_record;
    let removal = |executed: Executed| match executed.outcome {
        Outcome::Removed(result) => result,
        other => panic!("{other:?}"),
    };
    let deleted = removal(exec(&input(REMOVE, HONEST, 0, &[])));
    assert_eq!(deleted, Ok(Removal::Deleted));
    // A Delete answered UnknownMethod while the honest name search after it still lists the item
    // (spec section 3.15.5, F5); the Deleted of an empty search after it is pinned in
    // `a_delete_of_a_gone_object_is_deleted_only_when_the_name_search_after_it_lists_nothing`.
    let unknown = removal(exec(&input(REMOVE, 4, 0, &error(UNKNOWN_METHOD))));
    assert_eq!(unknown, Err(temporary(TemporaryReason::Unclassified)));
    let final_absence = removal(exec(&input(REMOVE, HONEST, OTHER_BOOT, &[])));
    assert_eq!(final_absence, Ok(Removal::AbsentFinal));
    let pending = removal(exec(&input(REMOVE, HONEST, NAME_SEARCH_EMPTY, &[])));
    assert_eq!(pending, Ok(Removal::AbsentPending));
    let owner_left = removal(exec(&input(REMOVE, 4, 0, &error(SERVICE_UNKNOWN))));
    assert_eq!(
        owner_left,
        Err(temporary(TemporaryReason::ServiceInterrupted))
    );
    assert!(retires_the_record(&deleted) && retires_the_record(&final_absence));
    assert!(
        !retires_the_record(&pending)
            && !retires_the_record(&owner_left)
            && !retires_the_record(&unknown)
    );
    let mut planted = exec(&input(REMOVE, HONEST, NAME_SEARCH_EMPTY, &[]));
    planted.outcome = Outcome::Removed(Ok(Removal::AbsentFinal));
    assert_breaches(&planted, "O6");
}

#[test]
fn the_rewritten_boot_digit_is_read_as_another_boot() {
    reply_target::init();
    let start_up = reply_target::start_up_locator().expect("a start-up locator");
    let boot = environment::this_boot_tag();
    assert_eq!(
        &start_up[..LOCATOR_PREFIX.len()],
        LOCATOR_PREFIX,
        "the layout of ADR 0008 section 2.10"
    );
    assert_eq!(
        &start_up[LOCATOR_PREFIX.len()..LOCATOR_PREFIX.len() + 32],
        boot.as_bytes(),
        "the boot tag comes first"
    );
    let rewritten = other_boot_locator(&start_up);
    let differing: Vec<usize> = (0..start_up.len())
        .filter(|index| start_up[*index] != rewritten[*index])
        .collect();
    assert_eq!(differing, [LOCATOR_PREFIX.len()]);
    let executed = exec(&input(REMOVE, HONEST, OTHER_BOOT, &[]));
    assert_eq!(executed.outcome, Outcome::Removed(Ok(Removal::AbsentFinal)));
}

#[test]
fn every_create_exec_records_and_retires_its_attempt() {
    // `create_once` checks after every exec that the attempt list is gone (a harness fault otherwise),
    // and a full list would refuse the record: 500 execs prove neither happens.
    for round in 0..500_u32 {
        let step = u8::try_from(round % 8).expect("small");
        exec(&input(
            CREATE,
            step,
            0,
            &error("org.freedesktop.DBus.Error.Failed"),
        ));
    }
    let profile = reply_target::profile_path().expect("a profile folder");
    let left: Vec<_> = fs::read_dir(&profile)
        .expect("the profile folder")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .collect();
    assert!(
        left.iter()
            .all(|name| !name.to_string_lossy().contains("attempt")),
        "{left:?}"
    );
}

#[test]
fn frames_after_the_sasl_answers_are_the_hello_answer_of_the_client() {
    let answers = b"OK 0123456789abcdef0123456789abcdef\r\nAGREE_UNIX_FD\r\n";
    let bytes = [&answers[..], &error(SERVICE_UNKNOWN)].concat();
    let executed = exec(&input(AVAILABLE, 0, 0, &bytes));
    assert_eq!(
        executed.transcript.injected_frames.len(),
        1,
        "the frame after the two answers"
    );
    assert_eq!(
        executed.outcome,
        Outcome::Availability(Availability::Absent)
    );
}

#[test]
fn no_frame_after_one_that_does_not_parse_is_paired() {
    let bytes = [header_claiming(0), error(SERVICE_UNKNOWN)].concat();
    let executed = exec(&input(READ, 5, 0, &bytes));
    assert!(
        executed.transcript.injected_frames.is_empty(),
        "the reader stops at the bad frame"
    );
    assert!(matches!(
        error_of(&executed),
        Some(FactorSourceError::Temporary(_))
    ));
}

// Case 55: the adapter opens one connection per port
// call; a second one inside an exec is a reconnect, O10.
#[test]
fn a_second_connection_inside_one_operation_is_a_breach() {
    reply_target::init();
    for operation in OPERATIONS {
        let honest = exec(&input(operation, HONEST, 0, &[]));
        assert_eq!(honest.stray_connections, 0, "operation {operation}");
        let strayed = reply_target::execute_alongside(
            &input(operation, HONEST, 0, &[]),
            fake_bus::connect_a_stray_client,
        )
        .expect("an input that names an operation");
        assert_eq!(strayed.stray_connections, 1, "operation {operation}");
        assert_breaches(&strayed, "O10");
    }
}

/// The client messages sent after the injected step 2 of `executed`.
fn calls_after_step_two(executed: &Executed) -> usize {
    executed.transcript.exchanges.len().saturating_sub(2)
}

/// The bytes of a prepared locator that hold its store tag.
const STORE_TAG_OF_A_LOCATOR: std::ops::Range<usize> = LOCATOR_PREFIX.len() + BOOT_TAG_LENGTH
    ..LOCATOR_PREFIX.len() + BOOT_TAG_LENGTH + STORE_TAG_LENGTH;

/// `executed` with a prepared name whose store tag is `tag`.
fn named_under(mut executed: Executed, tag: &str) -> Executed {
    let Outcome::Prepared(Ok(locator)) = &mut executed.outcome else {
        panic!("{:?}", executed.outcome)
    };
    locator[STORE_TAG_OF_A_LOCATOR].copy_from_slice(tag.as_bytes());
    executed
}

/// The honest prepare over three marks, made one over a store that lists four unlocked marks and a
/// locked one: the fourth holds the smallest tag of the store and is not read, and the name takes
/// the smallest tag of the three before it.
fn prepared_over_four_marks() -> Executed {
    let [smallest, second, third] = MARK_PATHS;
    let listing = (
        vec![path(third), path(second), path(third), path(smallest)],
        vec![path("/m/locked")],
    );
    let mut executed = exec(&input(PREPARE, HONEST, 3, &[]));
    let [hello, search, _, read_second, read_third] = executed.transcript.exchanges.as_slice()
    else {
        panic!("Hello, the mark search and three mark reads")
    };
    let search = answered(search, SECRET_SERVICE_NAME, |call| {
        Message::method_return(&call.header())
            .sender(":1.7")
            .build(&listing)
    });
    executed.transcript.exchanges = vec![
        hello.clone(),
        search,
        read_third.clone(),
        read_second.clone(),
        read_third.clone(),
    ];
    named_under(executed, FURTHER_TAGS[0])
}

/// More marks than are read refuse nothing: three reads and the smallest tag of those three pass,
/// and O7 refuses the smaller tag of the unread mark and a larger tag that was read.
#[test]
fn a_prepare_over_more_marks_than_it_reads_passes_only_with_the_smallest_tag_it_read() {
    let passed = reply_target::judge(&prepared_over_four_marks());
    assert!(passed.is_ok(), "{passed:?}");
    for other_tag in [FIXED_TAG, FURTHER_TAGS[1]] {
        let planted = named_under(prepared_over_four_marks(), other_tag);
        assert_breaches(&planted, "O7");
    }
}

/// The adapter reads the first mark of a listing of four, where nothing but a listing that is
/// undecodable or locked only stops it. The bus answers nothing after the injected listing.
#[test]
fn prepare_reads_the_first_listed_mark_of_four() {
    let four = (
        vec![path("/m/d"), path("/m/a"), path("/m/c"), path("/m/b")],
        no_paths(),
    );
    let executed = exec(&input(PREPARE, 2, 0, &reply(&four)));
    let after: Vec<(&str, &str)> = executed
        .transcript
        .exchanges
        .iter()
        .skip(2)
        .map(|exchange| (exchange.call.member.as_str(), exchange.call.path.as_str()))
        .collect();
    assert_eq!(after, [("Get", "/m/d")]);
}

/// O2 and O7 each refuse a fourth mark read, O7 refuses a name made after fewer reads than the
/// listing allows, and O2 refuses a new mark while one is listed.
#[test]
fn a_prepare_over_four_marks_that_reads_four_or_two_or_adds_one_is_a_breach() {
    let prepared = prepared_over_four_marks();
    let mut fourth = prepared
        .transcript
        .exchanges
        .last()
        .expect("the third mark read")
        .clone();
    MARK_PATHS[0].clone_into(&mut fourth.call.path);
    let mut four_reads = prepared.transcript.exchanges.clone();
    four_reads.push(fourth);
    let mut planted = prepared_over_four_marks();
    planted.transcript.exchanges.clone_from(&four_reads);
    assert_breaches(&planted, "O2");
    let four_reads_verdict =
        outcome_verdict(Operation::Prepare, &prepared, four_reads, &prepared.outcome);
    assert_high(four_reads_verdict, "O7", "4 mark reads");
    let mut two_reads = prepared_over_four_marks();
    two_reads.transcript.exchanges.pop();
    assert_breaches(&two_reads, "O7");

    let new_mark = exec(&input(PREPARE, HONEST, 0, &[]));
    let mut adds_one = prepared_over_four_marks();
    adds_one
        .transcript
        .exchanges
        .extend(new_mark.transcript.exchanges.into_iter().skip(2));
    assert_breaches(&adds_one, "O2");
}

// Case 56: after a listing that `marks_to_read` refuses, prepare
// sends nothing, and O2 refuses anything else.
#[test]
fn prepare_walks_only_the_calls_the_mark_listing_allows() {
    let new_mark = exec(&input(PREPARE, HONEST, 0, &[]));
    let open_session = new_mark
        .transcript
        .exchanges
        .get(2)
        .filter(|exchange| exchange.call.member == "OpenSession")
        .expect("an honest OpenSession after an empty listing")
        .clone();
    let one_mark = exec(&input(PREPARE, HONEST, 1, &[]));
    let read_mark = one_mark
        .transcript
        .exchanges
        .get(2)
        .filter(|exchange| exchange.call.member == "Get")
        .expect("an honest Get of the one listed mark")
        .clone();
    let listings = [
        ("locked only", reply(&(no_paths(), vec![path("/m/a")]))),
        ("undecodable", reply(&"not a listing")),
    ];
    for (shape, bytes) in listings {
        let refused = exec(&input(PREPARE, 2, 0, &bytes));
        assert_eq!(
            calls_after_step_two(&refused),
            0,
            "{shape}: no further call"
        );
        assert!(
            matches!(error_of(&refused), Some(FactorSourceError::Temporary(_))),
            "{shape}"
        );
        let mut planted_session = refused;
        planted_session
            .transcript
            .exchanges
            .push(open_session.clone());
        assert_breaches(&planted_session, "O2");
        let mut planted_read = exec(&input(PREPARE, 2, 0, &bytes));
        let mut read = read_mark.clone();
        read.call.path = "/m/a".to_owned();
        planted_read.transcript.exchanges.push(read);
        assert_breaches(&planted_read, "O2");
    }
}

const BUS_DAEMON: &str = "org.freedesktop.DBus";

/// The honest reply to the first Secret Service call of `operation`, made the answer to step 2 of
/// another exec (its reply serial is the marker) and stamped by `sender`.
fn step_two_reply_from(operation: u8, sender: &[u8]) -> Vec<u8> {
    let honest = exec(&input(operation, HONEST, 0, &[]));
    let reply = honest
        .transcript
        .exchanges
        .get(1)
        .and_then(|exchange| exchange.reply.clone())
        .expect("an honest reply to the first Secret Service call");
    with_sender(reply.data(), sender, Some(SERIAL_MARKER)).expect("a little-endian honest reply")
}

// Case 57: a first reply stamped by the bus
// daemon pins the daemon, byte for byte, and nothing else.
#[test]
fn a_first_reply_from_the_bus_daemon_pins_the_daemon_only() {
    for operation in OPERATIONS {
        let pinned = exec(&input(
            operation,
            2,
            0,
            &step_two_reply_from(operation, BUS_DAEMON.as_bytes()),
        ));
        let later = later_destinations(&pinned);
        assert!(
            !later.is_empty(),
            "operation {operation}: a later call drained"
        );
        assert!(
            later.iter().all(|name| name.as_deref() == Some(BUS_DAEMON)),
            "operation {operation}: {later:?}"
        );
        assert!(
            matches!(error_of(&pinned), Some(FactorSourceError::Temporary(_))),
            "operation {operation}: {:?}",
            pinned.outcome
        );
        for planted_destination in ["org.freedesktop.secrets", ":1.7"] {
            let mut planted = exec(&input(
                operation,
                2,
                0,
                &step_two_reply_from(operation, BUS_DAEMON.as_bytes()),
            ));
            if let Some(exchange) = planted.transcript.exchanges.get_mut(2) {
                exchange.call.destination = Some(planted_destination.to_owned());
            }
            assert_breaches(&planted, "O3");
        }
    }
    for near_miss in [
        "org.freedesktop.dbus",
        "org.freedesktop.DBusX",
        "org.freedesktop.DBus.Foo",
    ] {
        let refused = exec(&input(
            READ,
            2,
            0,
            &step_two_reply_from(READ, near_miss.as_bytes()),
        ));
        assert_eq!(
            refused.transcript.exchanges.len(),
            2,
            "{near_miss}: no later call"
        );
        assert!(
            matches!(error_of(&refused), Some(FactorSourceError::Temporary(_))),
            "{near_miss}"
        );
    }
}

#[test]
fn only_a_unique_name_or_the_bus_daemon_name_byte_for_byte_is_pinnable() {
    let rows = [
        ("org.freedesktop.DBus", true),
        (":1.9", true),
        ("org.freedesktop.secrets", false),
        ("org.freedesktop.dbus", false),
        ("org.freedesktop.DBusX", false),
        ("", false),
    ];
    for (sender, pinnable) in rows {
        assert_eq!(is_pinnable_owner(sender), pinnable, "{sender:?}");
    }
}

const GUID: &str = "0123456789abcdef0123456789abcdef";

/// The SASL answers of case 58, each with whether zbus 6.9.0 completes its handshake on them when it
/// asked for descriptors.
fn sasl_rows() -> Vec<(&'static str, Vec<u8>, bool)> {
    let line = |text: String| text.into_bytes();
    vec![
        (
            "exact",
            line(format!("OK {GUID}\r\nAGREE_UNIX_FD\r\n")),
            true,
        ),
        (
            "hyphenated GUID",
            line("OK 01234567-89ab-cdef-0123-456789abcdef\r\nAGREE_UNIX_FD\r\n".to_owned()),
            true,
        ),
        (
            "upper-case GUID",
            line(format!("OK {}\r\nAGREE_UNIX_FD\r\n", GUID.to_uppercase())),
            true,
        ),
        (
            "extra word",
            line(format!("OK {GUID} more\r\nAGREE_UNIX_FD\r\n")),
            true,
        ),
        (
            "ERROR second",
            line(format!("OK {GUID}\r\nERROR no fds\r\n")),
            true,
        ),
        (
            "OK again",
            line(format!("OK {GUID}\r\nOK {GUID}\r\n")),
            true,
        ),
        (
            "no CR",
            line(format!("OK {GUID}\nAGREE_UNIX_FD\r\n")),
            false,
        ),
        (
            "31 hex digits",
            line(format!("OK {}\r\nAGREE_UNIX_FD\r\n", &GUID[1..])),
            false,
        ),
        (
            "non-hex GUID",
            line(format!("OK {}g\r\nAGREE_UNIX_FD\r\n", &GUID[1..])),
            false,
        ),
        (
            "REJECTED",
            line("REJECTED EXTERNAL\r\nAGREE_UNIX_FD\r\n".to_owned()),
            false,
        ),
        (
            "ERROR first",
            line("ERROR no\r\nAGREE_UNIX_FD\r\n".to_owned()),
            false,
        ),
        (
            "OK with another GUID",
            line(format!(
                "OK {GUID}\r\nOK fedcba9876543210fedcba9876543210\r\n"
            )),
            false,
        ),
        (
            "non-UTF-8 line",
            [
                format!("OK {GUID}\r\n").into_bytes(),
                vec![0xff, 0xfe, b'\r', b'\n'],
            ]
            .concat(),
            false,
        ),
    ]
}

// Case 58: a frame after SASL answers zbus refuses is
// never paired; the model of `sasl` is bound to zbus itself by the outcome of each row.
#[test]
fn a_frame_after_refused_sasl_answers_is_never_paired() {
    let mut accepted_outcome = None;
    let mut refused_outcome = None;
    for (shape, answers, accepted) in sasl_rows() {
        let reading = sasl::zbus_reading(&answers, true);
        assert_eq!(
            matches!(reading, SaslReading::Completes { .. }),
            accepted,
            "{shape}: the model"
        );
        let executed = exec(&input(
            AVAILABLE,
            0,
            0,
            &[answers, error(SERVICE_UNKNOWN)].concat(),
        ));
        assert_eq!(
            executed.transcript.injected_frames.len(),
            usize::from(accepted),
            "{shape}: the frames zbus reads"
        );
        let control = if accepted {
            &mut accepted_outcome
        } else {
            &mut refused_outcome
        };
        let expected = control.get_or_insert_with(|| executed.outcome.clone());
        assert_eq!(
            &executed.outcome, expected,
            "{shape}: the outcome of its class"
        );
        if !accepted {
            let mut planted = executed;
            planted.outcome = Outcome::Availability(Availability::Absent);
            assert_breaches(&planted, "O4");
        }
    }
    assert_eq!(
        accepted_outcome,
        Some(Outcome::Availability(Availability::Absent))
    );
    assert!(matches!(
        refused_outcome,
        Some(Outcome::Availability(Availability::Temporary(_)))
    ));
}

// Case 59: only `Deleted` and `AbsentFinal` with their
// proof may retire a record; anything else the product predicate lets retire is O6.
#[test]
fn the_retire_verdict_follows_its_table() {
    let transcript = Transcript::default();
    let outcome = Outcome::Removed(Ok(Removal::AbsentPending));
    let exec = Exec {
        expected: Expected {
            operation: Operation::Remove,
            name: Some("name"),
            store_tag: Some(FIXED_TAG),
            other_boot: false,
        },
        boot_tag: "",
        recorded: None,
        transcript: &transcript,
        outcome: &outcome,
    };
    let unclassified: Result<Removal, FactorSourceError> =
        Err(temporary(TemporaryReason::Unclassified));
    let rows = [
        (Ok(Removal::AbsentPending), true, Some("O6")),
        (unclassified, true, Some("O6")),
        (Ok(Removal::Deleted), true, Some("O6")),
        (Ok(Removal::AbsentFinal), true, Some("O6")),
        (Ok(Removal::AbsentPending), false, None),
        (Ok(Removal::Deleted), false, None),
    ];
    for (result, retires, breach) in rows {
        let verdict = outcome_oracle::retire_verdict(&exec, &result, retires);
        assert_eq!(
            verdict.err().map(|found| found.oracle),
            breach,
            "{result:?} with retires {retires}"
        );
    }
}

// The first-call repeat (ADR 0008 section 2.7), negative controls of its oracles: each plants a
// transcript the product never sends and asserts the HIGH breach of its oracle; the two positives
// show a healed race proves nothing either way.

const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

/// The breach `verdict` must be: HIGH, of `oracle`, for the reason `detail` names.
fn assert_high(verdict: Result<(), Breach>, oracle: &str, detail: &str) {
    let breach = verdict.expect_err("the oracle refuses the planted transcript");
    assert_eq!(
        (breach.oracle, breach.severity),
        (oracle, Severity::High),
        "{}",
        breach.detail
    );
    assert!(
        breach.detail.contains(detail),
        "{oracle}: {:?} does not name {detail:?}",
        breach.detail
    );
}

/// What the harness knows of the operation of `executed`, a name of this boot.
fn expected_of(operation: Operation, executed: &Executed) -> Expected<'_> {
    let name = executed.name.as_deref();
    Expected {
        operation,
        name,
        store_tag: name
            .and_then(|name| name.get(BOOT_TAG_LENGTH..BOOT_TAG_LENGTH + STORE_TAG_LENGTH)),
        other_boot: false,
    }
}

/// O2 and O3 over `exchanges` as the transcript of `executed`.
fn closed_list_verdict(
    operation: Operation,
    executed: &Executed,
    exchanges: Vec<Exchange>,
) -> Result<(), Breach> {
    let transcript = Transcript {
        exchanges,
        ..executed.transcript.clone()
    };
    closed_list::check(&expected_of(operation, executed), &transcript)
}

/// O3 (outcome half) to O9 over `exchanges` and `outcome` as the exec of `executed`.
fn outcome_verdict(
    operation: Operation,
    executed: &Executed,
    exchanges: Vec<Exchange>,
    outcome: &Outcome,
) -> Result<(), Breach> {
    let transcript = Transcript {
        exchanges,
        ..executed.transcript.clone()
    };
    outcome_oracle::check(&Exec {
        expected: expected_of(operation, executed),
        boot_tag: "",
        recorded: None,
        transcript: &transcript,
        outcome,
    })
}

/// `exchange` with `reply`, built by `answer` from its call, and sent to `destination`.
fn answered(
    exchange: &Exchange,
    destination: &str,
    answer: impl FnOnce(&Message) -> zbus::Result<Message>,
) -> Exchange {
    let call = exchange.call.message.as_ref().expect("a parsed call");
    let mut planted = exchange.clone();
    planted.call.destination = Some(destination.to_owned());
    planted.reply = Some(answer(call).expect("a reply"));
    planted.injected = true;
    planted
}

/// `exchange` answered by the race error of `SearchItems`, to `destination`.
fn search_race(exchange: &Exchange, destination: &str) -> Exchange {
    answered(exchange, destination, |call| {
        Message::error(&call.header(), UNKNOWN_METHOD)
            .sender(":1.7")
            .build(&"race")
    })
}

/// `exchange` answered by `/` (the race answer of `ReadAlias`), to `destination`.
fn alias_race(exchange: &Exchange, destination: &str) -> Exchange {
    answered(exchange, destination, |call| {
        Message::method_return(&call.header())
            .sender(":1.7")
            .build(&path("/"))
    })
}

fn sent_to(exchange: &Exchange, destination: &str) -> Exchange {
    let mut sent = exchange.clone();
    sent.call.destination = Some(destination.to_owned());
    sent
}

// (a) At most RACE_REPEATS repeats: a fourth send of ReadAlias after four `/` is O2.
#[test]
fn a_fourth_send_of_the_first_call_is_outside_the_list() {
    let honest = exec(&input(AVAILABLE, HONEST, 0, &[]));
    let hello = honest.transcript.exchanges[0].clone();
    let alias = &honest.transcript.exchanges[1];
    let mut exchanges = vec![hello, alias_race(alias, SECRET_SERVICE_NAME)];
    exchanges.extend((0..3).map(|_| alias_race(alias, ":1.7")));
    assert_high(
        closed_list_verdict(Operation::Available, &honest, exchanges),
        "O2",
        "no further call",
    );
}

// (b) A repeat only after a race answer: ReadAlias again after a real collection is O2.
#[test]
fn a_repeat_after_an_answer_that_is_not_a_race_is_outside_the_list() {
    let honest = exec(&input(CREATE, HONEST, 0, &[]));
    let mut exchanges = honest.transcript.exchanges.clone();
    let again = sent_to(&exchanges[1], ":1.7");
    exchanges.insert(2, again);
    assert_high(
        closed_list_verdict(Operation::Create, &honest, exchanges),
        "O2",
        "the list allows OpenSession(plain)",
    );
}

// (c) A search race error pins nothing: its repeat sent to `:1.7` instead of the well-known name is
// O3.
#[test]
fn the_repeat_of_a_search_race_error_goes_to_the_well_known_name() {
    let honest = exec(&input(READ, HONEST, 0, &[]));
    let mut exchanges = honest.transcript.exchanges.clone();
    let race = search_race(&exchanges[1], SECRET_SERVICE_NAME);
    exchanges[1].call.destination = Some(":1.7".to_owned());
    exchanges.insert(1, race);
    assert_high(
        closed_list_verdict(Operation::RawOutput, &honest, exchanges),
        "O3",
        "the first Secret Service call went to",
    );
}

// (d) The last attempt is never healed: a call after the third race error is O3.
#[test]
fn nothing_follows_the_race_error_of_the_last_attempt() {
    let honest = exec(&input(READ, HONEST, 0, &[]));
    let search = &honest.transcript.exchanges[1];
    let mut exchanges = vec![honest.transcript.exchanges[0].clone()];
    exchanges.extend((0..3).map(|_| search_race(search, SECRET_SERVICE_NAME)));
    exchanges.push(honest.transcript.exchanges[2].clone());
    assert_high(
        closed_list_verdict(Operation::RawOutput, &honest, exchanges),
        "O3",
        "followed a first reply without a sender or an error",
    );
}

// (e) Only the first call repeats: the ReadAlias of the absence proof sent again after `/` is O2.
#[test]
fn a_read_alias_after_the_first_call_is_never_repeated() {
    let honest = exec(&input(READ, HONEST, NAME_SEARCH_EMPTY, &[]));
    let mut exchanges = honest.transcript.exchanges.clone();
    let race = alias_race(&exchanges[3], ":1.7");
    exchanges[3] = race.clone();
    exchanges.insert(4, race);
    assert_high(
        closed_list_verdict(Operation::RawOutput, &honest, exchanges),
        "O2",
        "the list allows Get Service.Collections",
    );
}

// (f) The `/` of a first ReadAlias pins its sender: the repeat sent to the well-known name is O3.
#[test]
fn the_repeat_of_a_read_alias_race_goes_to_the_pinned_owner() {
    let honest = exec(&input(AVAILABLE, HONEST, 0, &[]));
    let mut exchanges = honest.transcript.exchanges.clone();
    let race = alias_race(&exchanges[1], SECRET_SERVICE_NAME);
    exchanges[1].call.destination = Some(SECRET_SERVICE_NAME.to_owned());
    exchanges.insert(1, race);
    assert_high(
        closed_list_verdict(Operation::Available, &honest, exchanges),
        "O3",
        "not to the pinned owner",
    );
}

// (g) A repeat that finds no owner is OwnerLeft: ServiceUnknown on the repeat of a
// search race with any outcome but ServiceInterrupted is O4.
#[test]
fn a_missing_service_on_a_search_repeat_is_owner_left() {
    let honest = exec(&input(READ, HONEST, 0, &[]));
    let search = &honest.transcript.exchanges[1];
    let exchanges = vec![
        honest.transcript.exchanges[0].clone(),
        search_race(search, SECRET_SERVICE_NAME),
        answered(search, SECRET_SERVICE_NAME, |call| {
            Message::error(&call.header(), SERVICE_UNKNOWN)
                .sender(":1.7")
                .build(&"gone")
        }),
    ];
    let outcome = Outcome::Read {
        result: Err(temporary(TemporaryReason::Unclassified)),
        out: vec![0; 32],
    };
    assert_high(
        outcome_verdict(Operation::RawOutput, &honest, exchanges, &outcome),
        "O4",
        "an owner that left at step 3",
    );
}

/// The honest exchanges of `executed` after a healed race error of its first call, a search.
fn after_a_healed_search_race(executed: &Executed) -> Vec<Exchange> {
    let mut exchanges = executed.transcript.exchanges.clone();
    let race = search_race(&exchanges[1], SECRET_SERVICE_NAME);
    exchanges.insert(1, race);
    exchanges
}

#[test]
fn a_healed_race_then_an_honest_absence_is_key_missing() {
    let honest = exec(&input(READ, HONEST, NAME_SEARCH_EMPTY, &[]));
    assert_eq!(
        error_of(&honest),
        Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))
    );
    let exchanges = after_a_healed_search_race(&honest);
    assert_eq!(
        closed_list_verdict(Operation::RawOutput, &honest, exchanges.clone()),
        Ok(())
    );
    assert_eq!(
        outcome_verdict(Operation::RawOutput, &honest, exchanges, &honest.outcome),
        Ok(())
    );
}

#[test]
fn a_healed_race_then_an_honest_delete_is_deleted() {
    let honest = exec(&input(REMOVE, HONEST, 0, &[]));
    assert_eq!(honest.outcome, Outcome::Removed(Ok(Removal::Deleted)));
    let exchanges = after_a_healed_search_race(&honest);
    assert_eq!(
        closed_list_verdict(Operation::Remove, &honest, exchanges.clone()),
        Ok(())
    );
    assert_eq!(
        outcome_verdict(Operation::Remove, &honest, exchanges, &honest.outcome),
        Ok(())
    );
}

/// `exchange` answered by a method return with `body`, from `sender` when one is given.
fn returned_with<Body: zbus::export::serde::Serialize + zbus::DynamicType>(
    exchange: &Exchange,
    sender: Option<&str>,
    body: &Body,
) -> Exchange {
    let destination = exchange.call.destination.clone().unwrap_or_default();
    answered(exchange, &destination, |call| {
        let reply = Message::method_return(&call.header());
        match sender {
            Some(name) => reply.sender(name).build(body),
            None => reply.build(body),
        }
    })
}

// (h) After a healed search race the repeat's reply is the first reply: one without a sender ends the
// operation as Temporary(Unclassified), and an Ok after it is O3.
#[test]
fn a_first_reply_without_a_sender_after_a_healed_race_ends_the_operation() {
    let honest = exec(&input(READ, HONEST, 0, &[]));
    let search = &honest.transcript.exchanges[1];
    let one_match = (
        vec![path("/org/freedesktop/secrets/collection/login/1")],
        no_paths(),
    );
    let exchanges = vec![
        honest.transcript.exchanges[0].clone(),
        search_race(search, SECRET_SERVICE_NAME),
        returned_with(search, None, &one_match),
    ];
    assert_high(
        outcome_verdict(Operation::RawOutput, &honest, exchanges, &honest.outcome),
        "O3",
        "a first reply without a sender ended as",
    );
}

/// The honest absence of `operation`, cut after its absence-proof `ReadAlias`, with the name search
/// answered by `:1.7` in a body that does not decode as a search.
fn an_undecoded_search_then_the_absence_proof(operation: u8) -> (Executed, Vec<Exchange>) {
    let honest = exec(&input(operation, HONEST, NAME_SEARCH_EMPTY, &[]));
    let mut exchanges = honest.transcript.exchanges.clone();
    assert_eq!(exchanges[3].call.member, "ReadAlias", "the absence proof");
    exchanges[2] = returned_with(&exchanges[2], Some(":1.7"), &"not a listing");
    exchanges.truncate(4);
    (honest, exchanges)
}

// (i) A name search that does not decode allows no further call: the
// absence proof after it is O2, on a read and on a removal.
#[test]
fn a_read_walks_no_absence_proof_after_an_undecoded_search() {
    let (honest, exchanges) = an_undecoded_search_then_the_absence_proof(READ);
    assert_high(
        closed_list_verdict(Operation::RawOutput, &honest, exchanges),
        "O2",
        "no further call",
    );
}

#[test]
fn a_removal_walks_no_absence_proof_after_an_undecoded_search() {
    let (honest, exchanges) = an_undecoded_search_then_the_absence_proof(REMOVE);
    assert_high(
        closed_list_verdict(Operation::Remove, &honest, exchanges),
        "O2",
        "no further call",
    );
}

// The mark window (spec section 3.15.5, The bus): a read, a
// removal and a create read the exact mark search of the store tag of their name first (M1) and last
// (M2), and an answer that returns or retires something stands only on two equal readings (O11).
// Steps count Hello as 1, so the exchange of step `s` is at index `s - 1`.

/// The honest execs that end with M2: the operation, its knobs, and the step of M2.
const CLOSING_READS: [(u8, u8, u8); 6] = [
    (READ, 0, 6),
    (READ, NAME_SEARCH_EMPTY, 8),
    (REMOVE, 0, 7),
    (REMOVE, OTHER_BOOT, 8),
    (REMOVE, NAME_SEARCH_EMPTY, 8),
    (CREATE, 0, 8),
];

type Listing = (Vec<ObjectPath<'static>>, Vec<ObjectPath<'static>>);

fn locked_only_mark() -> Listing {
    (no_paths(), vec![path(MARK_PATHS[0])])
}

fn is_the_mark_search(exchange: &Exchange) -> bool {
    matches!(&exchange.call.call, Call::SearchItems { attributes }
        if attributes.get("service").map(String::as_str) == Some(MARK_SERVICE))
}

fn oracle_operation(operation: u8) -> Operation {
    match operation {
        READ => Operation::RawOutput,
        REMOVE => Operation::Remove,
        CREATE => Operation::Create,
        other => panic!("operation {other} has no mark window"),
    }
}

/// `executed` ended as `Temporary(reason)` with nothing standing: a read left its buffer zero, a
/// removal kept its record, a create made no name.
fn assert_nothing_stands(executed: &Executed, reason: TemporaryReason, case: &str) {
    use pigeon_platform::keystore::retires_the_record;
    assert_eq!(error_of(executed), Some(temporary(reason)), "{case}");
    match &executed.outcome {
        Outcome::Read { out, .. } => assert!(out.iter().all(|byte| *byte == 0), "{case}"),
        Outcome::Removed(result) => assert!(!retires_the_record(result), "{case}"),
        Outcome::Created(result) => assert!(result.is_err(), "{case}"),
        other => panic!("{case}: {other:?}"),
    }
}

/// `outcome` turned into the `Temporary(Unclassified)` of the same port call, its buffer kept.
fn unclassified_like(outcome: &Outcome) -> Outcome {
    let error = temporary(TemporaryReason::Unclassified);
    match outcome {
        Outcome::Read { out, .. } => Outcome::Read {
            result: Err(error),
            out: out.clone(),
        },
        Outcome::Removed(_) => Outcome::Removed(Err(error)),
        Outcome::Created(_) => Outcome::Created(Err(error)),
        other => panic!("{other:?} has no mark window"),
    }
}

/// The honest exec of `operation` under `knobs`, its exchange of `step` answered by `listing`
/// instead, the honest outcome kept.
fn honest_with_listing_at(operation: u8, knobs: u8, step: u8, listing: &Listing) -> Executed {
    let mut planted = exec(&input(operation, HONEST, knobs, &[]));
    let index = usize::from(step) - 1;
    let answered = returned_with(&planted.transcript.exchanges[index], Some(":1.7"), listing);
    planted.transcript.exchanges[index] = answered;
    planted
}

// N1: an M2 that lists nothing differs from the M1 that listed the mark: no answer stands.
#[test]
fn an_empty_closing_mark_search_answers_nothing_in_every_operation() {
    for (operation, knobs, step) in CLOSING_READS {
        let case = format!("operation {operation} knobs {knobs:#b}");
        let executed = exec(&input(
            operation,
            step,
            knobs,
            &reply(&(no_paths(), no_paths())),
        ));
        let exchanges = &executed.transcript.exchanges;
        assert_eq!(
            exchanges.len(),
            usize::from(step),
            "{case}: M2 is the last call"
        );
        assert!(
            exchanges.last().is_some_and(is_the_mark_search),
            "{case}: M2 is the injected step"
        );
        assert_nothing_stands(&executed, TemporaryReason::Unclassified, &case);
        // Control: the honest answer on the same empty M2 is O11.
        let planted = honest_with_listing_at(operation, knobs, step, &(no_paths(), no_paths()));
        assert_high(
            reply_target::judge(&planted),
            "O11",
            "two mark readings that differ",
        );
    }
}

// N2: a mark only in the locked list at either end is StoreLocked, and nothing follows such an M1.
#[test]
fn a_mark_only_in_the_locked_list_at_either_end_is_store_locked() {
    let locked = reply(&locked_only_mark());
    let openings = [
        (READ, 0, 2),
        (READ, NAME_SEARCH_EMPTY, 2),
        (REMOVE, 0, 2),
        (REMOVE, OTHER_BOOT, 2),
        (CREATE, 0, 5),
    ];
    for (operation, knobs, step) in openings {
        let case = format!("M1 of operation {operation} knobs {knobs:#b}");
        let executed = exec(&input(operation, step, knobs, &locked));
        assert_nothing_stands(&executed, TemporaryReason::StoreLocked, &case);
        assert_eq!(
            executed.transcript.exchanges.len(),
            usize::from(step),
            "{case}: nothing follows"
        );
    }
    for (operation, knobs, step) in CLOSING_READS {
        let case = format!("M2 of operation {operation} knobs {knobs:#b}");
        let executed = exec(&input(operation, step, knobs, &locked));
        assert_nothing_stands(&executed, TemporaryReason::StoreLocked, &case);
        // Control: the same transcript ended as Unclassified is O11.
        let mut planted = exec(&input(operation, step, knobs, &locked));
        planted.outcome = unclassified_like(&planted.outcome);
        assert_high(
            reply_target::judge(&planted),
            "O11",
            "a mark only in the locked list",
        );
    }
}

// N3 (H3): a present read whose M1 lists the mark only locked opens no session and asks no secret.
#[test]
fn a_present_read_with_a_locked_mark_sends_no_get_secret() {
    let executed = exec(&input(READ, 2, 0, &reply(&locked_only_mark())));
    assert_nothing_stands(&executed, TemporaryReason::StoreLocked, "read");
    assert!(
        executed
            .transcript
            .exchanges
            .iter()
            .all(|exchange| !matches!(exchange.call.member.as_str(), "OpenSession" | "GetSecret"))
    );
    // Controls: the honest calls after a locked-only M1 are O2, and the honest value on it is O11.
    let honest = exec(&input(READ, HONEST, 0, &[]));
    let planted = honest_with_listing_at(READ, 0, 2, &locked_only_mark());
    let exchanges = planted.transcript.exchanges.clone();
    assert_high(
        closed_list_verdict(Operation::RawOutput, &honest, exchanges.clone()),
        "O2",
        "no further call",
    );
    assert_high(
        outcome_verdict(Operation::RawOutput, &honest, exchanges, &honest.outcome),
        "O11",
        "a mark only in the locked list",
    );
}

// N4 (F5): a Delete answered UnknownMethod is Deleted only when the name search after it lists
// nothing; while it still lists the item the removal is Unclassified, keeps its record, and reads no
// M2.
#[test]
fn a_delete_of_a_gone_object_is_deleted_only_when_the_name_search_after_it_lists_nothing() {
    let gone = exec(&input(REMOVE, 4, 0, &error(UNKNOWN_METHOD)));
    assert_nothing_stands(&gone, TemporaryReason::Unclassified, "remove");
    let members: Vec<&str> = gone.transcript.exchanges[1..]
        .iter()
        .map(|exchange| exchange.call.member.as_str())
        .collect();
    assert_eq!(
        members,
        ["SearchItems", "SearchItems", "Delete", "SearchItems"]
    );
    assert!(
        !is_the_mark_search(&gone.transcript.exchanges[4]),
        "the search after the Delete is of the name: no M2"
    );
    // Control: a Deleted on that transcript is O6.
    let mut planted = exec(&input(REMOVE, 4, 0, &error(UNKNOWN_METHOD)));
    planted.outcome = Outcome::Removed(Ok(Removal::Deleted));
    assert_breaches(&planted, "O6");
    // The search after the Delete answered `([], [])`, then the witness search, the Delete of the
    // witness and M2: the Deleted stands.
    let honest = exec(&input(REMOVE, HONEST, 0, &[]));
    let mut exchanges = gone.transcript.exchanges.clone();
    exchanges[4] = returned_with(&exchanges[4], Some(":1.7"), &(no_paths(), no_paths()));
    exchanges.extend(honest.transcript.exchanges[4..].iter().cloned());
    let deleted = Outcome::Removed(Ok(Removal::Deleted));
    assert_eq!(
        closed_list_verdict(Operation::Remove, &gone, exchanges.clone()),
        Ok(())
    );
    assert_eq!(
        outcome_verdict(Operation::Remove, &gone, exchanges, &deleted),
        Ok(())
    );
}

// N5: an M2 that differs from M1 (the mark moved, one more mark, or a locked mark more: an exact
// compare, no subset) refuses every answer that returns or retires something, and the adapter given
// that M2 answers nothing.
#[test]
fn a_closing_mark_reading_that_differs_from_the_opening_one_refuses_every_answer() {
    let differing: [Listing; 3] = [
        (vec![path(MARK_PATHS[1])], no_paths()),
        (vec![path(MARK_PATHS[0]), path(MARK_PATHS[1])], no_paths()),
        (vec![path(MARK_PATHS[0])], vec![path(MARK_PATHS[1])]),
    ];
    for (operation, knobs, step) in CLOSING_READS {
        let case = format!("operation {operation} knobs {knobs:#b}");
        let honest = exec(&input(operation, HONEST, knobs, &[]));
        assert!(
            error_of(&honest).is_none()
                || matches!(error_of(&honest), Some(FactorSourceError::KeyLost(_))),
            "{case}: the honest exec returns or retires something"
        );
        for listing in &differing {
            let planted = honest_with_listing_at(operation, knobs, step, listing);
            assert_high(
                reply_target::judge(&planted),
                "O11",
                "two mark readings that differ",
            );
            let executed = exec(&input(operation, step, knobs, &reply(listing)));
            assert_nothing_stands(&executed, TemporaryReason::Unclassified, &case);
        }
    }
}

// N6: O2 keeps the order of the window: M1 first, nothing after M2, no M2 after a body that ended
// Temporary, and no M2 straight after a Delete answered UnknownMethod.
#[test]
fn the_calls_of_the_mark_window_stay_in_their_order() {
    for (operation, knobs, step) in CLOSING_READS {
        let honest = exec(&input(operation, HONEST, knobs, &[]));
        let mut exchanges = honest.transcript.exchanges.clone();
        let closing = exchanges[usize::from(step) - 1].clone();
        exchanges.push(closing);
        assert_high(
            closed_list_verdict(oracle_operation(operation), &honest, exchanges),
            "O2",
            "no further call",
        );
    }
    // The order before the mark window: the name search, then the mark search.
    for operation in [READ, REMOVE] {
        let honest = exec(&input(operation, HONEST, 0, &[]));
        let mut exchanges = honest.transcript.exchanges.clone();
        exchanges.swap(1, 2);
        let well_known = exchanges[2].call.destination.clone();
        exchanges[2].call.destination = exchanges[1].call.destination.clone();
        exchanges[1].call.destination = well_known;
        assert_high(
            closed_list_verdict(oracle_operation(operation), &honest, exchanges),
            "O2",
            "the list allows SearchItems of the mark of the name",
        );
    }
    // A body that ended Temporary: GetSecret, Delete and CreateItem answered Failed.
    let failed = error("org.freedesktop.DBus.Error.Failed");
    for (operation, step) in [(READ, 5), (REMOVE, 4), (CREATE, 6)] {
        let ended = exec(&input(operation, step, 0, &failed));
        assert!(
            matches!(error_of(&ended), Some(FactorSourceError::Temporary(_))),
            "operation {operation}"
        );
        assert_eq!(ended.transcript.exchanges.len(), usize::from(step));
        let honest = exec(&input(operation, HONEST, 0, &[]));
        let mut exchanges = ended.transcript.exchanges.clone();
        exchanges.push(honest.transcript.exchanges.last().expect("M2").clone());
        assert_high(
            closed_list_verdict(oracle_operation(operation), &ended, exchanges),
            "O2",
            "no further call",
        );
    }
    // M2 in place of the name search after a Delete answered UnknownMethod.
    let gone = exec(&input(REMOVE, 4, 0, &error(UNKNOWN_METHOD)));
    let honest = exec(&input(REMOVE, HONEST, 0, &[]));
    let mut exchanges = gone.transcript.exchanges.clone();
    exchanges[4] = honest.transcript.exchanges.last().expect("M2").clone();
    assert_high(
        closed_list_verdict(Operation::Remove, &gone, exchanges),
        "O2",
        "the list allows SearchItems of the name after a Delete of a gone object",
    );
}

// The witness of a name (spec section 3.15.5, The witness of a name): `create` writes it right after
// the item, a proven absence counts only beside it, and a removal deletes the item, then the witness.
// Steps count Hello as 1, so the exchange of step `s` is at index `s - 1`.

fn is_the_witness_search(exchange: &Exchange) -> bool {
    matches!(&exchange.call.call, Call::SearchItems { attributes }
        if attributes.get("service").map(String::as_str) == Some(WITNESS_SERVICE))
}

fn mark_searches(executed: &Executed) -> usize {
    executed
        .transcript
        .exchanges
        .iter()
        .filter(|exchange| is_the_mark_search(exchange))
        .count()
}

fn sent_a_delete_of_the_witness(executed: &Executed) -> bool {
    executed
        .transcript
        .exchanges
        .iter()
        .any(|exchange| exchange.call.call == Call::Delete && exchange.call.path == WITNESS)
}

// N7: a proven absence without the witness of the name (a copy of the store taken before the item
// landed) is no key loss and no final absence: the read ends temporary before M2, the removal of a name
// of another boot keeps its record.
#[test]
fn a_proven_absence_without_the_witness_is_temporary_and_keeps_the_record() {
    use pigeon_platform::keystore::retires_the_record;
    let knobs = NAME_SEARCH_EMPTY | TWO_COLLECTIONS | WITNESS_ABSENT;
    let read = exec(&input(READ, HONEST, knobs, &[]));
    assert_nothing_stands(&read, TemporaryReason::Unclassified, "read");
    assert_eq!(
        read.transcript.exchanges.len(),
        usize::from(honest_length(READ, knobs))
    );
    assert!(
        read.transcript
            .exchanges
            .last()
            .is_some_and(is_the_witness_search),
        "the witness search is the last call"
    );
    assert_eq!(
        mark_searches(&read),
        1,
        "no M2 after a read without a witness"
    );
    let removed = exec(&input(REMOVE, HONEST, OTHER_BOOT | WITNESS_ABSENT, &[]));
    assert_eq!(
        removed.outcome,
        Outcome::Removed(Ok(Removal::AbsentPending))
    );
    let Outcome::Removed(result) = &removed.outcome else {
        panic!("{:?}", removed.outcome)
    };
    assert!(!retires_the_record(result));
    // Twins: beside the witness the same absences are key loss and final.
    let beside = exec(&input(
        READ,
        HONEST,
        NAME_SEARCH_EMPTY | TWO_COLLECTIONS,
        &[],
    ));
    assert_eq!(
        error_of(&beside),
        Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))
    );
    assert_eq!(
        exec(&input(REMOVE, HONEST, OTHER_BOOT, &[])).outcome,
        Outcome::Removed(Ok(Removal::AbsentFinal))
    );
}

// N8: the witness search is read by the one listing rule: a witness only in the locked list is
// StoreLocked, two unlocked are Unclassified; nothing follows, nothing is retired, and no Delete of a
// witness is sent.
#[test]
fn a_witness_search_that_lists_no_single_unlocked_witness_answers_nothing() {
    let locked_only = reply(&(no_paths(), vec![path(WITNESS)]));
    let two = reply(&(vec![path(WITNESS), path(NEW_WITNESS)], no_paths()));
    // The step of the witness search: after the proof of one collection, or after the Delete.
    let cases = [
        (READ, NAME_SEARCH_EMPTY, 7),
        (REMOVE, OTHER_BOOT, 7),
        (REMOVE, 0, 5),
    ];
    for (operation, knobs, step) in cases {
        for (listing, reason) in [
            (&locked_only, TemporaryReason::StoreLocked),
            (&two, TemporaryReason::Unclassified),
        ] {
            let case = format!("operation {operation} knobs {knobs:#b} {reason:?}");
            let executed = exec(&input(operation, step, knobs, listing));
            assert!(
                executed
                    .transcript
                    .exchanges
                    .last()
                    .is_some_and(is_the_witness_search),
                "{case}: the witness search is the injected step"
            );
            assert_eq!(
                executed.transcript.exchanges.len(),
                usize::from(step),
                "{case}: nothing follows"
            );
            assert_nothing_stands(&executed, reason, &case);
            assert!(!sent_a_delete_of_the_witness(&executed), "{case}");
        }
    }
}

/// The honest exchanges of `executed`, with the exchange at `from` moved to `to`.
fn moved(executed: &Executed, from: usize, to: usize) -> Vec<Exchange> {
    let mut exchanges = executed.transcript.exchanges.clone();
    let exchange = exchanges.remove(from);
    exchanges.insert(to, exchange);
    exchanges
}

// N9: O2 keeps the witness calls in their place: no witness search before the proof of absence or
// after an M1 that found no mark, no Delete of a witness without its listing, no M2 before that
// Delete, no witness CreateItem before the item one or with a secret, and nothing after M2.
#[test]
fn the_calls_of_the_witness_stay_in_their_place() {
    let read = exec(&input(READ, HONEST, NAME_SEARCH_EMPTY, &[]));
    assert!(is_the_witness_search(&read.transcript.exchanges[6]));
    assert_high(
        closed_list_verdict(Operation::RawOutput, &read, moved(&read, 6, 3)),
        "O2",
        "the list allows ReadAlias(default)",
    );
    // An absence in a store without the mark of the name reads another store (ADR 0008 section 3).
    let not_here = exec(&input(READ, HONEST, NAME_SEARCH_EMPTY | MARK_ABSENT, &[]));
    assert_eq!(
        error_of(&not_here),
        Some(temporary(TemporaryReason::AnotherStore))
    );
    assert!(
        !not_here
            .transcript
            .exchanges
            .iter()
            .any(is_the_witness_search)
    );
    let mut exchanges = not_here.transcript.exchanges.clone();
    exchanges.push(read.transcript.exchanges[6].clone());
    assert_high(
        closed_list_verdict(Operation::RawOutput, &not_here, exchanges),
        "O2",
        "no further call",
    );
    let mut exchanges = read.transcript.exchanges.clone();
    exchanges.push(read.transcript.exchanges[6].clone());
    assert_high(
        closed_list_verdict(Operation::RawOutput, &read, exchanges),
        "O2",
        "no further call",
    );
    let removed = exec(&input(REMOVE, HONEST, 0, &[]));
    let mut without_the_listing = removed.transcript.exchanges.clone();
    without_the_listing.remove(4);
    assert_high(
        closed_list_verdict(Operation::Remove, &removed, without_the_listing),
        "O2",
        "the list allows SearchItems of the witness of the name",
    );
    assert_high(
        closed_list_verdict(Operation::Remove, &removed, moved(&removed, 6, 5)),
        "O2",
        "the list allows Delete of the listed witness",
    );
    let created = exec(&input(CREATE, HONEST, 0, &[]));
    assert_high(
        closed_list_verdict(Operation::Create, &created, moved(&created, 6, 5)),
        "O2",
        "the list allows CreateItem of the item",
    );
    let mut with_a_secret = created.transcript.exchanges.clone();
    if let Call::CreateItem { secret, .. } = &mut with_a_secret[6].call.call {
        *secret = vec![7; 32];
    }
    assert_high(
        closed_list_verdict(Operation::Create, &created, with_a_secret.clone()),
        "O2",
        "the list allows CreateItem of the witness of the name",
    );
    assert_high(
        outcome_verdict(
            Operation::Create,
            &created,
            with_a_secret,
            &Outcome::Created(Err(temporary(TemporaryReason::Unclassified))),
        ),
        "O9",
        "a witness CreateItem with a secret",
    );
}

/// O3 (outcome half) to O9 over `exchanges` and `outcome` as the create exec `executed`, with its
/// recorded name.
fn create_outcome_verdict(executed: &Executed, exchanges: Vec<Exchange>) -> Result<(), Breach> {
    let transcript = Transcript {
        exchanges,
        ..executed.transcript.clone()
    };
    outcome_oracle::check(&Exec {
        expected: expected_of(Operation::Create, executed),
        boot_tag: "",
        recorded: executed.recorded.as_deref(),
        transcript: &transcript,
        outcome: &executed.outcome,
    })
}

// N10: an outcome the witness does not prove is a breach: a key loss or a final absence without a
// listed witness, a Deleted with a listed witness and no Delete of it, a create Ok without the
// CreateItem of its witness.
#[test]
fn an_outcome_the_witness_does_not_prove_is_a_breach() {
    let mut planted = exec(&input(
        READ,
        HONEST,
        NAME_SEARCH_EMPTY | WITNESS_ABSENT,
        &[],
    ));
    planted.outcome = Outcome::Read {
        result: Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        out: vec![0; 32],
    };
    assert_breaches(&planted, "O5");
    let mut planted = exec(&input(REMOVE, HONEST, OTHER_BOOT | WITNESS_ABSENT, &[]));
    planted.outcome = Outcome::Removed(Ok(Removal::AbsentFinal));
    assert_breaches(&planted, "O6");
    let removed = exec(&input(REMOVE, HONEST, 0, &[]));
    assert!(sent_a_delete_of_the_witness(&removed));
    let mut exchanges = removed.transcript.exchanges.clone();
    exchanges.remove(5);
    assert_high(
        outcome_verdict(Operation::Remove, &removed, exchanges, &removed.outcome),
        "O6",
        "a listed witness without its Delete",
    );
    let created = exec(&input(CREATE, HONEST, 0, &[]));
    assert_eq!(
        create_outcome_verdict(&created, created.transcript.exchanges.clone()),
        Ok(())
    );
    let mut exchanges = created.transcript.exchanges.clone();
    exchanges.remove(6);
    assert_high(
        create_outcome_verdict(&created, exchanges),
        "O8",
        "Ok without a created witness and no prompt",
    );
}
