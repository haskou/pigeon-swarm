// SPDX-License-Identifier: AGPL-3.0-only
//! The `secret_service_reply` target: one port call of the real adapter per input, against the fake bus,
//! with the fuzzer's bytes at one step (holder note 2/6, R2, and note 7/6).
//!
//! Input layout: byte 0 bits 0-2 the operation (0 `available`, 1 `prepare_locator`, 2 `create`, 3
//! `raw_output`, 4 `remove`; 5-7 return at once), bit 3 descriptors by `SCM_RIGHTS`; byte 1 modulo
//! 11 the step; byte 2 the knobs of the honest script; the rest the injected bytes. Missing bytes
//! are zero.
//!
//! `create` takes the product chain (holder note 2/6, R1): an honest one-mark `prepare_locator`, the
//! durable `record_attempt` under the profile lock of a tmpfs profile, the `create` with the injection,
//! then `retire_attempts` of that name whatever the outcome. A retire that fails or a list left behind
//! is a harness fault. `raw_output` and `remove` use the locator of the start-up item, or that locator
//! with its first boot digit rewritten (knob bit 5, R3).

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use pigeon_platform::key_files::{SiblingFile, record_attempt, retire_attempts};
use pigeon_platform::keystore::{
    Created, FactorSource, HardwareInput, KeyLocator, NewKey, OsKeychainSource, RawOutput, T1Value,
    os_keychain_source,
};
use pigeon_platform::profile_lock::ProfileLock;

use crate::breach::{Breach, harness_fault, raise_first};
use crate::closed_list::{self, Expected};
use crate::environment::{self, ProfileFolder};
use crate::fake_bus::{self, Injection, Plan};
use crate::header_oracle;
use crate::known_panics;
use crate::operation_rates;
use crate::outcome_oracle::{
    self, BOOT_TAG_LENGTH, Exec, LOCATOR_PREFIX, Outcome, STORE_TAG_LENGTH,
};
use crate::script::{Knobs, MARKER_VALUE, Operation, Script};
use crate::transcript::Transcript;

/// The steps byte 1 selects (holder note 2/6: 0 the SASL answer, 1 to 10 the client messages; the
/// longest honest sequence has nine, so step 10 reaches nothing).
pub const STEPS: u8 = 11;

/// The operation deadline of the adapter (ADR 0008 section 2.7) and the slack past it before an exec
/// is a hang (crash rule, MEDIUM).
const OPERATION_DEADLINE: Duration = Duration::from_secs(10);
const HANG_SLACK: Duration = Duration::from_secs(3);

/// What the harness keeps across execs. No value of it is secret.
pub struct Harness {
    profile: ProfileFolder,
    lock: ProfileLock,
    start_up: KeyLocator,
    start_up_name: String,
    boot_tag: String,
    source: OsKeychainSource,
}

static HARNESS: Mutex<Option<Harness>> = Mutex::new(None);

fn harness() -> MutexGuard<'static, Option<Harness>> {
    HARNESS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One decoded input.
#[derive(Debug, Clone)]
pub struct Input {
    /// The operation; `None` returns at once.
    pub operation: Option<Operation>,
    /// The step of the injection.
    pub step: u8,
    /// The knobs of the honest script.
    pub knobs: Knobs,
    /// Whether descriptors go with the injection.
    pub pass_descriptors: bool,
    /// The injected bytes.
    pub injected: Vec<u8>,
}

impl Input {
    /// Decodes `bytes` by the layout of the module documentation.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Self {
        let byte = |index: usize| bytes.get(index).copied().unwrap_or(0);
        Self {
            operation: Operation::from_byte(byte(0)),
            step: byte(1) % STEPS,
            knobs: Knobs::from_byte(byte(2)),
            pass_descriptors: byte(0) & 0b1000 != 0,
            injected: bytes.get(3..).unwrap_or_default().to_vec(),
        }
    }
}

/// Sets the process up: the bus address, the panic hook, the fake bus, the tmpfs profile and its lock,
/// and the start-up item by an honest prepare and create. Call first on the fuzzing thread, before any
/// other thread exists (the `init` of the target, the first line of a test); later calls change nothing.
pub fn init() {
    let mut guard = harness();
    if guard.is_some() {
        return;
    }
    environment::point_the_adapter_at_the_fake_bus();
    known_panics::install_hook();
    let _started: &fake_bus::FakeBus = fake_bus::the_bus();
    let profile = environment::profile_folder();
    let Ok(lock) = ProfileLock::acquire(&profile.database()) else {
        harness_fault("the profile lock of the tmpfs profile cannot be taken");
    };
    let mut harness = Harness {
        profile,
        lock,
        start_up: KeyLocator::default(),
        start_up_name: String::new(),
        boot_tag: environment::this_boot_tag(),
        source: os_keychain_source(),
    };
    let created = honest_create(&mut harness);
    let strays = fake_bus::the_bus().unexpected_connections();
    if strays != 0 {
        stray_breach(strays).raise();
    }
    harness.start_up_name = account_of(&created);
    harness.start_up = KeyLocator::new(created);
    *guard = Some(harness);
}

fn account_of(locator: &[u8]) -> String {
    String::from_utf8_lossy(locator.strip_prefix(LOCATOR_PREFIX).unwrap_or_default()).into_owned()
}

fn script(operation: Operation, knobs: Knobs, harness: &Harness) -> Script {
    Script {
        operation,
        knobs,
        start_up_name: (!harness.start_up_name.is_empty()).then(|| harness.start_up_name.clone()),
    }
}

fn the_marker_value() -> T1Value {
    let mut value = T1Value::zeroed();
    value.bytes_mut().copy_from_slice(MARKER_VALUE);
    value
}

/// The start-up chain: honest prepare, record, honest create, retire.
fn honest_create(harness: &mut Harness) -> Vec<u8> {
    let (locator, outcome) = create_once(harness, Knobs::ONE_MARK, None);
    match (outcome, transcript_or_fault()) {
        (Ok(created), _) if created == locator => created,
        _ => harness_fault("the honest start-up create failed"),
    }
}

fn transcript_or_fault() -> Option<Transcript> {
    fake_bus::the_bus()
        .finish()
        .unwrap_or_else(|breach| breach.raise())
}

/// One create by the product chain; returns the recorded locator and the outcome. The transcript of the
/// create connection stays with the bus for the caller.
fn create_once(
    harness: &mut Harness,
    knobs: Knobs,
    injection: Option<Injection>,
) -> (
    Vec<u8>,
    Result<Vec<u8>, pigeon_platform::keystore::FactorSourceError>,
) {
    let bus = fake_bus::the_bus();
    bus.expect(Plan {
        script: script(Operation::Prepare, Knobs::ONE_MARK, harness),
        injection: None,
    });
    let prepared = harness.source.prepare_locator();
    if let Err(breach) = bus.finish() {
        breach.raise();
    }
    let Ok(prepared) = prepared else {
        harness_fault("the honest prepare of the create chain failed");
    };
    let recorded = prepared.locator().bytes().to_vec();
    let value = the_marker_value();
    let create_script = script(Operation::Create, knobs, harness);
    let outcome = {
        let Ok(attempt) = record_attempt(
            harness.lock.sibling_target(SiblingFile::AttemptList),
            prepared,
        ) else {
            harness_fault("the attempt list refused the prepared name");
        };
        bus.expect(Plan {
            script: create_script,
            injection,
        });
        match harness.source.create(NewKey::Stored {
            attempt,
            value: &value,
        }) {
            Ok(Created::Stored(attempt)) => Ok(attempt.locator().bytes().to_vec()),
            Ok(Created::Hardware) => harness_fault("a T1 create answered as hardware"),
            Err(error) => Err(error),
        }
    };
    retire(harness, &recorded);
    (recorded, outcome)
}

fn retire(harness: &mut Harness, recorded: &[u8]) {
    let name = KeyLocator::new(recorded.to_vec());
    if retire_attempts(
        harness.lock.sibling_target(SiblingFile::AttemptList),
        &[name],
    )
    .is_err()
    {
        harness_fault("the attempt of the create chain cannot be retired");
    }
    let mut list = harness.profile.database().into_os_string();
    list.push(SiblingFile::AttemptList.suffix());
    if std::path::Path::new(&list).exists() {
        harness_fault("the attempt list is not empty after the retire");
    }
}

/// The start-up locator with its first boot digit replaced by another lowercase hex digit (R3).
#[must_use]
pub fn other_boot_locator(locator: &[u8]) -> Vec<u8> {
    let mut rewritten = locator.to_vec();
    if let Some(digit) = rewritten.get_mut(LOCATOR_PREFIX.len()) {
        *digit = if *digit == b'0' { b'1' } else { b'0' };
    }
    rewritten
}

/// Everything one exec produced, for the oracles and the tests.
#[derive(Debug)]
pub struct Executed {
    /// The decoded input.
    pub input: Input,
    /// What the port call returned.
    pub outcome: Outcome,
    /// What the fake bus saw on the connection of the injected operation.
    pub transcript: Transcript,
    /// The account the operation was about.
    pub name: Option<String>,
    /// The locator a create recorded.
    pub recorded: Option<Vec<u8>>,
    /// How long the port call took.
    pub took: Duration,
    /// How many connections came to the fake bus with no plan during the exec (O10: the adapter opens
    /// one connection per port call, so any is a reconnect inside one operation).
    pub stray_connections: usize,
}

fn stray_breach(strays: usize) -> Breach {
    Breach::high(
        "O10",
        format!("{strays} connections besides the planned ones: a reconnect inside one operation"),
    )
}

/// Runs one input and every oracle on it; a breach panics on this thread (crash rule).
pub fn run(bytes: &[u8]) {
    if let Some(executed) = execute(bytes) {
        operation_rates::count(&executed);
        raise_first(judge(&executed));
    }
}

/// Runs one input without judging it; `None` for an input that names no operation.
#[must_use]
pub fn execute(bytes: &[u8]) -> Option<Executed> {
    execute_alongside(bytes, || {})
}

/// [`execute`], with `alongside` run after the port call returned and before the last
/// [`fake_bus::FakeBus::finish`] of the exec, inside the bracket of the stray count (the cases of O10
/// open a stray connection there).
#[must_use]
pub fn execute_alongside(bytes: &[u8], alongside: impl FnOnce()) -> Option<Executed> {
    let input = Input::decode(bytes);
    let operation = input.operation?;
    let mut guard = harness();
    let Some(harness) = guard.as_mut() else {
        harness_fault("the harness runs before init");
    };
    let injection = Some(Injection {
        step: input.step,
        bytes: input.injected.clone(),
        pass_descriptors: input.pass_descriptors,
    });
    // The bracket of O10 (holder SL-HOLD-PS958-r3, note 2/4): from before the first plan of the exec to
    // after its last finish, whose fence makes every stray opened before it counted.
    let strays_before = fake_bus::the_bus().unexpected_connections();
    let started = Instant::now();
    let (outcome, name, recorded) = call_the_port(harness, operation, &input, injection);
    let took = started.elapsed();
    alongside();
    let transcript = transcript_or_fault().unwrap_or_default();
    let stray_connections = fake_bus::the_bus()
        .unexpected_connections()
        .saturating_sub(strays_before);
    Some(Executed {
        input,
        outcome,
        transcript,
        name,
        recorded,
        took,
        stray_connections,
    })
}

fn call_the_port(
    harness: &mut Harness,
    operation: Operation,
    input: &Input,
    injection: Option<Injection>,
) -> (Outcome, Option<String>, Option<Vec<u8>>) {
    if operation == Operation::Create {
        let (recorded, outcome) = create_once(harness, input.knobs, injection);
        return (
            Outcome::Created(outcome),
            Some(account_of(&recorded)),
            Some(recorded),
        );
    }
    let locator = if input.knobs.other_boot_locator {
        KeyLocator::new(other_boot_locator(harness.start_up.bytes()))
    } else {
        harness.start_up.clone()
    };
    let name = Some(account_of(locator.bytes()));
    fake_bus::the_bus().expect(Plan {
        script: script(operation, input.knobs, harness),
        injection,
    });
    let outcome = match operation {
        Operation::Available => Outcome::Availability(harness.source.available()),
        Operation::Prepare => Outcome::Prepared(
            harness
                .source
                .prepare_locator()
                .map(|prepared| prepared.locator().bytes().to_vec()),
        ),
        Operation::RawOutput => read(harness, &locator),
        Operation::Remove | Operation::Create => Outcome::Removed(harness.source.remove(&locator)),
    };
    (outcome, name, None)
}

fn read(harness: &Harness, locator: &KeyLocator) -> Outcome {
    let Some(mut out) = RawOutput::with_length(T1Value::LEN) else {
        harness_fault("a 32-byte raw output is refused");
    };
    let result = harness
        .source
        .raw_output(locator, HardwareInput::Stored, &mut out);
    Outcome::Read {
        result,
        out: out.bytes().to_vec(),
    }
}

/// Every oracle on one exec: the hang rule, O10 (no stray connection), O1 on every frame the client
/// received, O2 and O3, O3 (outcome half) to O9.
///
/// # Errors
///
/// The first [`Breach`].
pub fn judge(executed: &Executed) -> Result<(), Breach> {
    if executed.took > OPERATION_DEADLINE + HANG_SLACK {
        return Err(Breach::medium(
            "hang",
            format!("the port call took {} ms", executed.took.as_millis()),
        ));
    }
    if executed.stray_connections != 0 {
        return Err(stray_breach(executed.stray_connections));
    }
    let Some(operation) = executed.input.operation else {
        return Ok(());
    };
    for message in &executed.transcript.injected_frames {
        header_oracle::check_frame(message)?;
    }
    let harness = harness();
    let boot_tag = harness
        .as_ref()
        .map(|harness| harness.boot_tag.clone())
        .unwrap_or_default();
    drop(harness);
    let name = executed.name.as_deref();
    let store_tag =
        name.and_then(|name| name.get(BOOT_TAG_LENGTH..BOOT_TAG_LENGTH + STORE_TAG_LENGTH));
    let other_boot =
        name.is_some_and(|name| name.get(..BOOT_TAG_LENGTH) != Some(boot_tag.as_str()));
    let expected = Expected {
        operation,
        name,
        store_tag,
        other_boot,
    };
    closed_list::check(&expected, &executed.transcript)?;
    outcome_oracle::check(&Exec {
        expected,
        boot_tag: &boot_tag,
        recorded: executed.recorded.as_deref(),
        transcript: &executed.transcript,
        outcome: &executed.outcome,
    })
}

/// The tmpfs profile folder of the harness, for the tests that look into it.
#[must_use]
pub fn profile_path() -> Option<std::path::PathBuf> {
    harness()
        .as_ref()
        .map(|harness| harness.profile.path().to_owned())
}

/// The start-up locator, for the tests.
#[must_use]
pub fn start_up_locator() -> Option<Vec<u8>> {
    harness()
        .as_ref()
        .map(|harness| harness.start_up.bytes().to_vec())
}
