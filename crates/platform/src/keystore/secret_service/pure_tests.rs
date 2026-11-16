// SPDX-License-Identifier: AGPL-3.0-only
//! The checks of the adapter that run before any socket opens (holder cases P2 to
//! P7): each test points the adapter at a listener that must stay silent, so an
//! answer that came from the bus would show as a queued connection.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::thread;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tempfile::TempDir;

use super::locator::StoreTag;
use super::*;
use crate::keystore::RecordedAttempt;
use crate::profile_lock::ProfileLock;

/// A held profile lock in a temporary directory, for the attempts these tests mint.
fn a_held_lock() -> (TempDir, ProfileLock) {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let lock = ProfileLock::acquire(&directory.path().join("profile.db")).expect("a lock");
    (directory, lock)
}

const KEY_REJECTED: FactorSourceError = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);

/// A bus address whose listener counts as asked when anything connects to it.
struct SilentBus {
    _directory: TempDir,
    listener: UnixListener,
    environment: BusEnvironment,
}

impl SilentBus {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("bus");
        let listener = UnixListener::bind(&path).expect("a listener");
        listener
            .set_nonblocking(true)
            .expect("a nonblocking listener");
        let address = format!("unix:path={}", path.display());
        Self {
            _directory: directory,
            listener,
            environment: BusEnvironment {
                address: Some(OsString::from(address)),
                runtime_directory: None,
            },
        }
    }

    fn assert_nothing_connected(&self) {
        let queued = self.listener.accept();
        assert_eq!(
            queued.map(|_| ()).map_err(|error| error.kind()),
            Err(ErrorKind::WouldBlock),
            "the bus was asked"
        );
    }
}

fn malformed_locators() -> [KeyLocator; 5] {
    [
        KeyLocator::new(b"pigeon-swarm-t1:".to_vec()),
        KeyLocator::new(b"another-prefix:0000000000000000000000000000000000000000".to_vec()),
        KeyLocator::new(vec![0xff; 56]),
        KeyLocator::new(vec![b'a'; 4096]),
        // The 40-digit layout of card PS-839, which no product caller ever stored.
        KeyLocator::new([b"pigeon-swarm-t1:".as_slice(), &[b'0'; 40]].concat()),
    ]
}

/// A canonical name of this boot, for a store mark that no store holds.
fn a_canonical_name() -> ItemName {
    let boot = BootTag::of_this_boot().expect("a canonical boot id");
    ItemName::prepared(&boot, &StoreTag::new_unique(&boot))
}

fn a_canonical_locator() -> KeyLocator {
    KeyLocator::new(a_canonical_name().to_locator())
}

/// A name of another boot, for a store mark that no store holds.
fn a_name_of_another_boot() -> ItemName {
    let this_boot = BootTag::of_this_boot().expect("a canonical boot id");
    ItemName::prepared(&this_boot.another_boot(), &StoreTag::new_unique(&this_boot))
}

/// ADR 0008 section 2.10: a locator is the fixed prefix and the name; the digits of
/// a name without the prefix, or with another prefix, are no locator.
#[test]
fn a_name_without_the_locator_prefix_is_no_locator() {
    let name = a_canonical_name();
    let digits = name.as_str().as_bytes();
    let other_prefix = [b"pigeon-swarm-t2:".as_slice(), digits].concat();

    assert!(ItemName::from_locator(&name.to_locator()).is_some());
    assert_eq!(ItemName::from_locator(digits), None);
    assert_eq!(ItemName::from_locator(&other_prefix), None);
}

#[test]
fn raw_output_on_a_malformed_locator_is_key_loss_and_asks_no_bus() {
    let bus = SilentBus::new();
    for locator in malformed_locators()
        .into_iter()
        .chain([KeyLocator::default()])
    {
        let mut out = RawOutput::with_length(T1Value::LEN).expect("a valid length");
        assert_eq!(
            raw_output_on(&bus.environment, &locator, HardwareInput::Stored, &mut out),
            Err(KEY_REJECTED)
        );
        assert_eq!(out.bytes(), &[0_u8; T1Value::LEN], "out stays untouched");
    }
    bus.assert_nothing_connected();
}

#[test]
fn remove_refuses_an_empty_locator_and_asks_no_bus() {
    let bus = SilentBus::new();
    assert_eq!(
        remove_on(&bus.environment, &KeyLocator::default()),
        Err(ADAPTER_FAULT)
    );
    bus.assert_nothing_connected();
}

#[test]
fn remove_refuses_a_malformed_locator_and_asks_no_bus() {
    let bus = SilentBus::new();
    for locator in malformed_locators() {
        assert_eq!(remove_on(&bus.environment, &locator), Err(ADAPTER_FAULT));
    }
    bus.assert_nothing_connected();
}

#[test]
fn create_refuses_an_unprepared_or_non_canonical_locator_without_a_bus_call() {
    let bus = SilentBus::new();
    let value = T1Value::zeroed();
    let (_directory, mut lock) = a_held_lock();
    for locator in malformed_locators()
        .into_iter()
        .chain([KeyLocator::default()])
    {
        let attempt = RecordedAttempt::for_tests(&mut lock, locator);
        assert_eq!(
            create_on(&bus.environment, &attempt, &value),
            Err(ADAPTER_FAULT)
        );
    }
    bus.assert_nothing_connected();
}

/// A `CreateItem` of a name of another boot could land in this boot after a
/// removal judged the absence of that name final, so it is never sent.
#[test]
fn create_refuses_a_name_of_another_boot_without_a_bus_call() {
    let bus = SilentBus::new();
    let value = T1Value::zeroed();
    let (_directory, mut lock) = a_held_lock();
    let attempt = RecordedAttempt::for_tests(
        &mut lock,
        KeyLocator::new(a_name_of_another_boot().to_locator()),
    );
    assert_eq!(
        create_on(&bus.environment, &attempt, &value),
        Err(ADAPTER_FAULT)
    );
    bus.assert_nothing_connected();
}

#[test]
fn raw_output_refuses_any_input_but_stored_and_asks_no_bus() {
    let bus = SilentBus::new();
    let locator = a_canonical_locator();
    let (point, message) = ([1_u8; 65], [2_u8; 32]);
    for input in [
        HardwareInput::EcdhPeer(&point),
        HardwareInput::HmacMessage(&message),
        HardwareInput::RsaDigest(&message),
    ] {
        let mut out = RawOutput::with_length(T1Value::LEN).expect("a valid length");
        assert_eq!(
            raw_output_on(&bus.environment, &locator, input, &mut out),
            Err(ADAPTER_FAULT)
        );
    }
    bus.assert_nothing_connected();
}

#[test]
fn raw_output_refuses_a_buffer_of_another_length_and_asks_no_bus() {
    let bus = SilentBus::new();
    let locator = a_canonical_locator();
    for length in [31, 33, 256] {
        let mut out = RawOutput::with_length(length).expect("a valid length");
        assert_eq!(
            raw_output_on(&bus.environment, &locator, HardwareInput::Stored, &mut out),
            Err(ADAPTER_FAULT)
        );
    }
    bus.assert_nothing_connected();
}

#[test]
fn a_refused_address_opens_no_socket_and_reads_as_no_bus() {
    let environment = BusEnvironment {
        address: Some(OsString::from("tcp:host=127.0.0.1,port=1")),
        runtime_directory: None,
    };
    assert_eq!(available_on(&environment), Availability::Absent);
    let service_unavailable = FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable);
    assert_eq!(
        remove_on(&environment, &a_canonical_locator()),
        Err(service_unavailable)
    );
    assert_eq!(prepare_on(&environment).err(), Some(service_unavailable));
}

const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);

/// Set in the child of [`a_thread_the_os_refuses_is_temporary_and_never_a_panic`].
const THREAD_LIMIT_CHILD: &str = "PIGEON_SECRET_SERVICE_THREAD_LIMIT_CHILD";

/// Lets this process make no new thread, as a process at `RLIMIT_NPROC` is, and
/// proves the limit binds: root ignores it, and that run must fail, never pass empty.
fn refuse_every_new_thread() {
    let limit = getrlimit(Resource::Nproc);
    let none_left = Rlimit {
        current: Some(0),
        maximum: limit.maximum,
    };
    setrlimit(Resource::Nproc, none_left).expect("a soft limit below the hard one");
    assert!(
        thread::Builder::new().spawn(|| ()).is_err(),
        "RLIMIT_NPROC does not bind here: this test cannot run as root"
    );
}

/// A limit on threads would break the other tests of a shared process, so the test
/// runs again alone in a child. `--exact` on a wrong name would pass with zero tests.
#[test]
fn a_thread_the_os_refuses_is_temporary_and_never_a_panic() {
    if std::env::var_os(THREAD_LIMIT_CHILD).is_none() {
        let output = Command::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "keystore::secret_service::pure_tests::a_thread_the_os_refuses_is_temporary_and_never_a_panic",
                "--nocapture",
            ])
            .env(THREAD_LIMIT_CHILD, "1")
            .output()
            .expect("the child can be started");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let bus = SilentBus::new();
    let locator = a_canonical_locator();
    refuse_every_new_thread();

    assert_eq!(
        available_on(&bus.environment),
        Availability::Temporary(TemporaryReason::Unclassified)
    );
    assert_eq!(remove_on(&bus.environment, &locator), Err(UNCLASSIFIED));
    let mut out = RawOutput::with_length(T1Value::LEN).expect("a valid length");
    assert_eq!(
        raw_output_on(&bus.environment, &locator, HardwareInput::Stored, &mut out),
        Err(UNCLASSIFIED)
    );
    assert_eq!(out.bytes(), &[0_u8; T1Value::LEN], "out stays untouched");
    let value = T1Value::zeroed();
    let (_directory, mut lock) = a_held_lock();
    let attempt = RecordedAttempt::for_tests(&mut lock, a_canonical_locator());
    assert_eq!(
        create_on(&bus.environment, &attempt, &value),
        Err(UNCLASSIFIED)
    );
    assert_eq!(prepare_on(&bus.environment).err(), Some(UNCLASSIFIED));
}
