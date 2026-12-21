// SPDX-License-Identifier: AGPL-3.0-only
//! The `Register` rule of `/pigeon/mailbox/1` with real keys and signatures,
//! over the in-memory and the `SQLite` registry.

use std::num::NonZeroU64;

use pigeon_crypto::{admission_token::AdmissionToken, mailbox_registration::MailboxRegistration};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_v1::{Register, RegistrationRecord};

use super::*;
use crate::connection_gate::{SourcePrefix, native_source};
use crate::{
    registry::{
        MemoryMailboxRegistry,
        tests::{HOUR_MS, NOW_MS, Owner, closed, fresh_write_public_key, new_token, open},
    },
    store::{SqliteMailboxStore, StoreError, tests::LIMITS},
};

/// The record as a client sends it: encoded, then decoded by the wire layer.
fn on_the_wire(record: &MailboxRegistration) -> RegistrationRecord {
    let sent = RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    };
    RegistrationRecord::decode(&sent.encode()).unwrap()
}

fn service(admission: Admission) -> (RegistrationService, Arc<MemoryMailboxRegistry>) {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    (
        RegistrationService::new(registry.clone(), admission.policy, clock()),
        registry,
    )
}

/// The clock of the services under test.
fn clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::at_unix_secs(1_800_000_000))
}

#[test]
fn a_record_signed_by_its_mailbox_key_is_registered_and_repeating_it_is_harmless() {
    let (service, registry) = service(open(5));
    let owner = Owner::new();
    let record = owner.record(1);

    assert_eq!(
        service.register(&Register::without_token(on_the_wire(&record)), None),
        RegisterDecision::Registered
    );
    assert_eq!(
        service.register(&Register::without_token(on_the_wire(&record)), None),
        RegisterDecision::AlreadyRegistered
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(record));
    assert_eq!(registry.mailbox_count().unwrap(), 1);
}

#[test]
fn a_registered_and_a_repeated_record_look_the_same_to_the_requester() {
    assert_eq!(RegisterDecision::Registered.error_code(), None);
    assert_eq!(RegisterDecision::AlreadyRegistered.error_code(), None);
}

#[test]
fn every_failure_has_its_wire_code() {
    let failures = [
        (RegisterDecision::QuotaExceeded, ErrorCode::QuotaExceeded),
        (RegisterDecision::Closed, ErrorCode::RegistrationClosed),
        (RegisterDecision::Invalid, ErrorCode::Invalid),
        (RegisterDecision::Denied, ErrorCode::Denied),
        (RegisterDecision::Internal, ErrorCode::Internal),
    ];
    for (decision, code) in failures {
        assert_eq!(decision.error_code(), Some(code), "{decision:?}");
    }
}

#[test]
fn a_node_is_closed_unless_the_owner_opts_in() {
    assert_eq!(AdmissionPolicy::default(), AdmissionPolicy::Closed);
    let (service, registry) = service(Admission::under(AdmissionPolicy::default()));
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&Owner::new().record(1))),
            None
        ),
        RegisterDecision::Closed
    );
    assert_eq!(registry.mailbox_count().unwrap(), 0);
}

#[test]
fn a_closed_node_still_takes_a_new_version_of_a_mailbox_it_holds() {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let owner = Owner::new();
    let first = RegistrationService::new(registry.clone(), open(5).policy, clock()).register(
        &Register::without_token(on_the_wire(&owner.record(1))),
        None,
    );
    assert_eq!(first, RegisterDecision::Registered);
    let update = owner.record(2);

    let decision = RegistrationService::new(registry.clone(), closed().policy, clock())
        .register(&Register::without_token(on_the_wire(&update)), None);

    assert_eq!(decision, RegisterDecision::Registered);
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(update));
}

#[test]
fn a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed() {
    let (service, registry) = service(open(1));
    let first = Owner::new();
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&first.record(1))),
            None
        ),
        RegisterDecision::Registered
    );
    let second = Owner::new();
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&second.record(1))),
            None
        ),
        RegisterDecision::QuotaExceeded
    );
    assert_eq!(registry.registration(&second.id()).unwrap(), None);
    assert!(registry.registration(&first.id()).unwrap().is_some());
}

#[test]
fn a_key_that_is_not_canonical_is_invalid_before_the_registry_is_asked() {
    let (service, registry) = service(open(5));
    let mut record = on_the_wire(&Owner::new().record(1));
    // The type byte is right (the wire layer lets it through); the point is not.
    record.mailbox_public_key = [0xFF; 33];
    record.mailbox_public_key[0] = 0x05;
    assert_eq!(
        service.register(&Register::without_token(record), None),
        RegisterDecision::Invalid
    );

    let mut record = on_the_wire(&Owner::new().record(1));
    record.write_public_key = [0xFF; 33];
    record.write_public_key[0] = 0x05;
    assert_eq!(
        service.register(&Register::without_token(record), None),
        RegisterDecision::Invalid
    );
    assert_eq!(registry.mailbox_count().unwrap(), 0);
}

#[test]
fn a_signature_by_another_key_registers_nothing() {
    // A squatter knows the victim's mailbox key (a node that holds the
    // registration does) and signs a record for it with its own key.
    let (service, registry) = service(open(5));
    let (victim, squatter) = (Owner::new(), Owner::new());
    let victims = victim.record(1);
    let squatters = squatter.record_for(1, &fresh_write_public_key());
    let mut forged = on_the_wire(&victims);
    forged.write_public_key = squatters.write_public_key().serialize();
    forged.signature = *squatters.signature().as_bytes();

    assert_eq!(
        service.register(&Register::without_token(forged), None),
        RegisterDecision::Denied
    );
    assert_eq!(registry.registration(&victim.id()).unwrap(), None);
    assert_eq!(registry.mailbox_count().unwrap(), 0);
}

#[test]
fn a_flipped_bit_in_the_signature_or_a_field_is_denied() {
    let (service, registry) = service(open(5));
    let owner = Owner::new();
    let good = on_the_wire(&owner.record(1));
    for bit in (0..64 * 8).step_by(41) {
        let mut record = good;
        record.signature[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            service.register(&Register::without_token(record), None),
            RegisterDecision::Denied,
            "signature bit {bit}"
        );
    }
    let mut record = good;
    record.version += 1;
    assert_eq!(
        service.register(&Register::without_token(record), None),
        RegisterDecision::Denied
    );
    assert_eq!(registry.mailbox_count().unwrap(), 0);
}

#[test]
fn a_version_at_or_below_the_floor_is_denied_like_a_bad_signature() {
    let (service, registry) = service(open(5));
    let owner = Owner::new();
    let held = owner.record(4);
    assert_eq!(
        service.register(&Register::without_token(on_the_wire(&held)), None),
        RegisterDecision::Registered
    );

    // Lower, and equal with other bytes: refused, and the answer is the one a
    // forged record gets, so a prober learns nothing about the floor.
    for refused in [owner.record(3), owner.record(4)] {
        assert_eq!(
            service.register(&Register::without_token(on_the_wire(&refused)), None),
            RegisterDecision::Denied
        );
    }
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(held));
}

#[test]
fn after_a_removal_even_the_original_bytes_are_denied_and_the_next_version_registers() {
    let (service, registry) = service(open(5));
    let owner = Owner::new();
    let original = owner.record(2);
    assert_eq!(
        service.register(&Register::without_token(on_the_wire(&original)), None),
        RegisterDecision::Registered
    );
    assert!(registry.remove(&owner.id()).unwrap());

    assert_eq!(
        service.register(&Register::without_token(on_the_wire(&original)), None),
        RegisterDecision::Denied
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), None);
    let rotated = owner.record(3);
    assert_eq!(
        service.register(&Register::without_token(on_the_wire(&rotated)), None),
        RegisterDecision::Registered
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(rotated));
}

#[test]
fn a_registry_failure_is_internal() {
    struct Failing;
    impl MailboxRegistry for Failing {
        fn register(
            &self,
            _: &MailboxRegistration,
            _: Admission,
        ) -> Result<RegisterOutcome, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }

        fn registration(
            &self,
            _: &pigeon_proto::mailbox_id::MailboxId,
        ) -> Result<Option<MailboxRegistration>, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }

        fn remove(&self, _: &pigeon_proto::mailbox_id::MailboxId) -> Result<bool, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }

        fn floor(
            &self,
            _: &pigeon_proto::mailbox_id::MailboxId,
        ) -> Result<crate::registry::StoredFloor, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }

        fn mailbox_count(&self) -> Result<u64, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }
    }
    let service = RegistrationService::new(Arc::new(Failing), open(5).policy, clock());
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&Owner::new().record(1))),
            None
        ),
        RegisterDecision::Internal
    );
}

/// A registry whose answer to every `register` is the one it was given.
struct Answering(RegisterOutcome);

impl MailboxRegistry for Answering {
    fn register(
        &self,
        _: &MailboxRegistration,
        _: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        Ok(self.0)
    }

    fn registration(
        &self,
        _: &pigeon_proto::mailbox_id::MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        Ok(None)
    }

    fn remove(&self, _: &pigeon_proto::mailbox_id::MailboxId) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn floor(
        &self,
        _: &pigeon_proto::mailbox_id::MailboxId,
    ) -> Result<crate::registry::StoredFloor, StoreError> {
        Ok(crate::registry::StoredFloor::Unset)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        Ok(0)
    }
}

/// The per-mailbox commit bound is answered as the mailbox quota is, with no
/// protocol change (ADR 0021 section 2.3): `QUOTA_EXCEEDED`, "retry later".
#[test]
fn a_commit_rate_refusal_answers_quota_exceeded() {
    let registry = Answering(RegisterOutcome::Refused(RegisterRefusal::CommitRate));
    let service = RegistrationService::new(Arc::new(registry), open(5).policy, clock());
    let decision = service.register(
        &Register::without_token(on_the_wire(&Owner::new().record(2))),
        None,
    );
    assert_eq!(decision, RegisterDecision::QuotaExceeded);
    assert_eq!(decision.error_code(), Some(ErrorCode::QuotaExceeded));
}

#[test]
fn the_service_works_over_the_sqlite_registry_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let owner = Owner::new();
    let original = owner.record(1);
    {
        let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        let service = RegistrationService::new(store.clone(), open(5).policy, clock());
        assert_eq!(
            service.register(&Register::without_token(on_the_wire(&original)), None),
            RegisterDecision::Registered
        );
        assert!(store.remove(&owner.id()).unwrap());
    }
    let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    let service = RegistrationService::new(store.clone(), open(5).policy, clock());
    // The tombstone survived the restart: the removed record's own bytes are refused.
    assert_eq!(
        service.register(&Register::without_token(on_the_wire(&original)), None),
        RegisterDecision::Denied
    );
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&owner.record(2))),
            None
        ),
        RegisterDecision::Registered
    );
}

#[test]
fn debug_of_the_service_shows_the_policy_and_no_registry_content() {
    let (service, registry) = service(open(5));
    let owner = Owner::new();
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&owner.record(1))),
            None
        ),
        RegisterDecision::Registered
    );
    let shown = format!("{service:?}");
    assert!(shown.contains("Open"), "{shown}");
    assert!(!shown.contains("MailboxId"), "{shown}");
    assert_eq!(registry.mailbox_count().unwrap(), 1);
}

/// A request that carries `token`.
fn with_token(record: &MailboxRegistration, token: &AdmissionToken) -> Register {
    Register {
        record: on_the_wire(record),
        admission_token: Some(token.to_wire()),
    }
}

/// A token node of `max_mailboxes`, its registry and its clock.
fn token_service(
    max_mailboxes: u64,
) -> (
    RegistrationService,
    Arc<MemoryMailboxRegistry>,
    Arc<ManualClock>,
) {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let clock = Arc::new(ManualClock::at_unix_secs(NOW_MS / 1_000));
    let policy = AdmissionPolicy::Token {
        max_mailboxes: NonZeroU64::new(max_mailboxes).unwrap(),
    };
    (
        RegistrationService::new(registry.clone(), policy, clock.clone()),
        registry,
        clock,
    )
}

#[test]
fn a_token_admits_one_new_mailbox_through_the_service_and_the_second_is_closed() {
    let (service, registry, _clock) = token_service(8);
    let token = new_token();
    registry.add_token(token.hash(), NOW_MS + HOUR_MS);
    let (first, second) = (Owner::new(), Owner::new());
    assert_eq!(
        service.register(&with_token(&first.record(1), &token), None),
        RegisterDecision::Registered
    );
    assert_eq!(
        service.register(&with_token(&second.record(1), &token), None),
        RegisterDecision::Closed
    );
    assert_eq!(registry.registration(&second.id()).unwrap(), None);
}

#[test]
fn every_token_that_does_not_admit_is_the_wire_answer_registration_closed() {
    let (service, registry, clock) = token_service(8);
    let (spent, expired, revoked, unknown) = (new_token(), new_token(), new_token(), new_token());
    registry.add_token(spent.hash(), NOW_MS + HOUR_MS);
    registry.add_token(expired.hash(), NOW_MS + 1_000);
    registry.add_token(revoked.hash(), NOW_MS + HOUR_MS);
    assert!(registry.revoke_token(&revoked.hash()));
    assert_eq!(
        service.register(&with_token(&Owner::new().record(1), &spent), None),
        RegisterDecision::Registered
    );
    clock.advance(std::time::Duration::from_secs(2));
    let mut answers = Vec::new();
    for token in [&spent, &expired, &revoked, &unknown] {
        answers.push(service.register(&with_token(&Owner::new().record(1), token), None));
    }
    answers.push(service.register(
        &Register::without_token(on_the_wire(&Owner::new().record(1))),
        None,
    ));
    assert!(
        answers
            .iter()
            .all(|answer| *answer == RegisterDecision::Closed),
        "{answers:?}"
    );
    assert_eq!(
        RegisterDecision::Closed.error_code(),
        Some(ErrorCode::RegistrationClosed)
    );
    assert_eq!(registry.mailbox_count().unwrap(), 1);
}

#[test]
fn a_token_is_good_until_the_clock_of_the_service_reaches_its_expiry() {
    let (service, registry, clock) = token_service(8);
    let token = new_token();
    registry.add_token(token.hash(), NOW_MS + 5_000);
    let owner = Owner::new();
    clock.advance(std::time::Duration::from_secs(5));
    assert_eq!(
        service.register(&with_token(&owner.record(1), &token), None),
        RegisterDecision::Closed
    );
    clock.set_back(std::time::Duration::from_secs(1));
    assert_eq!(
        service.register(&with_token(&owner.record(1), &token), None),
        RegisterDecision::Registered
    );
}

#[test]
fn a_token_on_a_node_that_does_not_take_tokens_changes_no_answer_and_is_not_spent() {
    // Closed and open nodes look at no token: the answer is the one without it.
    let token = new_token();
    let (closed_service, registry) = service(closed());
    registry.add_token(token.hash(), NOW_MS + HOUR_MS);
    assert_eq!(
        closed_service.register(&with_token(&Owner::new().record(1), &token), None),
        RegisterDecision::Closed
    );
    let registry = Arc::new(MemoryMailboxRegistry::new());
    registry.add_token(token.hash(), NOW_MS + HOUR_MS);
    let open_service = RegistrationService::new(registry.clone(), open(5).policy, clock());
    assert_eq!(
        open_service.register(&with_token(&Owner::new().record(1), &token), None),
        RegisterDecision::Registered
    );
    // The open node did not spend it: it is still held.
    assert!(registry.revoke_token(&token.hash()));
}

#[test]
fn the_source_of_the_request_reaches_the_share_of_an_open_node() {
    // 8 mailboxes: the share is the floor of 8, so one key may take them all and
    // a second key none; at 9 slots a key takes 8 and the ninth is refused.
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let policy = AdmissionPolicy::open(NonZeroU64::new(9).unwrap());
    let service = RegistrationService::new(registry.clone(), policy, clock());
    let source = Some(SourceKeys::single_level(SourcePrefix::V4(1)));
    for _ in 0..8 {
        assert_eq!(
            service.register(
                &Register::without_token(on_the_wire(&Owner::new().record(1))),
                source
            ),
            RegisterDecision::Registered
        );
    }
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&Owner::new().record(1))),
            source
        ),
        RegisterDecision::QuotaExceeded
    );
    assert_eq!(
        service.register(
            &Register::without_token(on_the_wire(&Owner::new().record(1))),
            Some(SourceKeys::single_level(SourcePrefix::V4(2)))
        ),
        RegisterDecision::Registered
    );
}

#[test]
fn the_debug_of_a_request_and_of_the_service_shows_no_token_byte() {
    let (service, registry, _clock) = token_service(8);
    let token = new_token();
    registry.add_token(token.hash(), NOW_MS + HOUR_MS);
    let request = with_token(&Owner::new().record(1), &token);
    let printed = token.to_printed();
    for shown in [
        format!("{request:?}"),
        format!("{service:?}"),
        format!("{registry:?}"),
    ] {
        assert!(!shown.contains(printed.as_str()), "{shown}");
    }
    let shown = format!("{request:?}");
    assert!(shown.contains("has_admission_token: true"), "{shown}");
}

// --- the slot share counts a native IPv6 source at its `/48` and `/32` (ADR 0021 section 2.0,
// "IPv6 levels", and section 2.3.1) ---

/// The native IPv6 source in the `/56` number `subnet` of the `/48` number `site` of the
/// `/32` number `allocation`.
fn native(allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    native_source(0x2001, 0x0db8 + allocation, site, subnet)
}

/// A node of 1 024 mailboxes at the default divisor: a share of 16 at a base prefix and a `/48`,
/// 64 at a `/32`, and a floor of 8 and 32.
fn roomy_policy() -> AdmissionPolicy {
    AdmissionPolicy::open(NonZeroU64::new(1_024).unwrap())
}

fn register_new(service: &RegistrationService, source: Option<SourceKeys>) -> RegisterDecision {
    service.register(
        &Register::without_token(on_the_wire(&Owner::new().record(1))),
        source,
    )
}

/// How many of `sources` register a new mailbox each, in order, and how many are refused for
/// their share.
fn register_each(service: &RegistrationService, sources: &[SourceKeys]) -> (usize, usize) {
    let answers: Vec<_> = sources
        .iter()
        .map(|source| register_new(service, Some(*source)))
        .collect();
    let registered = answers
        .iter()
        .filter(|answer| **answer == RegisterDecision::Registered)
        .count();
    let refused = answers
        .iter()
        .filter(|answer| **answer == RegisterDecision::QuotaExceeded)
        .count();
    assert_eq!(registered + refused, answers.len(), "{answers:?}");
    (registered, refused)
}

fn roomy_service() -> RegistrationService {
    RegistrationService::new(
        Arc::new(MemoryMailboxRegistry::new()),
        roomy_policy(),
        clock(),
    )
}

#[test]
fn forty_base_prefixes_of_one_site_take_the_site_share_and_another_site_registers() {
    let service = roomy_service();
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    // Each /56 takes one of its 16, so only the /48 refuses, after 16 of the 40.
    assert_eq!(register_each(&service, &one_site), (16, 24));
    assert_eq!(register_each(&service, &[native(0, 2, 0)]), (1, 0));
}

#[test]
fn forty_sites_of_one_allocation_take_the_allocation_share_and_another_registers() {
    let service = roomy_service();
    let attempts: Vec<_> = (0..40)
        .flat_map(|site| (0..4).map(move |subnet| native(0, site, subnet)))
        .collect();
    // Each site takes four of its 16: only the /32 refuses, after 64 of the 160.
    assert_eq!(register_each(&service, &attempts), (64, 96));
    assert_eq!(register_each(&service, &[native(1, 0, 0)]), (1, 0));
}

#[test]
fn a_repeat_of_a_held_record_takes_no_second_place_at_any_level() {
    let service = roomy_service();
    let site = native(0, 1, 0);
    let owner = Owner::new();
    let record = Register::without_token(on_the_wire(&owner.record(1)));
    assert_eq!(
        service.register(&record, Some(site)),
        RegisterDecision::Registered
    );
    // The same record again is answered as held and takes no second place at any level.
    assert_eq!(
        service.register(&record, Some(site)),
        RegisterDecision::AlreadyRegistered
    );
    assert_eq!(register_each(&service, &[site; 15]), (15, 0));
    assert_eq!(register_each(&service, &[site]), (0, 1));
}

/// A node on disk with the roomy policy, and the file it uses.
fn disk_service(path: &std::path::Path) -> RegistrationService {
    let store = Arc::new(SqliteMailboxStore::open(path, LIMITS).unwrap());
    RegistrationService::new(store, roomy_policy(), clock())
}

#[test]
fn after_a_restart_a_site_registers_its_share_less_what_was_held_down_to_eight() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    // The first run fills the /48 with its 16; each later run gives it 16 - min(U, 8) = 8 more.
    let mut registered_in_all = 0;
    for (run, expected) in [(0, 16), (1, 8), (2, 8)] {
        let service = disk_service(&path);
        let (registered, refused) = register_each(&service, &one_site);
        assert_eq!(
            (registered, refused),
            (expected, 40 - expected),
            "run {run}"
        );
        registered_in_all += registered;
        assert_eq!(registered_in_all, 16 + 8 * run);
    }
}

#[test]
fn after_a_restart_an_allocation_registers_its_share_less_what_was_held_down_to_thirty_two() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    let attempts: Vec<_> = (0..40)
        .flat_map(|site| (0..4).map(move |subnet| native(0, site, subnet)))
        .collect();
    // The first run fills the /32 with its 64; the next gives it 64 - min(64, 32) = 32 more, and
    // each site 16 - min(64, 8) = 8, above the 4 it asks for.
    for (run, expected) in [(0, 64), (1, 32), (2, 32)] {
        let service = disk_service(&path);
        let (registered, refused) = register_each(&service, &attempts);
        assert_eq!(
            (registered, refused),
            (expected, 160 - expected),
            "run {run}"
        );
    }
}

#[test]
fn a_commit_that_fails_charges_no_level_of_the_source() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    let service = disk_service(&path);
    let reader = rusqlite::Connection::open(&path).unwrap();
    let site = native(0, 1, 0);
    // A read transaction held open makes the write of the registration fail to commit.
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM mailbox_registrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        register_new(&service, Some(site)),
        RegisterDecision::Internal
    );
    reader.execute_batch("COMMIT").unwrap();
    // Nothing was charged at any level: the /48 still takes its whole 16.
    assert_eq!(register_each(&service, &[site; 16]), (16, 0));
    assert_eq!(register_each(&service, &[site]), (0, 1));
}
