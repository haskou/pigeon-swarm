// SPDX-License-Identifier: AGPL-3.0-only
//! When a `Register` carries the admission token this device holds, and what
//! the answer does to the held record (ADR 0021 sections 2.3.1 and 2.13.1).
//!
//! A real profile over a `SQLCipher` file holds the mailbox keys and the token;
//! the records are signed by the real mailbox key. Only the class U node is a
//! double: it names the peer id its handshake proved, answers from a script and
//! writes every `Register` it receives (with or without the token) into a log
//! that outlives the connection, so a test that swaps the connection still
//! reads every send.
//!
//! Expected API:
//! - `crate::port::OwnMailboxNode`, two provided methods:
//!   `node_peer_id(&self) -> Option<Vec<u8>>` (default `None`: the peer id the
//!   handshake proved, never a configured or learned text) and
//!   `register_admitted(&mut self, record: &MailboxRegistration, token:
//!   &AdmissionToken, permit: SendPermit<'_>) -> impl Future<Output =
//!   Result<(), TransportError>> + MaybeSend` (default: an error that is no
//!   "no answer", and no `Register` of any kind is sent).
//! - `crate::registration::admission::{Settle, settle}`: `enum Settle { Delete,
//!   Keep }` (`Debug`, `PartialEq`), `fn settle(answer: &Result<(),
//!   TransportError>) -> Settle`, one exhaustive match with no `_` arm.
//! - The token rule runs inside `ensure_registered_with`, so the inbox path
//!   (`RotationRegisterRetry::ensure_registered`) and every `Resend` share it;
//!   the rotation run (`RotationRegisterRetry::register` with `Replace`) never
//!   asks for the token.
//! - The record is written by `Profile::keep_admission_token` and read by
//!   `Profile::admission_held_for_test` (both of the record card).

use std::{
    collections::VecDeque,
    convert::Infallible,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use libp2p_identity::PeerId;
use pigeon_crypto::clock::Timer as _;
use pigeon_crypto::{
    admission_token::AdmissionToken,
    log_forms::{self, Watched},
    mailbox_key::MailboxKey,
    mailbox_proof::MailboxProofError,
    mailbox_registration::MailboxRegistration,
};
use pigeon_platform::clock::ManualClock;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    directory::ErrorCode as DirectoryErrorCode,
    invitation::{Invitation, InvitationEntry},
    mailbox_v1::{ErrorCode, MailboxBlobDigests, Register, RegistrationRecord},
};
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{Settle, settle};
use crate::{
    Profile,
    error::{SdkError, TransportError},
    identifiers::NetworkId,
    mailbox_vault::{MailboxVault, RegisteredAt as _, SendPermit},
    node_address::ConnectFailure,
    port::OwnMailboxNode,
    profile::tests::log_capture::Capture,
    registration::{
        PendingRotation, RegisterKind, Resend, RotationRegisterOutcome, RotationRegisterRetry,
        RotationRetryCause, ensure_registered_with, is_no_answer, sign_record,
    },
};

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const PASSWORD: &[u8] = b"admission register test password";
const TOKEN: &str = "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978";
const NOW_SECS: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_SECS * 1_000;
const DAY_MS: u64 = 86_400_000;
const PEER_ID_HEADER: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
const P2P_PREFIX: [u8; 3] = [0xa5, 0x03, 0x26];
/// Key byte of the node that issued the token, and of another listed node.
const ISSUER: u8 = 0x11;
const OTHER: u8 = 0x22;

fn peer_id(key: u8) -> Vec<u8> {
    let mut id = PEER_ID_HEADER.to_vec();
    id.extend([key; 32]);
    id
}

/// The address of the node of `key` that the device registers at.
fn address_of(key: u8) -> String {
    let peer_id = PeerId::from_bytes(&peer_id(key)).unwrap();
    format!("/ip4/192.0.2.1/tcp/4001/p2p/{peer_id}")
}

fn tcp4(last: u8, key: u8) -> Vec<u8> {
    let mut entry = vec![0x04, 192, 0, 2, last, 0x06];
    entry.extend(4001_u16.to_be_bytes());
    entry.extend(P2P_PREFIX);
    entry.extend(peer_id(key));
    entry
}

fn public() -> NetworkId {
    NetworkId::new(b"public".to_vec()).unwrap()
}

/// One `Register` a node double received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    /// Key byte of the node that received it.
    node: Option<u8>,
    version: u64,
    /// The printed token it carried.
    token: Option<String>,
}

type Log = Arc<Mutex<Vec<Sent>>>;

fn record_into(log: &Log, node: Option<u8>, record: &MailboxRegistration, token: Option<String>) {
    log.lock().unwrap().push(Sent {
        node,
        version: record.version(),
        token,
    });
}

/// A class U connection to the node of `key`: it names that peer id and
/// answers from `answers`, then accepts.
struct AdmissionNode {
    key: u8,
    answers: VecDeque<Result<(), TransportError>>,
    log: Log,
}

impl AdmissionNode {
    fn answer(&mut self) -> Result<(), TransportError> {
        self.answers.pop_front().unwrap_or(Ok(()))
    }
}

impl OwnMailboxNode for AdmissionNode {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        record_into(&self.log, Some(self.key), record, None);
        std::future::ready(self.answer())
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        Some(peer_id(self.key))
    }

    fn register_admitted(
        &mut self,
        record: &MailboxRegistration,
        token: &AdmissionToken,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let printed = token.to_printed().as_str().to_owned();
        record_into(&self.log, Some(self.key), record, Some(printed));
        std::future::ready(self.answer())
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }
}

/// A connection that names its peer id but keeps the provided
/// `register_admitted`.
struct PeerOnlyNode {
    key: u8,
    log: Log,
}

impl OwnMailboxNode for PeerOnlyNode {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        record_into(&self.log, Some(self.key), record, None);
        std::future::ready(Ok(()))
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        Some(peer_id(self.key))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }
}

/// A connection that keeps both provided methods: it names no peer id.
struct NamelessNode {
    log: Log,
}

impl OwnMailboxNode for NamelessNode {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        record_into(&self.log, None, record, None);
        std::future::ready(Ok(()))
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        None
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }
}

/// The issuer, slow to answer: it counts how many `Register`s with a token
/// are in flight at once over every connection that shares `in_flight`.
struct SlowIssuer {
    in_flight: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
    log: Log,
}

impl OwnMailboxNode for SlowIssuer {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        record_into(&self.log, Some(ISSUER), record, None);
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        Some(peer_id(ISSUER))
    }

    fn register_admitted(
        &mut self,
        record: &MailboxRegistration,
        token: &AdmissionToken,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let printed = token.to_printed().as_str().to_owned();
        record_into(&self.log, Some(ISSUER), record, Some(printed));
        let (in_flight, most) = (Arc::clone(&self.in_flight), Arc::clone(&self.most));
        async move {
            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            TokioTimer.sleep(Duration::from_millis(50)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            Err(TransportError::TimedOut)
        }
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }
}

/// A `Resend` that sends once more after a failure, on `next` in place of the
/// connection that failed.
struct SwapOnce {
    next: Option<AdmissionNode>,
}

impl Resend<AdmissionNode> for SwapOnce {
    type Stop = Infallible;

    fn stop_before_send(&mut self) -> Option<Infallible> {
        None
    }

    fn after_failure(
        &mut self,
        node: &mut AdmissionNode,
        error: SdkError,
    ) -> impl Future<Output = Result<Option<Infallible>, SdkError>> {
        std::future::ready(match self.next.take() {
            Some(next) => {
                *node = next;
                Ok(None)
            }
            None => Err(error),
        })
    }
}

/// A profile with one mailbox in `public`, the clock and the retry of one open.
struct Bench {
    _directory: tempfile::TempDir,
    profile: Profile,
    clock: ManualClock,
    retry: RotationRegisterRetry,
    log: Log,
}

impl Bench {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let profile =
            Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();
        let clock = ManualClock::at_unix_secs(NOW_SECS);
        MailboxVault::create(&profile, &public(), &clock).unwrap();
        Self {
            _directory: directory,
            profile,
            clock,
            retry: RotationRegisterRetry::new(),
            log: Arc::default(),
        }
    }

    /// The device holds the token of `ISSUER`, valid for a day.
    fn holding() -> Self {
        let bench = Self::new();
        bench.keep_token(NOW_MS + DAY_MS);
        bench
    }

    /// Keeps the token of an invitation that lists `ISSUER` and `OTHER`.
    fn keep_token(&self, expires_at_ms: u64) {
        let entries = [tcp4(1, ISSUER), tcp4(2, OTHER)]
            .iter()
            .map(|bytes| InvitationEntry::from_bytes(bytes).unwrap())
            .collect();
        let token = AdmissionToken::from_printed(TOKEN).unwrap().to_wire();
        let text = Invitation::new(expires_at_ms, Some((token, 0)), entries)
            .unwrap()
            .to_text();
        self.profile
            .keep_admission_token(&public(), text.as_bytes(), &self.clock)
            .unwrap();
    }

    fn held(&self) -> bool {
        self.profile
            .admission_held_for_test(&public(), &peer_id(ISSUER))
            .unwrap()
    }

    fn mailbox(&self) -> OwnMailbox {
        MailboxVault::load(&self.profile, &public())
            .unwrap()
            .expect("a mailbox")
    }

    fn node(&self, key: u8, answers: Vec<Result<(), TransportError>>) -> AdmissionNode {
        AdmissionNode {
            key,
            answers: answers.into(),
            log: Arc::clone(&self.log),
        }
    }

    /// One registration on the inbox path, at the address of the node `node`
    /// names, or of `ISSUER` when it names none.
    async fn register<N: OwnMailboxNode>(&self, node: &mut N) -> Result<u64, SdkError> {
        let named = node.node_peer_id();
        let key = named.map_or(ISSUER, |peer_id| peer_id[PEER_ID_HEADER.len()]);
        self.register_at(node, &address_of(key)).await
    }

    /// One registration on the inbox path, on a connection opened to `address`.
    async fn register_at<N: OwnMailboxNode>(
        &self,
        node: &mut N,
        address: &str,
    ) -> Result<u64, SdkError> {
        let used = self.profile.use_for_tests(b"public");
        let vault = self.profile.mailboxes_in(&used);
        self.retry
            .ensure_registered(node, address, &vault, &self.clock, self.mailbox())
            .await
            .map(|mailbox| mailbox.registration_version())
    }

    fn sent(&self) -> Vec<Sent> {
        self.log.lock().unwrap().clone()
    }

    /// Records version 1 as accepted by the node of `key`, then rotates to
    /// version 2: the next `Register` there is a write-key rotation.
    fn accepted_then_rotated(&self, key: u8) {
        let first = self.mailbox();
        self.profile.mark_at(&first, &address_of(key)).unwrap();
        MailboxVault::rotate(&self.profile, &first, &self.clock).unwrap();
    }
}

fn with_token(node: u8, version: u64) -> Sent {
    Sent {
        node: Some(node),
        version,
        token: Some(TOKEN.to_owned()),
    }
}

fn without_token(node: Option<u8>, version: u64) -> Sent {
    Sent {
        node,
        version,
        token: None,
    }
}

fn rejected(code: ErrorCode) -> TransportError {
    TransportError::Rejected(code)
}

// The settle table.

#[test]
fn only_ok_and_registration_closed_spend_the_token() {
    let deleting: [Result<(), TransportError>; 2] =
        [Ok(()), Err(rejected(ErrorCode::RegistrationClosed))];
    for answer in &deleting {
        assert_eq!(settle(answer), Settle::Delete, "{answer:?}");
    }
    let keeping: Vec<TransportError> = vec![
        rejected(ErrorCode::Unspecified),
        rejected(ErrorCode::Denied),
        rejected(ErrorCode::QuotaExceeded),
        rejected(ErrorCode::Invalid),
        rejected(ErrorCode::Internal),
        TransportError::TimedOut,
        TransportError::request(std::io::Error::other("the stream ended")),
        TransportError::connect(std::io::Error::other("no route")),
        TransportError::build(std::io::Error::other("no transport")),
        TransportError::InvalidAddress,
        TransportError::Proof(MailboxProofError::InvalidSignature),
        TransportError::TimestampRefused { node_time_ms: 1 },
        TransportError::UnexpectedResponse,
        // The directory answer of the same name is no answer to a `Register`.
        TransportError::DirectoryRefused {
            code: DirectoryErrorCode::RegistrationClosed,
            current: None,
        },
    ];
    for error in keeping {
        let answer = Err(error);
        assert_eq!(settle(&answer), Settle::Keep, "{answer:?}");
    }
}

// The first `Register` at the issuer.

#[tokio::test]
async fn the_first_register_at_the_issuer_carries_the_token_and_its_acceptance_spends_it() {
    let bench = Bench::holding();
    let mut issuer = bench.node(ISSUER, vec![]);

    assert_eq!(bench.register(&mut issuer).await, Ok(1));

    assert_eq!(bench.sent(), vec![with_token(ISSUER, 1)]);
    assert!(!bench.held(), "accepted: the token is spent");
    assert_eq!(
        bench
            .profile
            .version_at(&bench.mailbox(), &address_of(ISSUER))
            .unwrap(),
        Some(1)
    );
}

#[tokio::test]
async fn registration_closed_to_the_token_deletes_it_and_is_reported() {
    let bench = Bench::holding();
    let mut issuer = bench.node(ISSUER, vec![Err(rejected(ErrorCode::RegistrationClosed))]);

    let outcome = bench.register(&mut issuer).await;

    assert_eq!(outcome, Err(SdkError::RegistrationClosed));
    assert_eq!(bench.sent(), vec![with_token(ISSUER, 1)]);
    assert!(!bench.held(), "spent, revoked or expired at the node");
}

#[tokio::test]
async fn every_other_failure_keeps_the_token_and_the_next_register_carries_it_again() {
    let bench = Bench::holding();
    let failures = [
        rejected(ErrorCode::QuotaExceeded),
        TransportError::TimedOut,
        TransportError::request(std::io::Error::other("the stream ended")),
        rejected(ErrorCode::Internal),
        rejected(ErrorCode::Invalid),
    ];
    for failure in &failures {
        let mut issuer = bench.node(ISSUER, vec![Err(failure.clone())]);
        assert!(bench.register(&mut issuer).await.is_err(), "{failure:?}");
        assert!(bench.held(), "{failure:?}: the token is kept");
    }
    let mut issuer = bench.node(ISSUER, vec![]);
    assert_eq!(bench.register(&mut issuer).await, Ok(1));

    let expected: Vec<Sent> = (0..=failures.len())
        .map(|_| with_token(ISSUER, 1))
        .collect();
    assert_eq!(
        bench.sent(),
        expected,
        "the same version, with the token each time"
    );
    assert!(!bench.held());
}

#[tokio::test]
async fn a_denied_first_register_rotates_once_and_the_rotated_one_still_carries_the_token() {
    let bench = Bench::holding();
    let mut issuer = bench.node(ISSUER, vec![Err(rejected(ErrorCode::Denied))]);

    assert_eq!(bench.register(&mut issuer).await, Ok(2));

    assert_eq!(
        bench.sent(),
        vec![with_token(ISSUER, 1), with_token(ISSUER, 2)]
    );
    assert!(!bench.held());
}

// Which node and which `Register` get the token.

#[tokio::test]
async fn registration_closed_after_the_rotation_of_a_first_registration_is_still_a_closed_join() {
    let bench = Bench::new();
    let mut node = bench.node(
        OTHER,
        vec![
            Err(rejected(ErrorCode::Denied)),
            Err(rejected(ErrorCode::RegistrationClosed)),
        ],
    );

    assert_eq!(
        bench.register(&mut node).await,
        Err(SdkError::RegistrationClosed)
    );
    assert_eq!(bench.sent().len(), 2, "the record, then its rotation");
}

#[tokio::test]
async fn registration_closed_to_the_register_of_a_rotation_run_is_not_a_closed_join() {
    let bench = Bench::new();
    bench.accepted_then_rotated(OTHER);
    let mut node = bench.node(OTHER, vec![Err(rejected(ErrorCode::RegistrationClosed))]);

    let used = bench.profile.use_for_tests(b"public");
    let outcome = bench
        .retry
        .register(
            &mut node,
            &address_of(OTHER),
            &bench.profile.mailboxes_in(&used),
            &bench.clock,
            public().as_proto(),
            RegisterKind::Replace,
        )
        .await;

    assert!(
        matches!(outcome, Ok(RotationRegisterOutcome::Retrying)),
        "a node the mailbox is already at is not joined: the rotation waits"
    );
    let causes: Vec<_> = bench
        .retry
        .status()
        .iter()
        .map(PendingRotation::cause)
        .collect();
    assert_eq!(causes, [RotationRetryCause::Refused]);
}

#[tokio::test]
async fn every_other_answer_to_a_first_registration_keeps_its_transport_error() {
    for code in [
        ErrorCode::QuotaExceeded,
        ErrorCode::Invalid,
        ErrorCode::Internal,
    ] {
        let bench = Bench::new();
        let mut node = bench.node(OTHER, vec![Err(rejected(code))]);
        assert_eq!(
            bench.register(&mut node).await,
            Err(SdkError::Transport(rejected(code))),
            "{code:?}"
        );
    }
}

#[tokio::test]
async fn a_node_that_is_not_the_issuer_gets_no_token_and_its_answers_never_touch_it() {
    let bench = Bench::holding();
    let mut other = bench.node(OTHER, vec![Err(rejected(ErrorCode::RegistrationClosed))]);
    assert_eq!(
        bench.register(&mut other).await,
        Err(SdkError::RegistrationClosed)
    );
    assert!(bench.held(), "closed to a Register without the token");

    let mut other = bench.node(OTHER, vec![]);
    assert_eq!(bench.register(&mut other).await, Ok(1));

    assert_eq!(
        bench.sent(),
        vec![without_token(Some(OTHER), 1), without_token(Some(OTHER), 1)]
    );
    assert!(bench.held(), "accepted without the token: still unspent");
}

/// The state of the connect failure `error` is, if it is one.
fn connect_state(error: Option<SdkError>) -> Option<ConnectFailure> {
    match error {
        Some(SdkError::Transport(error)) => ConnectFailure::of(&error),
        Some(_) | None => None,
    }
}

#[tokio::test]
async fn a_connection_that_names_no_node_registers_nothing() {
    let bench = Bench::holding();
    let mut nameless = NamelessNode {
        log: Arc::clone(&bench.log),
    };

    let refused = bench.register(&mut nameless).await;

    assert_eq!(
        connect_state(refused.err()),
        Some(ConnectFailure::NodeIdChanged)
    );
    assert_eq!(
        bench.sent(),
        vec![],
        "neither a record nor the token went out"
    );
    assert!(bench.held());
    let recorded = bench
        .profile
        .version_at(&bench.mailbox(), &address_of(ISSUER));
    assert_eq!(recorded, Ok(None));
    assert_eq!(bench.mailbox().registration_version(), 1);
}

#[tokio::test]
async fn the_provided_register_admitted_refuses_and_never_falls_back_to_a_plain_register() {
    let bench = Bench::holding();
    let mut issuer = PeerOnlyNode {
        key: ISSUER,
        log: Arc::clone(&bench.log),
    };

    assert!(bench.register(&mut issuer).await.is_err());
    assert_eq!(bench.sent(), vec![], "nothing went out");
    assert!(bench.held());

    let record = sign_record(&bench.mailbox()).unwrap();
    let token = AdmissionToken::from_printed(TOKEN).unwrap();
    let permit = bench.profile.send_permit_for_test().unwrap();
    let refusal = issuer
        .register_admitted(&record, &token, permit)
        .await
        .expect_err("the provided method refuses");
    assert!(!is_no_answer(&refusal), "{refusal:?}");
    assert_eq!(settle(&Err(refusal)), Settle::Keep);
}

#[tokio::test]
async fn a_mailbox_the_node_holds_at_its_version_sends_nothing() {
    let bench = Bench::holding();
    bench
        .profile
        .mark_at(&bench.mailbox(), &address_of(ISSUER))
        .unwrap();
    let mut issuer = bench.node(ISSUER, vec![]);

    assert_eq!(bench.register(&mut issuer).await, Ok(1));

    assert_eq!(bench.sent(), vec![]);
}

#[tokio::test]
async fn a_rotated_mailbox_no_node_accepted_carries_the_token_to_the_issuer() {
    let bench = Bench::holding();
    let first = bench.mailbox();
    MailboxVault::rotate(&bench.profile, &first, &bench.clock).unwrap();
    let mut issuer = bench.node(ISSUER, vec![]);

    assert_eq!(bench.register(&mut issuer).await, Ok(2));

    assert_eq!(bench.sent(), vec![with_token(ISSUER, 2)]);
    assert!(!bench.held());
}

#[tokio::test]
async fn the_register_of_a_rotation_run_carries_no_token() {
    let bench = Bench::holding();
    bench.accepted_then_rotated(ISSUER);
    let mut issuer = bench.node(ISSUER, vec![]);

    let used = bench.profile.use_for_tests(b"public");
    let outcome = bench
        .retry
        .register(
            &mut issuer,
            &address_of(ISSUER),
            &bench.profile.mailboxes_in(&used),
            &bench.clock,
            public().as_proto(),
            RegisterKind::Replace,
        )
        .await;

    assert!(matches!(
        outcome,
        Ok(RotationRegisterOutcome::Registered(_))
    ));
    assert_eq!(bench.sent(), vec![without_token(Some(ISSUER), 2)]);
    assert!(bench.held(), "no token went out, none was spent");
}

#[tokio::test]
async fn the_peer_id_is_read_again_for_every_send_after_the_connection_changes() {
    for (first, second) in [(ISSUER, OTHER), (OTHER, ISSUER)] {
        let bench = Bench::holding();
        let mut node = bench.node(first, vec![Err(TransportError::TimedOut)]);
        let mut resend = SwapOnce {
            next: Some(bench.node(second, vec![])),
        };

        let used = bench.profile.use_for_tests(b"public");
        let ensured = ensure_registered_with(
            &mut resend,
            &mut node,
            &address_of(first),
            &bench.profile.mailboxes_in(&used),
            &bench.clock,
            bench.mailbox(),
        )
        .await;

        // The dial refuses another node at the address; were one to answer, nothing is
        // recorded for the node the address names.
        assert_eq!(
            connect_state(ensured.err()),
            Some(ConnectFailure::NodeIdChanged)
        );
        let recorded = bench
            .profile
            .version_at(&bench.mailbox(), &address_of(first));
        assert_eq!(recorded, Ok(None));
        let carried: Vec<(Option<u8>, bool)> = bench
            .sent()
            .iter()
            .map(|sent| (sent.node, sent.token.is_some()))
            .collect();
        assert_eq!(
            carried,
            vec![
                (Some(first), first == ISSUER),
                (Some(second), second == ISSUER)
            ]
        );
    }
}

// Expiry and concurrency.

#[tokio::test]
async fn a_token_is_sent_up_to_the_last_millisecond_before_its_expiry() {
    let bench = Bench::new();
    bench.keep_token(NOW_MS + 1_000);
    bench.clock.advance(Duration::from_millis(999));
    let mut issuer = bench.node(ISSUER, vec![]);

    assert_eq!(bench.register(&mut issuer).await, Ok(1));

    assert_eq!(bench.sent(), vec![with_token(ISSUER, 1)]);
}

#[tokio::test]
async fn an_expired_token_is_deleted_before_use_and_not_sent() {
    let bench = Bench::new();
    bench.keep_token(NOW_MS + 1_000);
    bench.clock.advance(Duration::from_millis(1_000));
    let mut issuer = bench.node(ISSUER, vec![Err(rejected(ErrorCode::RegistrationClosed))]);

    assert!(bench.register(&mut issuer).await.is_err());

    assert_eq!(bench.sent(), vec![without_token(Some(ISSUER), 1)]);
    assert!(!bench.held(), "deleted unused");
}

#[tokio::test(start_paused = true)]
async fn at_most_one_register_with_the_token_is_in_flight() {
    let bench = Bench::holding();
    let (in_flight, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let slow = || SlowIssuer {
        in_flight: Arc::clone(&in_flight),
        most: Arc::clone(&most),
        log: Arc::clone(&bench.log),
    };
    let (mut first, mut second) = (slow(), slow());

    let (one, two) = tokio::join!(bench.register(&mut first), bench.register(&mut second));

    assert!(one.is_err() && two.is_err());
    assert_eq!(most.load(Ordering::SeqCst), 1, "the second one waited");
    assert_eq!(
        bench.sent(),
        vec![with_token(ISSUER, 1), with_token(ISSUER, 1)],
        "no answer keeps the token, so the second one sends it after the first ended"
    );
}

// What may print.

#[tokio::test]
async fn the_register_request_and_the_log_show_no_token_byte() {
    let capture = Capture::install();
    let bench = Bench::holding();
    let mut issuer = bench.node(ISSUER, vec![Err(rejected(ErrorCode::QuotaExceeded))]);
    let failed = bench.register(&mut issuer).await.unwrap_err();
    let mut issuer = bench.node(ISSUER, vec![]);
    bench.register(&mut issuer).await.unwrap();

    let record = sign_record(&bench.mailbox()).unwrap();
    let token = AdmissionToken::from_printed(TOKEN).unwrap();
    let request = Register {
        record: RegistrationRecord {
            mailbox_public_key: record.mailbox_public_key().serialize(),
            version: record.version(),
            write_public_key: record.write_public_key().serialize(),
            signature: *record.signature().as_bytes(),
        },
        admission_token: Some(token.to_wire()),
    };
    let token_bytes = token.to_wire().as_wire_bytes().to_vec();
    let printed = format!(
        "{}\n{request:?}\n{request:#?}\n{failed} {failed:?}",
        capture.text()
    );
    log_forms::assert_no_leaks(
        &printed,
        &[
            Watched::text("the token", TOKEN),
            Watched::bytes("the token bytes", &token_bytes),
        ],
    );
}
