// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's commands on a data directory: the lock they take, the registry
//! and the node secret they never create, and what `issue`, `list` and `revoke`
//! print and store. The data directory is made the way a first start makes it:
//! an operator key file, a sealed node secret and identity, and the registry.

use std::{
    fs,
    path::{Path, PathBuf},
};

use pigeon_crypto::node_keys::NodeInstance;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    data_dir::{check_locked, prepare_locked, private_tempdir, set_permission_bits},
    key_files::{NodeInstanceName, NodeKeyFile},
};

use super::*;
use crate::{
    admission_tokens::{TokenEntry, TokenOptionError},
    config::{operator_key, test_support::parse},
    identity::{KeyFiles, open_identity},
    store::{SqliteMailboxStore, StoreLimits},
};

pub(crate) const DB_FILE: &str = "mailboxes.db";
const NOW_SECS: u64 = 1_800_000_000;
const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 30,
    max_blobs_per_mailbox: 10,
    mailbox_slots: None,
};
/// The admission settings of a token node that keeps four mailboxes.
pub(crate) const TOKEN_NODE: [&str; 4] = ["--mailbox-admission", "token", "--max-mailboxes", "4"];
/// The admission settings of an open node.
const OPEN_NODE: [&str; 4] = ["--mailbox-admission", "open", "--max-mailboxes", "4"];

pub(crate) fn clock() -> ManualClock {
    ManualClock::at_unix_secs(NOW_SECS)
}

/// A private directory that holds the data directory of a node and the
/// operator key file outside it.
pub(crate) struct Place {
    _root: tempfile::TempDir,
    pub(crate) config: Config,
}

impl Place {
    /// A place with the settings of the node and nothing made yet.
    fn new(admission: &[&str]) -> Self {
        let root = private_tempdir().unwrap();
        let keys = root.path().join("keys");
        fs::create_dir(&keys).unwrap();
        assert!(set_permission_bits(&keys, 0o700).unwrap());
        let data = root.path().join("data");
        let key_file = keys.join("operator-key");
        let mut arguments = vec![
            "--data-dir".to_owned(),
            data.display().to_string(),
            "--operator-key-file".to_owned(),
            key_file.display().to_string(),
        ];
        arguments.extend(admission.iter().map(|argument| (*argument).to_owned()));
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let config = parse(&arguments);
        Self {
            _root: root,
            config,
        }
    }

    /// A place whose node ran once: the operator key file, the sealed node
    /// secret and identity, and the registry file.
    pub(crate) fn started(admission: &[&str]) -> Self {
        let place = Self::new(admission);
        let charter = NodeCharter::mint();
        operator_key::create(&place.config, &charter).unwrap();
        let key = operator_key::load(&place.config, &charter).unwrap();
        let (data_dir, mut lock) = prepare_locked(&place.config.data_dir).unwrap();
        open_identity(
            &mut KeyFiles {
                charter: &charter,
                operator_key: &key,
                lock: &mut lock,
                directory: data_dir.path(),
                clock: &SystemClock,
            },
            &NodeInstance::Public,
        )
        .unwrap();
        drop(SqliteMailboxStore::open(&data_dir.path().join(DB_FILE), LIMITS).unwrap());
        place
    }

    /// A place whose node ran once, then lost its node secret file.
    fn without_node_secret(admission: &[&str]) -> Self {
        let place = Self::started(admission);
        fs::remove_file(place.node_secret_file()).unwrap();
        place
    }

    fn data(&self) -> &Path {
        &self.config.data_dir
    }

    pub(crate) fn registry(&self) -> PathBuf {
        self.data().join(DB_FILE)
    }

    fn node_secret_file(&self) -> PathBuf {
        let name = NodeInstanceName::new(&NodeInstance::Public.locator()).unwrap();
        self.data().join(NodeKeyFile::NodeSecret(name).file_name())
    }

    fn run(&self, command: AdmissionCommand) -> (Result<(), AdmissionCliError>, String) {
        let mut out = Vec::new();
        let outcome = run(&command, &self.config, None, DB_FILE, &clock(), &mut out);
        (outcome, String::from_utf8(out).unwrap())
    }

    fn issue_default(&self) -> String {
        let (outcome, printed) = self.run(AdmissionCommand::Issue {
            ttl: TokenTtl::DEFAULT,
        });
        outcome.unwrap();
        printed
    }

    pub(crate) fn tokens(&self) -> Vec<TokenEntry> {
        AdmissionTokenFile::open(&self.registry())
            .unwrap()
            .list(NOW_SECS * 1_000)
            .unwrap()
    }
}

fn field<'a>(printed: &'a str, name: &str) -> &'a str {
    printed
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no `{name}` line in the answer"))
}

fn all_commands() -> [AdmissionCommand; 3] {
    [
        AdmissionCommand::Issue {
            ttl: TokenTtl::DEFAULT,
        },
        AdmissionCommand::List,
        AdmissionCommand::Revoke {
            id: TokenId::from_bytes([1; 8]),
        },
    ]
}

#[test]
fn issue_refuses_while_the_data_dir_lock_is_held() {
    let place = Place::started(&TOKEN_NODE);
    let (_directory, _lock) = check_locked(place.data()).unwrap();
    let (outcome, printed) = place.run(AdmissionCommand::Issue {
        ttl: TokenTtl::DEFAULT,
    });
    assert!(
        matches!(
            outcome,
            Err(AdmissionCliError::DataDir(DataDirError::Locked { .. }))
        ),
        "{outcome:?}"
    );
    assert_eq!(printed, "", "a refused issue prints nothing");
    assert!(place.tokens().is_empty(), "no token was made");
}

/// `list` and `revoke` read no key file, so they take no lock (ADR 0031 section
/// 5.3 rule 1) and work while a node, or another command, holds it.
#[test]
fn list_and_revoke_work_while_the_data_dir_lock_is_held() {
    let place = Place::started(&TOKEN_NODE);
    let issued = place.issue_default();
    let id = TokenId::parse(field(&issued, "id")).unwrap();
    let (_directory, _lock) = check_locked(place.data()).unwrap();

    let (listed, text) = place.run(AdmissionCommand::List);
    listed.unwrap();
    assert!(text.starts_with(&id.to_string()), "{text}");
    let (revoked, answer) = place.run(AdmissionCommand::Revoke { id });
    revoked.unwrap();
    assert_eq!(answer, format!("revoked {id}\n"));
    assert_eq!(place.tokens().len(), 0);
}

#[test]
fn withdraw_takes_a_stored_token_out_and_accepts_one_that_is_gone() {
    let place = Place::started(&TOKEN_NODE);
    let id = TokenId::parse(field(&place.issue_default(), "id")).unwrap();
    let lock = lock_for_command(place.data()).unwrap();

    withdraw_token(&lock, DB_FILE, id, &clock()).unwrap();

    assert!(
        place.tokens().is_empty(),
        "the token is out of the registry"
    );
    withdraw_token(&lock, DB_FILE, id, &clock()).unwrap();
}

#[test]
fn withdraw_reports_a_registry_that_is_gone_and_leaves_nothing_behind() {
    let place = Place::started(&TOKEN_NODE);
    let id = TokenId::parse(field(&place.issue_default(), "id")).unwrap();
    let lock = lock_for_command(place.data()).unwrap();
    fs::remove_file(place.registry()).unwrap();

    let outcome = withdraw_token(&lock, DB_FILE, id, &clock());

    assert!(
        matches!(outcome, Err(AdmissionCliError::NoRegistry)),
        "{outcome:?}"
    );
}

#[test]
fn issue_works_again_once_the_lock_is_released() {
    let place = Place::started(&TOKEN_NODE);
    {
        let (_directory, _lock) = check_locked(place.data()).unwrap();
        let outcome = place
            .run(AdmissionCommand::Issue {
                ttl: TokenTtl::DEFAULT,
            })
            .0;
        assert!(outcome.is_err());
    }
    place.issue_default();
}

/// The one writer of a stuck registry: the commands that run beside a node wait
/// for it at most the busy timeout and then answer with the store error.
#[test]
fn list_beside_a_writer_that_never_ends_answers_database_busy_within_the_busy_timeout() {
    let place = Place::started(&TOKEN_NODE);
    let writer = rusqlite::Connection::open(place.registry()).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let started = std::time::Instant::now();

    let (outcome, printed) = place.run(AdmissionCommand::List);

    let waited = started.elapsed();
    assert!(
        matches!(
            &outcome,
            Err(AdmissionCliError::Store(StoreError::Database(
                rusqlite::Error::SqliteFailure(failure, _)
            ))) if failure.code == rusqlite::ErrorCode::DatabaseBusy
        ),
        "{outcome:?}"
    );
    assert_eq!(printed, "");
    assert!(
        waited < crate::store::REGISTRY_BUSY_TIMEOUT + std::time::Duration::from_secs(1),
        "waited {waited:?}"
    );
    writer.execute_batch("ROLLBACK").unwrap();
    assert!(place.run(AdmissionCommand::List).0.is_ok());
}

/// A node's write transaction ends within milliseconds: a command that meets
/// one waits for it and then runs.
#[test]
fn revoke_beside_a_writer_that_ends_soon_waits_for_it_and_succeeds() {
    let place = Place::started(&TOKEN_NODE);
    let id = TokenId::parse(field(&place.issue_default(), "id")).unwrap();
    let writer = rusqlite::Connection::open(place.registry()).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        writer.execute_batch("COMMIT").unwrap();
    });

    let (outcome, answer) = place.run(AdmissionCommand::Revoke { id });

    release.join().unwrap();
    outcome.unwrap();
    assert_eq!(answer, format!("revoked {id}\n"));
}

#[test]
fn issue_refuses_on_a_data_dir_with_no_registry_and_creates_none() {
    let place = Place::new(&TOKEN_NODE);
    drop(prepare_locked(place.data()).unwrap());
    for command in all_commands() {
        let (outcome, printed) = place.run(command);
        assert!(
            matches!(outcome, Err(AdmissionCliError::NoRegistry)),
            "{command:?}: {outcome:?}"
        );
        assert_eq!(printed, "");
        assert!(!place.registry().exists(), "{command:?}");
    }
}

#[test]
fn a_data_dir_that_does_not_exist_is_refused_and_not_created() {
    let place = Place::new(&TOKEN_NODE);
    let (outcome, printed) = place.run(AdmissionCommand::List);
    assert!(matches!(outcome, Err(AdmissionCliError::DataDir(_))));
    assert_eq!(printed, "");
    assert!(!place.data().exists());
}

/// ADR 0013 row 45: a data directory with a registry and no sealed node secret
/// gives the typed refusal of `issue`, prints no token, stores none and makes
/// no key file; the node secret is never made here.
#[test]
fn issue_refuses_with_no_sealed_node_secret_and_makes_no_file() {
    let place = Place::without_node_secret(&TOKEN_NODE);
    let before = fs::read_dir(place.data()).unwrap().count();

    let (outcome, printed) = place.run(AdmissionCommand::Issue {
        ttl: TokenTtl::DEFAULT,
    });

    assert!(
        matches!(
            outcome,
            Err(AdmissionCliError::NodeSecret(
                IdentityError::NoNodeSecret { .. }
            ))
        ),
        "{outcome:?}"
    );
    assert_eq!(printed, "", "a refused issue shows no token");
    assert!(place.tokens().is_empty(), "no token was stored");
    assert!(
        !place.node_secret_file().exists(),
        "no node secret was made"
    );
    assert_eq!(fs::read_dir(place.data()).unwrap().count(), before);
}

/// The node secret opens only under the operator key that sealed it: another
/// key file refuses the issue, which prints and stores nothing.
#[test]
fn issue_refuses_with_another_operator_key_and_stores_no_token() {
    let place = Place::started(&TOKEN_NODE);
    let key_file = place.config.operator_key_file.clone().unwrap();
    fs::remove_file(&key_file).unwrap();
    operator_key::create(&place.config, &NodeCharter::mint()).unwrap();

    let (outcome, printed) = place.run(AdmissionCommand::Issue {
        ttl: TokenTtl::DEFAULT,
    });

    assert!(
        matches!(
            outcome,
            Err(AdmissionCliError::NodeSecret(IdentityError::Open { .. }))
        ),
        "{outcome:?}"
    );
    assert_eq!(printed, "");
    assert!(place.tokens().is_empty(), "no token was stored");
}

#[test]
fn issue_refuses_without_an_operator_key_file_setting() {
    let mut place = Place::started(&TOKEN_NODE);
    place.config.operator_key_file = None;

    let (outcome, printed) = place.run(AdmissionCommand::Issue {
        ttl: TokenTtl::DEFAULT,
    });

    assert!(
        matches!(
            outcome,
            Err(AdmissionCliError::OperatorKey(
                OperatorKeyError::SettingMissing
            ))
        ),
        "{outcome:?}"
    );
    assert_eq!(printed, "");
    assert!(place.tokens().is_empty(), "no token was stored");
}

/// `list` and `revoke` read no key: they work with no operator key setting and
/// no node secret.
#[test]
fn list_and_revoke_need_neither_the_operator_key_nor_the_node_secret() {
    let mut place = Place::started(&TOKEN_NODE);
    let id = field(&place.issue_default(), "id").to_owned();
    fs::remove_file(place.node_secret_file()).unwrap();
    place.config.operator_key_file = None;

    let (listed, text) = place.run(AdmissionCommand::List);
    listed.unwrap();
    assert!(text.starts_with(&id), "{text}");
    let (revoked, _) = place.run(AdmissionCommand::Revoke {
        id: TokenId::parse(&id).unwrap(),
    });
    revoked.unwrap();
    assert!(place.tokens().is_empty(), "no token was stored");
}

#[test]
fn issue_prints_the_token_once_with_its_id_and_expiry_and_stores_only_its_hash() {
    let place = Place::started(&TOKEN_NODE);
    let printed = place.issue_default();
    let token = AdmissionToken::from_printed(field(&printed, "token")).unwrap();
    let hash = token.hash();
    assert_eq!(field(&printed, "id"), TokenId::of(&hash).to_string());
    let expires = NOW_SECS * 1_000 + TokenTtl::DEFAULT.millis();
    assert_eq!(field(&printed, "expires_at_ms"), expires.to_string());
    assert_eq!(printed.lines().count(), 3);

    assert_eq!(
        place.tokens(),
        [TokenEntry {
            id: TokenId::of(&hash),
            expires_at_ms: expires
        }]
    );
    let bytes = fs::read(place.registry()).unwrap();
    let printed_token = field(&printed, "token").as_bytes();
    assert!(
        !bytes
            .windows(printed_token.len())
            .any(|w| w == printed_token)
    );
}

#[test]
fn two_issues_print_two_different_tokens() {
    let place = Place::started(&TOKEN_NODE);
    let (first, second) = (place.issue_default(), place.issue_default());
    assert_ne!(field(&first, "token"), field(&second, "token"));
    assert_ne!(field(&first, "id"), field(&second, "id"));
}

#[test]
fn issue_needs_a_token_node_with_a_quota_and_prints_nothing_without_one() {
    let place = Place::started(&OPEN_NODE);
    let (outcome, printed) = place.run(AdmissionCommand::Issue {
        ttl: TokenTtl::DEFAULT,
    });
    assert!(matches!(outcome, Err(AdmissionCliError::NotATokenNode)));
    assert_eq!(printed, "");
    assert!(place.tokens().is_empty(), "no token was stored");
}

#[test]
fn issue_stops_at_the_quota_of_unspent_tokens() {
    let place = Place::started(&TOKEN_NODE);
    for _ in 0..4 {
        place.issue_default();
    }
    let (outcome, printed) = place.run(AdmissionCommand::Issue {
        ttl: TokenTtl::DEFAULT,
    });
    assert!(matches!(
        outcome,
        Err(AdmissionCliError::Issue(IssueError::TooManyTokens))
    ));
    assert_eq!(printed, "", "a refused issue shows no token");
}

#[test]
fn list_shows_ids_and_expiry_and_revoke_takes_one_away() {
    let place = Place::started(&TOKEN_NODE);
    let (first, second) = (place.issue_default(), place.issue_default());
    let (outcome, listed) = place.run(AdmissionCommand::List);
    outcome.unwrap();
    assert_eq!(listed.lines().count(), 2);
    for printed in [&first, &second] {
        assert!(listed.contains(field(printed, "id")), "{listed}");
        assert!(!listed.contains(field(printed, "token")), "{listed}");
    }

    let id = TokenId::parse(field(&first, "id")).unwrap();
    let (outcome, answer) = place.run(AdmissionCommand::Revoke { id });
    outcome.unwrap();
    assert_eq!(answer, format!("revoked {id}\n"));
    let (_, listed) = place.run(AdmissionCommand::List);
    assert_eq!(listed.lines().count(), 1);
    assert!(!listed.contains(field(&first, "id")));
}

#[test]
fn revoking_an_id_that_names_no_token_is_an_error() {
    let place = Place::started(&TOKEN_NODE);
    place.issue_default();
    let id = TokenId::from_bytes([0xEE; 8]);
    let (outcome, printed) = place.run(AdmissionCommand::Revoke { id });
    assert!(matches!(outcome, Err(AdmissionCliError::UnknownToken)));
    assert_eq!(printed, "");
    assert_eq!(place.run(AdmissionCommand::List).1.lines().count(), 1);
}

#[test]
fn an_expired_token_is_not_listed() {
    let place = Place::started(&TOKEN_NODE);
    let short = TokenTtl::new(std::time::Duration::from_secs(3_600)).unwrap();
    let (outcome, _) = place.run(AdmissionCommand::Issue { ttl: short });
    outcome.unwrap();
    // The same directory two hours later: the token has expired.
    let mut out = Vec::new();
    run(
        &AdmissionCommand::List,
        &place.config,
        None,
        DB_FILE,
        &ManualClock::at_unix_secs(NOW_SECS + 7_200),
        &mut out,
    )
    .unwrap();
    assert_eq!(out, b"");
}

#[test]
fn a_failed_answer_is_an_output_error_and_every_error_has_its_text() {
    struct Closed;
    impl io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let place = Place::started(&TOKEN_NODE);
    place.issue_default();
    let outcome = run(
        &AdmissionCommand::List,
        &place.config,
        None,
        DB_FILE,
        &clock(),
        &mut Closed,
    );
    assert!(matches!(outcome, Err(AdmissionCliError::Output(_))));
    for error in [
        AdmissionCliError::NoRegistry,
        AdmissionCliError::NotATokenNode,
        AdmissionCliError::Issue(IssueError::TooManyTokens),
        AdmissionCliError::UnknownToken,
        AdmissionCliError::AmbiguousToken,
        AdmissionCliError::Draw(CryptoError::ClockBeforeEpoch),
        AdmissionCliError::OperatorKey(OperatorKeyError::SettingMissing),
        AdmissionCliError::NodeSecret(IdentityError::NoNodeSecret {
            node_secret: PathBuf::from("node-secret.public.v1"),
        }),
    ] {
        assert!(error.to_string().is_ascii());
    }
    assert_ne!(TokenOptionError::TtlForm.to_string(), "");
}

#[test]
fn the_data_dir_refusal_names_what_was_refused_and_leaves_the_cause_to_the_source() {
    use std::error::Error as _;

    let error = AdmissionCliError::DataDir(DataDirError::Locked {
        path: PathBuf::from("/data"),
    });

    assert_eq!(
        error.to_string(),
        "the data directory is refused, or a node or another command holds its lock"
    );
    assert!(error.source().unwrap().to_string().contains("/data"));
}

#[test]
fn a_token_that_cannot_be_recorded_is_one_variant_that_keeps_the_issue_error() {
    use std::error::Error as _;

    let error = AdmissionCliError::from(IssueError::TooManyTokens);

    assert!(matches!(
        error,
        AdmissionCliError::Issue(IssueError::TooManyTokens)
    ));
    assert_eq!(
        error.to_string(),
        "the admission token could not be recorded"
    );
    assert!(
        error
            .source()
            .unwrap()
            .to_string()
            .contains("as many unspent admission tokens")
    );
}
