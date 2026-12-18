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
    config::test_support::parse,
    identity::open_identity,
    store::{SqliteMailboxStore, StoreLimits},
};

const DB_FILE: &str = "mailboxes.db";
const NOW_SECS: u64 = 1_800_000_000;
const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 30,
    max_blobs_per_mailbox: 10,
    mailbox_slots: None,
};
/// The admission settings of a token node that keeps four mailboxes.
const TOKEN_NODE: [&str; 4] = ["--mailbox-admission", "token", "--max-mailboxes", "4"];
/// The admission settings of an open node.
const OPEN_NODE: [&str; 4] = ["--mailbox-admission", "open", "--max-mailboxes", "4"];

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(NOW_SECS)
}

/// A private directory that holds the data directory of a node and the
/// operator key file outside it.
struct Place {
    _root: tempfile::TempDir,
    config: Config,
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
    fn started(admission: &[&str]) -> Self {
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

    fn registry(&self) -> PathBuf {
        self.data().join(DB_FILE)
    }

    fn node_secret_file(&self) -> PathBuf {
        let name = NodeInstanceName::new(&NodeInstance::Public.locator()).unwrap();
        self.data().join(NodeKeyFile::NodeSecret(name).file_name())
    }

    fn run(&self, command: AdmissionCommand) -> (Result<(), AdmissionCliError>, String) {
        let mut out = Vec::new();
        let outcome = run(&command, &self.config, DB_FILE, &clock(), &mut out);
        (outcome, String::from_utf8(out).unwrap())
    }

    fn issue_default(&self) -> String {
        let (outcome, printed) = self.run(AdmissionCommand::Issue {
            ttl: TokenTtl::DEFAULT,
        });
        outcome.unwrap();
        printed
    }

    fn tokens(&self) -> Vec<TokenEntry> {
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
fn issue_list_and_revoke_each_refuse_while_the_data_dir_lock_is_held() {
    let place = Place::started(&TOKEN_NODE);
    let (_directory, _lock) = check_locked(place.data()).unwrap();
    for command in all_commands() {
        let (outcome, printed) = place.run(command);
        assert!(
            matches!(
                outcome,
                Err(AdmissionCliError::DataDir(DataDirError::Locked { .. }))
            ),
            "{command:?}: {outcome:?}"
        );
        assert_eq!(printed, "", "{command:?} printed nothing");
    }
    assert!(place.tokens().is_empty(), "no token was made");
}

#[test]
fn the_commands_work_again_once_the_lock_is_released() {
    let place = Place::started(&TOKEN_NODE);
    {
        let (_directory, _lock) = check_locked(place.data()).unwrap();
        assert!(place.run(AdmissionCommand::List).0.is_err());
    }
    assert!(place.run(AdmissionCommand::List).0.is_ok());
    place.issue_default();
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
    assert!(matches!(outcome, Err(AdmissionCliError::TooManyTokens)));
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
        DB_FILE,
        &clock(),
        &mut Closed,
    );
    assert!(matches!(outcome, Err(AdmissionCliError::Output(_))));
    for error in [
        AdmissionCliError::NoRegistry,
        AdmissionCliError::NotATokenNode,
        AdmissionCliError::TooManyTokens,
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
