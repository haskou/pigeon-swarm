// SPDX-License-Identifier: AGPL-3.0-only
//! The text and the cause of the setup and store errors in this table: each
//! error names its own level in its text and leaves its cause to `source`.

use std::error::Error;

use pigeon_crypto::error::{CryptoError, MailboxRegistrationError};
use pigeon_platform::error_chain::chain_text;

use crate::store::{Corruption, StoreError, mailbox_byte_cap};
use crate::{
    challenge::ChallengeSetupError,
    config::{IdentityAdmissionError, SetLimitsError},
    connection_gate::PrefixLengthError,
    directory::{DirectoryOpenError, PublishShareError},
    health::Unhealthy,
    intro::{
        IntroLimitsError, IntroPurgeAlreadyBound, IntroSetupError, IntroStoreError,
        wiring::IntroWiringError,
    },
    mailbox_v1::{ConfirmSetupError, WriteSetupError, wiring::MailboxV1WiringError},
    node::NodeError,
    port_registry::{PortError, PortProtocol},
    read_auth::ReadAuthSetupError,
    records::{
        RecordStoreError, prekeys::PrekeyLimitsError, verification_gate::VerificationLimitsError,
    },
    status::StatusParseError,
    storage_policy::StoragePolicyError,
};

/// One row: a short name of the case, the error, the text of this level
/// alone, the text of the cause (`None`: no cause) and, where pinned, the
/// text that the chain printer shows.
struct Case {
    label: String,
    error: Box<dyn Error>,
    display: String,
    cause: Option<String>,
    chain: Option<String>,
}

impl Case {
    fn new(
        label: impl Into<String>,
        error: impl Error + 'static,
        display: impl Into<String>,
        cause: Option<String>,
    ) -> Self {
        Self {
            label: label.into(),
            error: Box::new(error),
            display: display.into(),
            cause,
            chain: None,
        }
    }

    fn with_chain(mut self, chain: impl Into<String>) -> Self {
        self.chain = Some(chain.into());
        self
    }
}

fn policy_not_held() -> StoragePolicyError {
    StoragePolicyError::NotHeld {
        setting: "journal_mode",
        found: "wal".to_owned(),
        expected: "delete",
    }
}

/// The rows of the stores and their storage policy.
fn store_cases() -> Vec<Case> {
    let sqlite = rusqlite::Error::InvalidQuery.to_string();
    let cap = mailbox_byte_cap(10, 5, None, 1000).unwrap_err();
    let advice = cap.to_string();
    assert!(
        advice.contains("--max-total-bytes"),
        "mailbox store: a byte cap failure: {advice}"
    );
    vec![
        Case::new(
            "mailbox store: a database failure",
            StoreError::from(rusqlite::Error::InvalidQuery),
            "mailbox store failure: the database failed",
            Some(sqlite.clone()),
        )
        .with_chain(format!(
            "mailbox store failure: the database failed: {sqlite}"
        )),
        Case::new(
            "mailbox store: a storage policy failure",
            StoreError::from(policy_not_held()),
            "mailbox store failure: the storage policy was not applied",
            Some(policy_not_held().to_string()),
        ),
        Case::new(
            "mailbox store: a byte cap failure",
            StoreError::from(cap),
            "mailbox store failure: the mailbox byte cap cannot be met",
            Some(advice),
        ),
        Case::new(
            "mailbox store: a stand-in record failure",
            StoreError::StandIn(MailboxRegistrationError::Internal),
            "mailbox store failure: cannot make the stand-in record",
            Some(MailboxRegistrationError::Internal.to_string()),
        ),
        Case::new(
            "mailbox store: a corrupt database",
            StoreError::from(Corruption::VersionLength),
            "mailbox store failure: corrupt database",
            Some("a stored version is not 8 bytes".to_owned()),
        ),
        Case::new(
            "mailbox store: an unsupported schema",
            StoreError::UnsupportedSchema {
                found: 2,
                supported: 4,
            },
            "mailbox store failure: unsupported mailbox database schema 2: \
             this node reads schema 4",
            None,
        ),
        Case::new(
            "intro store: a database failure",
            IntroStoreError::from(rusqlite::Error::InvalidQuery),
            "intro store failure: the database failed",
            Some(sqlite.clone()),
        )
        .with_chain(format!(
            "intro store failure: the database failed: {sqlite}"
        )),
        Case::new(
            "intro store: a storage policy failure",
            IntroStoreError::from(policy_not_held()),
            "intro store failure: the storage policy was not applied",
            Some(policy_not_held().to_string()),
        ),
        Case::new(
            "storage policy: a database failure",
            StoragePolicyError::from(rusqlite::Error::InvalidQuery),
            "storage policy",
            Some(sqlite),
        ),
    ]
}

/// The rows of the swarm, the stand-in keys and the health check.
fn start_cases() -> Vec<Case> {
    let addr: libp2p::Multiaddr = "/ip4/127.0.0.1/udp/9".parse().unwrap();
    let reason = libp2p::TransportError::MultiaddrNotSupported(addr.clone());
    let transport = reason.to_string();
    let stand_in = CryptoError::InvalidSignature.to_string();
    vec![
        Case::new(
            "node: a swarm build failure",
            NodeError::build(std::io::Error::other("no transport")),
            "cannot build the libp2p swarm",
            Some("no transport".to_owned()),
        )
        .with_chain("cannot build the libp2p swarm: no transport"),
        Case::new(
            "node: a listen failure",
            NodeError::Listen {
                addr: addr.clone(),
                reason,
            },
            format!("cannot listen on {addr}"),
            Some(transport),
        ),
        Case::new(
            "node: a refused port",
            NodeError::Port {
                addr: addr.clone(),
                reason: PortError::Held {
                    protocol: PortProtocol::Udp,
                    port: 9,
                },
            },
            format!("cannot reserve the port of {addr}"),
            Some("UDP port 9 is already held by another listener of this node".to_owned()),
        ),
        Case::new(
            "read auth: a failed stand-in key",
            ReadAuthSetupError::from(CryptoError::InvalidSignature),
            "cannot generate the stand-in mailbox key",
            Some(stand_in.clone()),
        ),
        Case::new(
            "mailbox write: a failed stand-in key",
            WriteSetupError::from(CryptoError::InvalidSignature),
            "cannot generate the stand-in write key",
            Some(stand_in.clone()),
        ),
        Case::new(
            "mailbox confirm: a failed stand-in key",
            ConfirmSetupError::from(CryptoError::InvalidSignature),
            "cannot generate the stand-in mailbox key",
            Some(stand_in.clone()),
        ),
        Case::new(
            "intro service: a failed stand-in key",
            IntroSetupError::from(CryptoError::InvalidSignature),
            "cannot generate the stand-in intro read key",
            Some(stand_in),
        ),
        Case::new(
            "health: a malformed status",
            Unhealthy::StatusMalformed(StatusParseError::BadHeader),
            "the status file is malformed",
            Some(StatusParseError::BadHeader.to_string()),
        ),
    ]
}

/// The rows of the wiring of the mailbox, intro and directory services.
fn wiring_cases() -> Vec<Case> {
    let ttl = ChallengeSetupError::TtlOverflowsClock {
        ttl: std::time::Duration::MAX,
    };
    let intro_store = IntroStoreError::from(rusqlite::Error::InvalidQuery).to_string();
    let intro_setup = IntroSetupError::StandInKey(CryptoError::InvalidSignature).to_string();
    let mailbox_wiring = "mailbox wiring";
    let intro_wiring = "intro wiring";
    let directory_stores = "directory stores";
    vec![
        Case::new(
            format!("{mailbox_wiring}: challenge book"),
            MailboxV1WiringError::from(ttl),
            "cannot set up the challenge book",
            Some(ttl.to_string()),
        ),
        Case::new(
            format!("{mailbox_wiring}: prefix lengths"),
            MailboxV1WiringError::from(PrefixLengthError::Ipv6OutOfRange),
            PrefixLengthError::Ipv6OutOfRange.to_string(),
            None,
        ),
        Case::new(
            format!("{mailbox_wiring}: limits of the stores"),
            MailboxV1WiringError::from(SetLimitsError::from(IntroLimitsError::BudgetBelowFloor)),
            "invalid limits of the stores",
            Some(IntroLimitsError::BudgetBelowFloor.to_string()),
        ),
        Case::new(
            format!("{intro_wiring}: store"),
            IntroWiringError::from(IntroStoreError::from(rusqlite::Error::InvalidQuery)),
            "cannot open the intro queues",
            Some(intro_store),
        ),
        Case::new(
            format!("{intro_wiring}: setup"),
            IntroWiringError::from(IntroSetupError::StandInKey(CryptoError::InvalidSignature)),
            "cannot start the intro queues",
            Some(intro_setup),
        ),
        Case::new(
            format!("{intro_wiring}: purge"),
            IntroWiringError::from(IntroPurgeAlreadyBound),
            "cannot bind the intro purge",
            Some(IntroPurgeAlreadyBound.to_string()),
        ),
        Case::new(
            "directory: a refused global limit",
            PublishShareError::from(VerificationLimitsError::JobsNotAboveLimitPlusQueue),
            "the global limit of concurrent record verifications is refused",
            Some(VerificationLimitsError::JobsNotAboveLimitPlusQueue.to_string()),
        ),
        Case::new(
            format!("{directory_stores}: admission"),
            DirectoryOpenError::from(IdentityAdmissionError::ZeroQuota),
            "invalid admission of new identities",
            Some(IdentityAdmissionError::ZeroQuota.to_string()),
        ),
        Case::new(
            format!("{directory_stores}: limits of the set"),
            DirectoryOpenError::from(SetLimitsError::from(IntroLimitsError::BudgetBelowFloor)),
            "invalid limits of the stores",
            Some(IntroLimitsError::BudgetBelowFloor.to_string()),
        ),
        Case::new(
            format!("{directory_stores}: prekey limits"),
            DirectoryOpenError::from(PrekeyLimitsError::BurstAboveRate),
            "invalid one-time prekey limits",
            Some(PrekeyLimitsError::BurstAboveRate.to_string()),
        ),
        Case::new(
            format!("{directory_stores}: verification limits"),
            DirectoryOpenError::from(VerificationLimitsError::JobsNotAboveLimitPlusQueue),
            "invalid record verification limits",
            Some(VerificationLimitsError::JobsNotAboveLimitPlusQueue.to_string()),
        ),
        Case::new(
            format!("{directory_stores}: publish share"),
            DirectoryOpenError::from(PublishShareError::Zero),
            "invalid share of publishes per source prefix",
            Some(PublishShareError::Zero.to_string()),
        ),
        Case::new(
            format!("{directory_stores}: records"),
            DirectoryOpenError::from(RecordStoreError::Database(rusqlite::Error::InvalidQuery)),
            "cannot open the directory records",
            Some(RecordStoreError::Database(rusqlite::Error::InvalidQuery).to_string()),
        ),
    ]
}

#[test]
fn an_error_that_wraps_a_cause_names_itself_and_leaves_the_cause_to_the_source() {
    let table = store_cases()
        .into_iter()
        .chain(start_cases())
        .chain(wiring_cases());
    for case in table {
        let label = &case.label;
        assert_eq!(case.error.to_string(), case.display, "{label}");
        assert_eq!(
            case.error.source().map(ToString::to_string),
            case.cause,
            "{label}"
        );
        if let Some(chain) = case.chain {
            assert_eq!(chain_text(case.error.as_ref()), chain, "{label}");
        }
    }
}
