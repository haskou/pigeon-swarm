// SPDX-License-Identifier: AGPL-3.0-only
//! Every answer of a node to the question whether it holds an account, one test
//! for each, and what the question asks of the node. The documents are signed
//! by real accounts; only the transport is a double.

use pigeon_core::registration::network_ids;
use pigeon_crypto::{account::AccountId, error::RecordError, mothers};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use super::*;
use crate::{
    error::{RecordCause, TransportError},
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    port::NetworkEntry,
    test_broken_records::{BOTH_PARTS, identity_doc_with_broken},
    test_support::{
        account::TestAccount,
        mesh::{Ask, Mesh},
        seed,
    },
};

/// The address the question goes to. The double needs no form of it.
const NODE: &str = "node";

/// Another node of the same network.
const OTHER_NODE: &str = "other node";

/// The one request the question makes of a node.
const DOC: Op = Op::FetchRecord(RecordKind::IdentityDoc);

/// The document of `account` at `version`.
fn doc_at(account: &TestAccount, version: u64) -> Vec<u8> {
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    account
        .signer()
        .identity_doc(version, networks, None)
        .unwrap()
}

/// What a node that serves `document` for every account comes to for `asked`.
async fn served(document: Vec<u8>, asked: &AccountId) -> Result<AccountAtNode, SdkError> {
    let rule = Rule::on(DOC).answers(DirectoryResponse::FetchRecord { record: document });
    answered(rule, asked).await
}

/// What a network with the fault `rule` comes to for `asked`.
async fn answered(rule: Rule, asked: &AccountId) -> Result<AccountAtNode, SdkError> {
    let mesh: Mesh = Mesh::default();
    let network = Faulty::new(mesh, FaultPlan::new([rule]));
    account_at_node(&network, NetworkEntry::public(), NODE, *asked.as_bytes()).await
}

fn refused_record(error: RecordError) -> Result<AccountAtNode, SdkError> {
    Err(SdkError::PeerRecord(RecordCause(error)))
}

#[tokio::test]
async fn a_node_that_serves_a_document_that_verifies_holds_the_account() {
    let account = TestAccount::provisioning_a();
    let id = account.account_id();

    // The second one is older than the one the same question was answered with before.
    for version in [7, 1] {
        assert_eq!(
            served(doc_at(&account, version), &id).await,
            Ok(AccountAtNode::Held),
            "version {version}"
        );
    }
}

#[tokio::test]
async fn a_node_that_says_it_has_no_such_record_or_account_does_not_hold_it() {
    let id = TestAccount::provisioning_a().account_id();

    for code in [ErrorCode::NotFound, ErrorCode::UnknownAccount] {
        let rule = Rule::on(DOC).answers(DirectoryResponse::error(code));
        assert_eq!(
            answered(rule, &id).await,
            Ok(AccountAtNode::NotHeld),
            "{code:?}"
        );
    }
}

#[tokio::test]
async fn any_other_refusal_is_no_usable_answer() {
    let id = TestAccount::provisioning_a().account_id();

    for code in [
        ErrorCode::Invalid,
        ErrorCode::Conflict,
        ErrorCode::DeviceNotActive,
        ErrorCode::QuotaExceeded,
        ErrorCode::RegistrationClosed,
        ErrorCode::Internal,
        ErrorCode::NetworkNotListed,
    ] {
        let rule = Rule::on(DOC).answers(DirectoryResponse::error(code));
        let refused = TransportError::DirectoryRefused {
            code,
            current: None,
        };
        assert_eq!(answered(rule, &id).await, Err(SdkError::Transport(refused)));
    }
    let stale = TransportError::DirectoryRefused {
        code: ErrorCode::Stale,
        current: Some(4),
    };
    assert_eq!(
        answered(Rule::on(DOC).answers(DirectoryResponse::stale(4)), &id).await,
        Err(SdkError::Transport(stale))
    );
}

#[tokio::test]
async fn a_node_that_is_not_reached_or_does_not_answer_in_time_is_no_usable_answer() {
    let id = TestAccount::provisioning_a().account_id();

    for op in [Op::Connect(Connection::Directory), DOC] {
        assert_eq!(
            answered(Rule::on(op).fails(TransportError::TimedOut), &id).await,
            Err(SdkError::Transport(TransportError::TimedOut)),
            "{op:?}"
        );
    }
    let another_kind = DirectoryResponse::PublishRecord { version: 1 };
    assert_eq!(
        answered(Rule::on(DOC).answers(another_kind), &id).await,
        Err(SdkError::Transport(TransportError::UnexpectedResponse))
    );
}

#[tokio::test]
async fn bytes_that_do_not_verify_are_no_usable_answer() {
    let account = TestAccount::provisioning_a();
    let id = account.account_id();

    // The keys, and so the account, are right; one signature is not.
    for part in BOTH_PARTS {
        let altered = identity_doc_with_broken(&account.identity_doc(), part);
        assert_eq!(
            served(altered, &id).await,
            refused_record(RecordError::InvalidSignature)
        );
    }
    let no_record = served(b"no record".to_vec(), &id).await;
    assert!(
        matches!(
            no_record,
            Err(SdkError::PeerRecord(RecordCause(RecordError::Encoding(_))))
        ),
        "{no_record:?}"
    );
}

#[tokio::test]
async fn the_document_of_another_account_is_no_usable_answer() {
    let account = TestAccount::provisioning_a();
    let another = seed::account_id_of(mothers::provisioning_b());

    assert_eq!(
        served(account.identity_doc(), &another).await,
        refused_record(RecordError::WrongAccount)
    );
}

#[tokio::test]
async fn the_question_is_one_fetch_of_the_document_on_one_connection_of_its_own() {
    let account = TestAccount::provisioning_a();
    let id = *account.account_id().as_bytes();
    let mesh: Mesh = Mesh::default();
    mesh.serve_record_at(NODE, id, RecordKind::IdentityDoc, account.identity_doc());
    let devices = seed::first_devices(seed::device_id(1), mothers::device_auth_public_key());
    mesh.serve_record(id, RecordKind::DeviceList, account.list(1, &devices));
    let network = Faulty::new(mesh.clone(), FaultPlan::new([]));

    let held = account_at_node(&network, NetworkEntry::public(), NODE, id).await;
    let not_held = account_at_node(&network, NetworkEntry::public(), OTHER_NODE, id).await;

    assert_eq!(held, Ok(AccountAtNode::Held));
    assert_eq!(not_held, Ok(AccountAtNode::NotHeld));
    let fetch = DirectoryRequest::FetchRecord {
        kind: RecordKind::IdentityDoc,
        account_id: id,
    };
    assert_eq!(network.plan().requests(), [fetch.clone(), fetch]);
    let both = [NODE, OTHER_NODE];
    assert_eq!(
        mesh.asks(),
        both.map(|node| (node.to_owned(), Ask::Doc(id)))
    );
    assert_eq!(mesh.directory_connections(), both);
    assert_eq!(mesh.node_connections(), 0);
}
