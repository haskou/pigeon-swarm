// SPDX-License-Identifier: AGPL-3.0-only
//! What a front end is told when a node refuses a record of the first publication (ADR 0014
//! section 2.4.1): "no more accounts" is its own error for the first `IdentityDoc` alone, and every
//! other refusal stays the transport error it was, with the kept records as they were.

use pigeon_proto::{
    directory::{DirectoryResponse, ErrorCode as DirectoryErrorCode, RecordKind},
    mailbox_v1::ErrorCode,
};

use super::{TestClock, created_identity, first_resend::request, node_at};
use crate::{
    FirstPublication,
    error::{SdkError, TransportError},
    faulty::{FaultPlan, Faulty, Op, Rule},
    scripted::ScriptedDirectories,
};

const FIRST_DOCUMENT: Op = Op::PublishRecord(RecordKind::IdentityDoc);
const LATER_RECORDS: [Op; 3] = [
    Op::PublishRecord(RecordKind::DeviceList),
    Op::PublishBundle,
    Op::PublishPrekeys,
];

/// The errors of a first publication and of its resend at a node that breaks `rule`. The records
/// stay kept and unconfirmed after both, and the resend signs nothing: they are the same bytes.
async fn errors_with(rule: &Rule, case: &str) -> [SdkError; 2] {
    let mut created = created_identity();
    let plan = FaultPlan::new([rule.clone()]);
    let connector = Faulty::new(ScriptedDirectories::honest(), plan.clone());
    let published = created
        .identity
        .publish(&connector, &request(), &TestClock)
        .await
        .err()
        .unwrap_or_else(|| panic!("{case}: the publication went through"));
    let profile = &created.identity.profile;
    let kept = (
        profile.stored_publication_record().unwrap(),
        profile.stored_record("own.records.v1"),
        profile.stored_signed_floor_record().unwrap(),
    );
    assert!(kept.0.is_some() && kept.1.is_some(), "{case}: nothing kept");

    plan.set_rules([rule.clone()]);
    let resent = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .err()
        .unwrap_or_else(|| panic!("{case}: the resend went through"));

    let profile = &created.identity.profile;
    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed {
            node_address: node_at(1)
        },
        "{case}"
    );
    assert_eq!(
        (
            profile.stored_publication_record().unwrap(),
            profile.stored_record("own.records.v1"),
            profile.stored_signed_floor_record().unwrap(),
        ),
        kept,
        "{case}: the resend changed a kept record"
    );
    [published, resent]
}

fn directory_refusal(code: DirectoryErrorCode) -> SdkError {
    SdkError::Transport(TransportError::DirectoryRefused {
        code,
        current: None,
    })
}

#[tokio::test]
async fn each_answer_to_the_first_document_has_its_error() {
    for (code, expected) in [
        (
            DirectoryErrorCode::QuotaExceeded,
            SdkError::AccountLimitReached,
        ),
        (
            DirectoryErrorCode::RegistrationClosed,
            SdkError::RegistrationClosed,
        ),
        (
            DirectoryErrorCode::NetworkNotListed,
            directory_refusal(DirectoryErrorCode::NetworkNotListed),
        ),
        (
            DirectoryErrorCode::Invalid,
            directory_refusal(DirectoryErrorCode::Invalid),
        ),
        (
            DirectoryErrorCode::Conflict,
            directory_refusal(DirectoryErrorCode::Conflict),
        ),
        (
            DirectoryErrorCode::UnknownAccount,
            directory_refusal(DirectoryErrorCode::UnknownAccount),
        ),
        (
            DirectoryErrorCode::DeviceNotActive,
            directory_refusal(DirectoryErrorCode::DeviceNotActive),
        ),
        (
            DirectoryErrorCode::NotFound,
            directory_refusal(DirectoryErrorCode::NotFound),
        ),
        (
            DirectoryErrorCode::Internal,
            directory_refusal(DirectoryErrorCode::Internal),
        ),
    ] {
        let rule = Rule::on(FIRST_DOCUMENT).answers(DirectoryResponse::error(code));

        let errors = errors_with(&rule, &format!("{code:?}")).await;

        assert_eq!(errors, [expected.clone(), expected], "{code:?}");
    }
}

/// A node counts accounts for a first document only, so the same code to a later record, or in the
/// form of a mailbox answer, is not "no more accounts".
#[tokio::test]
async fn a_quota_answer_to_anything_but_the_first_document_stays_the_transport_error() {
    for op in LATER_RECORDS {
        let rule =
            Rule::on(op).answers(DirectoryResponse::error(DirectoryErrorCode::QuotaExceeded));

        let errors = errors_with(&rule, &format!("{op:?}")).await;

        let expected = directory_refusal(DirectoryErrorCode::QuotaExceeded);
        assert_eq!(errors, [expected.clone(), expected], "{op:?}");
    }

    let mailbox = TransportError::Rejected(ErrorCode::QuotaExceeded);
    let rule = Rule::on(FIRST_DOCUMENT).fails(mailbox.clone());
    let errors = errors_with(&rule, "a mailbox answer").await;
    assert_eq!(
        errors,
        [
            SdkError::Transport(mailbox.clone()),
            SdkError::Transport(mailbox)
        ]
    );
}

/// The text gives the word of the node about now, and no claim about the account.
#[test]
fn the_text_of_a_full_node_says_only_what_the_node_answered() {
    assert_eq!(
        SdkError::AccountLimitReached.to_string(),
        "this node says it takes no more accounts now: AccountLimitReached"
    );
}
