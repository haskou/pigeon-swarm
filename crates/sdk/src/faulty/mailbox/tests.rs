// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox side of the wrapper: a rule fires on the connection and the
//! call it names, and the plan logs every call.

use std::{
    future::{Future, ready},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_crypto::{mailbox_key::MailboxKey, mailbox_write_key::MailboxWriteKey};
use pigeon_proto::{
    directory::{DirectoryResponse, ErrorCode},
    mailbox_id::MailboxId,
    mailbox_v1::{MailboxBlobDigest, MailboxBlobDigests, limits::MAILBOX_BLOB_DIGEST_BYTES},
};

use crate::faulty::{Connection, FaultPlan, Faulty, Op, Rule};
use crate::{
    error::{IntroSendError, TransportError},
    port::{IntroNode, NodeConnector, OutboundNode, OwnMailboxNode, PutPermit, SendPermit},
    scripted::{NoOutbound, NoOwn},
    test_support::{account::TestAccount, mesh::Mesh},
};

const MAILBOX: [u8; 32] = [3; 32];
const ADDRESS: &str = "node";

fn connector(rules: impl IntoIterator<Item = Rule>) -> (Faulty<Mesh>, Mesh) {
    let mesh = Mesh::default();
    (Faulty::new(mesh.clone(), FaultPlan::new(rules)), mesh)
}

async fn put(node: &mut impl OutboundNode, blob: Vec<u8>) -> Result<(), TransportError> {
    let write_key = MailboxWriteKey::generate_for_tests().unwrap();
    let permit = PutPermit::from(SendPermit::for_test());
    node.put(&MailboxId::new(MAILBOX), blob, &write_key, 0, permit)
        .await
}

#[tokio::test]
async fn a_held_put_is_answered_as_stored_and_the_node_never_sees_it() {
    let (holding, held_mesh) = connector([Rule::on(Op::Put).holds()]);
    let (plain, plain_mesh) = connector([]);

    let held = put(
        &mut holding
            .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
            .await
            .unwrap(),
        vec![7, 1],
    )
    .await;
    let sent = put(
        &mut plain
            .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
            .await
            .unwrap(),
        vec![7, 1],
    )
    .await;

    assert_eq!((held, sent), (Ok(()), Ok(())), "both answer as stored");
    assert_eq!(held_mesh.put_attempts(MAILBOX), 0, "the node saw nothing");
    assert_eq!(
        plain_mesh.put_attempts(MAILBOX),
        1,
        "no rule, the node saw it"
    );
    let kept = holding.plan().held_puts();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        (kept[0].mailbox, kept[0].blob.clone()),
        (MailboxId::new(MAILBOX), vec![7, 1])
    );
    assert!(plain.plan().held_puts().is_empty());
}

#[tokio::test]
async fn a_held_intro_is_kept_for_the_test_and_handed_over_once() {
    let (holding, held_mesh) = connector([Rule::on(Op::SendIntro).holds()]);
    let (plain, plain_mesh) = connector([]);
    let (first, _) = TestAccount::provisioning_a().two_devices();
    let mut held_node = holding
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await
        .unwrap();
    let mut plain_node = plain
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await
        .unwrap();

    let held = held_node
        .send_intro(&first, vec![9, 2], SendPermit::for_test())
        .await;
    let sent = plain_node
        .send_intro(&first, vec![9, 2], SendPermit::for_test())
        .await;

    assert_eq!((held, sent), (Ok(()), Ok(())));
    assert_eq!(held_mesh.intro_attempts(), 0, "the node saw nothing");
    assert_eq!(plain_mesh.intro_attempts(), 1, "no rule, the node saw it");
    let taken = holding.plan().take_held_intros();
    assert_eq!(taken.len(), 1);
    assert_eq!(
        (taken[0].device, taken[0].blob.clone()),
        (first, vec![9, 2])
    );
    assert!(
        holding.plan().take_held_intros().is_empty(),
        "handed over once"
    );
}

#[tokio::test]
async fn a_ticket_refusal_for_one_device_leaves_the_other_device_through() {
    let (first, second) = TestAccount::provisioning_a().two_devices();
    let rule = Rule::on(Op::SendIntro)
        .to(first.device_id())
        .refuses_ticket();
    let (faulty, mesh) = connector([rule]);
    let mut node = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await
        .unwrap();

    let refused = node
        .send_intro(&first, vec![1], SendPermit::for_test())
        .await;
    let passed = node
        .send_intro(&second, vec![1], SendPermit::for_test())
        .await;

    assert_eq!(refused, Err(IntroSendError::TicketRefused));
    assert_eq!(passed, Ok(()));
    assert_eq!(
        mesh.intro_recipients().len(),
        1,
        "only the second device's blob reached the node"
    );
}

#[tokio::test]
async fn a_rule_with_a_tag_fires_for_the_connector_with_that_tag_only() {
    let rule = Rule::on(Op::Put)
        .tagged(2)
        .fails(TransportError::InvalidAddress);
    let (first, _) = connector([rule]);
    let second = first.clone().tagged(2);
    let first = first.tagged(1);

    let untagged = put(
        &mut first
            .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
            .await
            .unwrap(),
        vec![1],
    )
    .await;
    let tagged = put(
        &mut second
            .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
            .await
            .unwrap(),
        vec![1],
    )
    .await;

    assert_eq!(untagged, Ok(()), "tag 1 is not the rule's");
    assert_eq!(tagged, Err(TransportError::InvalidAddress), "tag 2 is");
}

#[tokio::test]
async fn the_log_names_address_operation_tag_mailbox_first_byte_and_the_put_outcome() {
    let rules = [
        Rule::on(Op::Put).call(2).lose(),
        Rule::on(Op::Put).call(3).holds(),
    ];
    let (faulty, _) = connector(rules);
    let faulty = faulty.tagged(5);
    let mut own = faulty
        .connect_own(&crate::NetworkId::public(), ADDRESS)
        .await
        .unwrap();
    let fetched = own.fetch(&MailboxKey::generate_for_tests().unwrap()).await;
    let mut node = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), "other")
        .await
        .unwrap();

    let first = put(&mut node, vec![4]).await;
    let second = put(&mut node, vec![5]).await;
    let third = put(&mut node, vec![6]).await;

    assert_eq!(fetched, Ok(Vec::new()));
    assert_eq!(
        (first, second, third),
        (Ok(()), Err(TransportError::TimedOut), Ok(()))
    );
    let log = faulty.plan().log();
    let seen: Vec<_> = log
        .iter()
        .map(|call| (call.op, call.tag, call.address.as_str(), call.first_byte))
        .collect();
    assert_eq!(
        seen,
        [
            (Some(Op::Connect(Connection::Own)), 5, ADDRESS, None),
            (Some(Op::Fetch), 5, ADDRESS, None),
            (Some(Op::Connect(Connection::Outbound)), 5, "other", None),
            (Some(Op::Put), 5, "other", Some(4)),
            (Some(Op::Put), 5, "other", Some(5)),
            (Some(Op::Put), 5, "other", Some(6)),
        ]
    );
    assert_eq!(log[3].mailbox, Some(MailboxId::new(MAILBOX)));
    assert_eq!(log[3].outcome, Some(Ok(())), "forwarded and stored");
    assert_eq!(
        log[4].outcome,
        Some(Err(TransportError::TimedOut)),
        "lost: what the caller got"
    );
    assert_eq!(log[5].outcome, None, "held: no answer of a node");
    assert_eq!(log[1].outcome, None, "only a put has an outcome");
}

#[tokio::test]
async fn a_rule_on_a_class_u_call_fires_on_that_call_and_the_next_one_is_forwarded() {
    let rules = [
        Rule::on(Op::Fetch).call(1).lose(),
        Rule::on(Op::Confirm)
            .call(1)
            .fails(TransportError::InvalidAddress),
    ];
    let (faulty, _) = connector(rules);
    let mut own = faulty
        .connect_own(&crate::NetworkId::public(), ADDRESS)
        .await
        .unwrap();
    let key = MailboxKey::generate_for_tests().unwrap();
    let digests =
        MailboxBlobDigests::new(vec![MailboxBlobDigest::new([1; MAILBOX_BLOB_DIGEST_BYTES])])
            .unwrap();

    let lost = own.fetch(&key).await;
    let forwarded = own.fetch(&key).await;
    let failed = own.confirm(&key, 1, &digests).await;
    let confirmed = own.confirm(&key, 1, &digests).await;

    assert_eq!(lost, Err(TransportError::TimedOut));
    assert_eq!(forwarded, Ok(Vec::new()));
    assert_eq!(failed, Err(TransportError::InvalidAddress));
    assert_eq!(confirmed, Ok(()), "the call after the rule is forwarded");
}

#[tokio::test]
async fn a_failed_dial_opens_no_connection_and_a_hook_runs_once_per_dial() {
    let dials = Arc::new(AtomicUsize::new(0));
    let hook = {
        let dials = Arc::clone(&dials);
        Arc::new(move || {
            dials.fetch_add(1, Ordering::SeqCst);
        })
    };
    let rules = [
        Rule::on(Op::Connect(Connection::Own)).fails(TransportError::InvalidAddress),
        Rule::on(Op::Connect(Connection::Outbound)).runs(hook),
    ];
    let (faulty, mesh) = connector(rules);

    let own = faulty
        .connect_own(&crate::NetworkId::public(), ADDRESS)
        .await;
    let first = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await;
    let second = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await;

    assert_eq!(own.err(), Some(TransportError::InvalidAddress));
    assert!(first.is_ok() && second.is_ok());
    assert!(
        mesh.own_connections().is_empty(),
        "the node was never dialled"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 2, "one run per outbound dial");
}

#[test]
fn an_action_that_cannot_happen_to_its_operation_is_refused_when_the_rule_is_built() {
    let refused = [
        catch_unwind(AssertUnwindSafe(|| {
            Rule::on(Op::Put).answers(DirectoryResponse::error(ErrorCode::Stale))
        })),
        catch_unwind(AssertUnwindSafe(|| Rule::on(Op::Fetch).holds())),
        catch_unwind(AssertUnwindSafe(|| Rule::on(Op::Put).refuses_ticket())),
    ];

    assert!(refused.iter().all(Result::is_err), "all three are refused");
    assert!(
        catch_unwind(AssertUnwindSafe(|| Rule::on(Op::Put).holds())).is_ok(),
        "a hold fits a put"
    );
    assert!(
        catch_unwind(AssertUnwindSafe(|| Rule::on(Op::SendIntro).refuses_ticket())).is_ok(),
        "a ticket refusal fits a send_intro"
    );
}

#[tokio::test]
async fn a_connection_is_held_from_its_dial_until_it_is_dropped_and_the_most_is_of_one_moment() {
    let (faulty, _) = connector([]);
    let plan = faulty.plan();
    let own = faulty
        .connect_own(&crate::NetworkId::public(), ADDRESS)
        .await
        .unwrap();
    let mark = plan.mark();
    for _ in 0..2 {
        drop(
            faulty
                .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
                .await
                .unwrap(),
        );
    }
    let elsewhere = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), "other")
        .await
        .unwrap();

    let held = plan.held(ADDRESS);

    assert_eq!(held.len(), 1);
    assert_eq!((held[0].number, held[0].kind), (0, Connection::Own));
    assert_eq!(plan.held("other").len(), 1);
    assert_eq!(
        plan.most_held(mark, ADDRESS, None),
        2,
        "the own one and one of the two that followed each other"
    );
    assert_eq!(plan.most_held(mark, ADDRESS, Some(Connection::Own)), 1);
    assert_eq!(plan.most_held(mark, "other", None), 1);
    let opened = plan.opened_since(mark);
    let numbers: Vec<_> = opened.iter().map(|one| one.number).collect();
    assert_eq!(numbers, [1, 2, 3], "the own one is before the mark");
    drop((own, elsewhere));
    assert_eq!((plan.held(ADDRESS).len(), plan.held("other").len()), (0, 0));
    assert_eq!(plan.most_held(plan.mark(), ADDRESS, None), 0, "a new mark");
}

/// A connector whose connections can be cloned, as the ones of the mesh cannot.
struct Cloneable;

impl NodeConnector for Cloneable {
    type Own = NoOwn;
    type Outbound = NoOutbound;

    fn connect_own(
        &self,
        _network: &crate::NetworkId,
        _address: &str,
    ) -> impl Future<Output = Result<NoOwn, TransportError>> + Send {
        ready(Ok(NoOwn))
    }

    fn connect_outbound(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<NoOutbound, TransportError>> + Send {
        ready(Ok(NoOutbound))
    }
}

#[tokio::test]
async fn a_clone_of_a_connection_is_no_second_one_and_ends_with_the_last_clone() {
    let faulty = Faulty::new(Cloneable, FaultPlan::default());
    let node = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await
        .unwrap();
    let clone = node.clone();
    let while_both = faulty.plan().held(ADDRESS).len();

    drop(node);
    let after_one = faulty.plan().held(ADDRESS).len();
    drop(clone);

    assert_eq!((while_both, after_one), (1, 1));
    assert_eq!(faulty.plan().held(ADDRESS).len(), 0);
}

#[tokio::test]
async fn a_dial_that_fails_holds_nothing_and_a_new_phase_forgets_no_connection() {
    let rule = Rule::on(Op::Connect(Connection::Outbound))
        .call(1)
        .fails(TransportError::TimedOut);
    let (faulty, _) = connector([rule]);

    let failed = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await;
    let after_failure = faulty.plan().held(ADDRESS).len();
    let mut node = faulty
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS)
        .await
        .unwrap();
    faulty.plan().begin([]);
    let sent = put(&mut node, vec![1]).await;

    assert_eq!(failed.err(), Some(TransportError::TimedOut));
    assert_eq!(after_failure, 0);
    assert_eq!(faulty.plan().held(ADDRESS).len(), 1);
    assert_eq!(sent, Ok(()));
    let log = faulty.plan().log();
    assert_eq!(log[0].connection, Some(0), "the call names its connection");
}
