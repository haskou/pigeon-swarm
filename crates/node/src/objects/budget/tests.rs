// SPDX-License-Identifier: AGPL-3.0-only
//! Who counts as listed, and what is left of an answer when it ends.

use super::*;
use crate::connection_gate::native_source;

const NODE: Option<ConnectionClass> = Some(ConnectionClass::Node);

fn lists(peers: &[PeerId]) -> [ListedPeers; 2] {
    [
        ListedPeers::Public(ReplicaPeers::from_configured(peers.iter().copied())),
        ListedPeers::Private(peers.iter().copied().collect()),
    ]
}

#[test]
fn a_listed_peer_behind_another_member_pays_like_a_stranger() {
    let peer = PeerId::random();
    let source = native_source(0x2a00, 1, 1, 1);
    for listed in lists(&[peer]) {
        assert!(!listed.is_empty());
        let direct = listed.payer(Requester::Direct { peer, source }, NODE);
        assert!(matches!(direct, Payer::Listed(of) if of == peer));
        let forwarded = listed.payer(Requester::Forwarded { peer }, NODE);
        let pays = matches!(forwarded, Payer::Stranger { peer: of, source: None } if of == peer);
        assert!(pays, "{listed:?}");
    }
    assert!(lists(&[]).iter().all(ListedPeers::is_empty));
}

#[test]
fn an_answer_that_ends_leaves_no_entry_of_its_peer() {
    let limits = ServeLimits::new(ServeSettings::default()).unwrap();
    let budgets = Arc::new(Budgets::new(&limits, &ListedPeers::Private([].into())));
    let payer = Payer::Listed(PeerId::random());
    let in_progress = || budgets.state().answers.get(&payer.peer()).copied();

    let first = budgets.admit(payer);
    let second = budgets.admit(payer);
    assert_eq!(in_progress(), Some(2));
    drop(first);
    assert_eq!(in_progress(), Some(1));
    drop(second);
    assert_eq!(in_progress(), None);
}

/// A refused block is counted like a refused request, and each of them once.
#[test]
fn each_refusal_is_counted_once() {
    let settings = ServeSettings {
        gib_per_day: 1,
        answers_per_peer: 1,
        ..ServeSettings::default()
    };
    let limits = ServeLimits::new(settings).unwrap();
    let budgets = Arc::new(Budgets::new(&limits, &ListedPeers::Private([].into())));
    let payer = Payer::Listed(PeerId::random());

    let mut answer = budgets.admit(payer).unwrap();
    assert!(answer.take_block(1 << 30));
    assert_eq!(budgets.take_over_limit(), 0);
    assert!(!answer.take_block(1));
    assert!(budgets.admit(payer).is_none());

    assert_eq!(
        (budgets.take_over_limit(), budgets.take_over_limit()),
        (2, 0)
    );
}
