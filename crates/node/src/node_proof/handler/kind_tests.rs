// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the kind of a request that offers more than one protocol: the other side picks
//! one of them, so the request is of a kind only when each of them is.

use libp2p::{
    StreamProtocol,
    core::upgrade::{ReadyUpgrade, SelectUpgrade},
    identify,
    swarm::OneShotHandler,
};

use super::*;

type Two = SelectUpgrade<ReadyUpgrade<StreamProtocol>, ReadyUpgrade<StreamProtocol>>;
type AsksTwo = OneShotHandler<Two, Two, <Two as InboundUpgradeSend>::Output>;

fn kind_of(first: StreamProtocol, second: StreamProtocol) -> StreamKind {
    let two = SelectUpgrade::new(ReadyUpgrade::new(first), ReadyUpgrade::new(second));
    request_kind::<AsksTwo>(&SubstreamProtocol::new(two, ()))
}

#[test]
fn a_request_for_two_protocols_is_of_a_kind_only_when_both_are() {
    let push = identify::PUSH_PROTOCOL_NAME;
    let other = StreamProtocol::new("/pigeon/blocks/1");

    assert_eq!(
        kind_of(identify::PROTOCOL_NAME, push.clone()),
        StreamKind::Identify
    );
    assert_eq!(kind_of(push.clone(), other.clone()), StreamKind::Other);
    assert_eq!(kind_of(other, push), StreamKind::Other);
}
