// SPDX-License-Identifier: AGPL-3.0-only
//! The gate of a target for the requester that its forwarder names.

use std::time::Duration;

use libp2p::identity::Keypair;
use pigeon_crypto::node_pow::PowDifficulty;
use pigeon_net::forwarding::{ForwardingLimits, ForwardingSettings, InnerEnd, PathNetwork};

use super::*;
use crate::forwarding::{Ends, PrivateEnds, PublicEnds};

/// The handshake of a peer without such a key would prove nothing.
#[test]
fn a_path_opens_only_for_a_peer_with_a_node_key() {
    let key = Keypair::ed25519_from_bytes([0x21; 32]).unwrap();
    let accepted = PowDifficulty::FLOOR;
    for (network, judge) in [
        (PathNetwork::Public, Ends::Public(PublicEnds { accepted })),
        (PathNetwork::Private, Ends::Private(PrivateEnds)),
    ] {
        let settings = ForwardingSettings::of(network, 4);
        let limits = ForwardingLimits::new(settings, Duration::from_secs(5), 4).unwrap();
        let mut admission = TargetAdmission::new(&limits, HashSet::new());
        let link = ConnectionId::new_unchecked(1);
        assert!(admission.link_opened(link));
        let delivery = admission.arrive(link, Instant::now()).unwrap();
        let gate = PathGate {
            admission: Arc::new(Mutex::new(admission)),
            end: OwnEnd {
                inner: InnerEnd::new(&key, None, limits.handshake()).unwrap(),
                judge,
                limits,
            },
            delivery: Mutex::new(delivery),
        };

        assert!(gate.admits_key(&key.public().to_peer_id()), "{network:?}");
        assert!(!gate.admits_key(&PeerId::random()), "{network:?}");
    }
}
