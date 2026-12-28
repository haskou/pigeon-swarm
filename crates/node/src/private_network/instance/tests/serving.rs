// SPDX-License-Identifier: AGPL-3.0-only
//! The objects of a private network between two instances over real sockets.

use pigeon_net::{
    blocks::{AnswerTimeouts, ask_manifest, protocol as blocks_protocol},
    bulk::{BulkEvent, BulkStream},
};
use pigeon_proto::object_manifest::{BlockSize, ObjectManifest, ObjectRoot};

use super::*;
use crate::objects::{ImportOrder, ObjectStore, ServeLimits, ServeSettings, StoreCap};

const OBJECT: &[u8] = b"object";

/// Makes `instance` serve one object from a store in `folder`, as `settings` say. Returns its
/// root.
pub(super) fn holding(
    instance: PrivateInstance,
    folder: &tempfile::TempDir,
    settings: ServeSettings,
) -> (PrivateInstance, ObjectRoot) {
    let order = ImportOrder {
        network: &instance.name,
        cap: StoreCap::new(StoreCap::MIN_BYTES).unwrap(),
        block_size: BlockSize::MIN,
    };
    let store = ObjectStore::open(folder.path()).unwrap();
    let held = store.import_from(&order, &mut &OBJECT[..], OBJECT.len() as u64);
    let limits = ServeLimits::new(settings).unwrap();
    let objects = ObjectServing::open(folder.path(), limits).unwrap();
    (instance.serving_objects(Some(&objects)), held.unwrap().root)
}

/// The stream that `asker` asked for, or `None` when the other end refused it.
async fn opened(asker: &mut PrivateInstance) -> Option<BulkStream> {
    let search = async {
        loop {
            if let SwarmEvent::Behaviour(PrivateBehaviourEvent::Bulk(event)) =
                asker.swarm.select_next_some().await
            {
                match event {
                    BulkEvent::Opened(stream) => return Some(stream),
                    BulkEvent::OpenFailed { .. } => return None,
                    BulkEvent::Inbound(_) | BulkEvent::Full(_) => {}
                }
            }
        }
    };
    tokio::time::timeout(WAIT, search).await.unwrap()
}

/// Only one of two nodes that list each other dials, and each of them may hold what the other
/// one needs.
#[tokio::test]
async fn a_member_is_served_on_a_connection_that_either_side_dialed() {
    for holder_dials in [false, true] {
        let (mut there, mut here) = (Place::new(), Place::new());
        let mut listener = member(&mut there, 7, &[]);
        let peer = peer_flag(&listening(&mut listener).await);
        let mut dialer = member(&mut here, 7, &["--private-peer", &peer]);
        let folder = pigeon_platform::data_dir::private_tempdir().unwrap();
        let root;
        if holder_dials {
            (dialer, root) = holding(dialer, &folder, ServeSettings::default());
        } else {
            (listener, root) = holding(listener, &folder, ServeSettings::default());
        }
        dialer.dial_missing_peers();
        let connection = |event: &SwarmEvent<PrivateBehaviourEvent>| match event {
            SwarmEvent::ConnectionEstablished { connection_id, .. } => Some(*connection_id),
            _ => None,
        };
        let (of_listener, of_dialer) = tokio::join!(
            until(&mut listener, connection),
            until(&mut dialer, connection)
        );
        let (mut asker, holder, connection) = if holder_dials {
            (listener, dialer, of_listener)
        } else {
            (dialer, listener, of_dialer)
        };

        let holder_peer = holder.local_peer_id();
        let holder = tokio::spawn(holder.run());
        let bulk = &mut asker.swarm.behaviour_mut().bulk;
        bulk.open_stream(holder_peer, connection, blocks_protocol());
        let stream = opened(&mut asker).await;
        let asker = tokio::spawn(asker.run());
        let answer = match stream {
            Some(mut stream) => ask_manifest(&mut stream, &root, &AnswerTimeouts::default())
                .await
                .map_err(|error| error.to_string()),
            None => Err("the protocol is not offered".to_owned()),
        };

        assert!(
            answer.is_ok(),
            "the holder dials {holder_dials}: {answer:?}"
        );
        let manifest = ObjectManifest::decode(&answer.unwrap()).unwrap();
        assert_eq!(manifest.object_len(), OBJECT.len() as u64);
        holder.abort();
        asker.abort();
    }
}
