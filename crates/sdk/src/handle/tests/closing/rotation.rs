// SPDX-License-Identifier: AGPL-3.0-only
//! A rotation run that a close cuts notes no failure of a node: the round does not wait for its
//! next attempt because of a request that the close itself ended.

use std::{future::pending, sync::Arc};

use pigeon_crypto::clock::Clock;
use tokio::sync::watch;

use super::super::{
    super::{
        command::Reply,
        interrupts::{Care, Interrupts},
        shared::SharedConnector,
    },
    fixture::{network, no_deletions, no_unsent, roles},
};
use crate::{
    closing::Closing,
    error::TransportError,
    mailbox_vault::tests::handed_out_round,
    messenger::{Messenger, RotationRunReport},
    port::{DirectoryConnector, NodeConnector},
    test_support::mesh::Mesh,
};

/// What the node of the own mailbox does at the dial of the round, in which the close comes.
#[derive(Clone, Copy)]
enum Dial {
    Waits,
    Answers,
}

/// A mesh whose own-mailbox node gets the request to close at its dial.
struct ClosesAtTheDial {
    mesh: Mesh,
    dial: Dial,
    close: watch::Sender<bool>,
}

impl NodeConnector for ClosesAtTheDial {
    type Own = <Mesh as NodeConnector>::Own;
    type Outbound = <Mesh as NodeConnector>::Outbound;

    async fn connect_own(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> Result<Self::Own, TransportError> {
        self.close.send_replace(true);
        match self.dial {
            Dial::Waits => pending().await,
            Dial::Answers => self.mesh.connect_own(network, address).await,
        }
    }

    fn connect_outbound(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        self.mesh.connect_outbound(entry, address)
    }
}

impl DirectoryConnector for ClosesAtTheDial {
    type Node = <Mesh as DirectoryConnector>::Node;

    fn connect_directory(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send {
        self.mesh.connect_directory(entry, address)
    }
}

/// Runs the due round of a profile as the owner thread runs the command, with the close at the
/// dial: what the command gave, and how many rotations wait for their next attempt after it.
async fn run_closed_at(dial: Dial) -> (Option<RotationRunReport>, usize) {
    let (scene, _) = handed_out_round();
    let mesh = Mesh::default();
    let close = watch::Sender::new(false);
    let closing = Closing::of(close.subscribe());
    let connector = ClosesAtTheDial {
        mesh: mesh.clone(),
        dial,
        close,
    };
    let connector = SharedConnector::new(connector, closing.clone());
    let clock: Arc<dyn Clock> = Arc::new(scene.clock.wall_clock());
    let messenger = Messenger::new(connector, &scene.profile, clock)
        .unwrap()
        .ending_at(closing.clone());
    let mut interrupts = Interrupts::new(
        closing,
        no_deletions(&scene.profile),
        no_unsent(&scene.profile),
    );
    let (mut reply, _answer) = Reply::<RotationRunReport>::channel();
    let (network, roles) = (network(b"public"), roles());

    let run = Box::pin(messenger.run_due_rotations(&network, &roles));
    let ended = interrupts
        .drive(Care::Interruptible, &mut reply, run)
        .await
        .map(Result::unwrap);

    assert_eq!(mesh.register_attempts().len(), 0, "no node was asked");
    (ended, messenger.rotation_status().len())
}

#[tokio::test]
async fn a_rotation_run_that_a_close_cuts_leaves_no_rotation_waiting() {
    for dial in [Dial::Waits, Dial::Answers] {
        let (ended, waiting) = Box::pin(run_closed_at(dial)).await;

        assert!(ended.is_none(), "the caller gets `Closed`");
        assert_eq!(waiting, 0, "the close is no failure of the node");
    }
}
