// SPDX-License-Identifier: AGPL-3.0-only
//! The queue of the reads and the one of the commands have places of their own: the one that is full
//! answers `Busy` at the call and the other still takes a call.

use std::sync::mpsc::{Sender, channel};

use super::{
    super::{
        fixture::{PATIENCE, network, roles, start_with, until, within},
        net::Script,
    },
    home_with_bob,
};
use crate::handle::{HandleError, HandleLimits};

/// Lets the owner thread go when it drops, also after a failed assertion.
struct LetsTheOwnerGo(Option<Sender<()>>);

impl Drop for LetsTheOwnerGo {
    fn drop(&mut self) {
        drop(self.0.take());
    }
}

/// The owner thread stands still inside a dial, so it takes nothing from a queue meanwhile.
#[tokio::test]
async fn a_full_queue_of_reads_is_busy_and_takes_no_place_of_a_command_nor_the_other_way_round() {
    const DEPTH: usize = 2;
    for reads_first in [true, false] {
        within(async {
            let (home, script) = (home_with_bob(), Script::new());
            let limits = HandleLimits::new(DEPTH).unwrap();
            let handle = start_with(limits, &home, &script).await;
            let (go, stands_still) = channel::<()>();
            let go = LetsTheOwnerGo(Some(go));
            script.at_the_next_dial(move || {
                let _ = stands_still.recv_timeout(PATIENCE);
            });
            let publish = handle.publish_inbox(&network(b"public"), &roles());
            until(|| Script::count(&script.own_connects) == 1).await;

            let (mut reads, mut commands) = (Vec::new(), Vec::new());
            for fills_reads in [reads_first, !reads_first] {
                if fills_reads {
                    reads.extend((0..DEPTH).map(|_| handle.stored_node()));
                    let refused = handle.stored_node().await;
                    assert!(matches!(refused, Err(HandleError::Busy)), "{refused:?}");
                } else {
                    commands.extend((0..DEPTH).map(|_| handle.rotation_status()));
                    let refused = handle.rotation_status().await;
                    assert!(matches!(refused, Err(HandleError::Busy)), "{refused:?}");
                }
            }
            drop(go);

            assert!(publish.await.is_ok());
            for read in reads {
                assert!(read.await.is_ok(), "a queued read ran");
            }
            for command in commands {
                assert!(command.await.is_ok(), "a queued command ran");
            }
            assert!(handle.stored_node().await.is_ok());
        })
        .await;
    }
}
