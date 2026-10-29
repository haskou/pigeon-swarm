// SPDX-License-Identifier: AGPL-3.0-only
//! The futures of the new device's linking are `Send`, so a client can run the
//! linking on a multi-threaded runtime with `tokio::spawn` (PS-711). A compile
//! assertion: the bodies never run.

use super::{
    super::{NewDeviceLinking, NodeAddresses},
    scene,
    scripted::{CountingDrafter, NoNodes},
};

fn assert_send<T: Send>(_: &T) {}

#[tokio::test]
async fn send_reply_and_wait_step_futures_are_send() {
    let mut scene = scene().await;
    let nodes = NodeAddresses {
        own_node: String::new(),
        reply_node: String::new(),
        directory_nodes: Vec::new(),
    };
    let connector = NoNodes::default();
    let drafter = CountingDrafter::default();
    let send_reply = scene.linking.send_reply(&connector, &drafter, &nodes);
    assert_send(&send_reply);
    drop(send_reply);
    let wait_step = scene.linking.wait_step(&connector);
    assert_send(&wait_step);
    drop(wait_step);
    // The whole linking moves to another task.
    linking_is_send(&scene.linking);
}

fn linking_is_send<C: crate::port::LinkingConnector + Send + 'static>(_: &NewDeviceLinking<C>)
where
    NewDeviceLinking<C>: Send,
{
}
