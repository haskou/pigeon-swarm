// SPDX-License-Identifier: AGPL-3.0-only
//! A node that holds its connections and answers nothing (`SIGSTOP`), read by the program in windows
//! that are shorter than the limit of one request. The read outlives the windows, so all of them
//! together hold one stream, and the read ends at its own limit (ADR 0021 section 2.14, "A read
//! that outlives its call").

use pigeon_sdk::{
    InboxReads, SourceRead,
    error::{SdkError, TransportError},
};

use super::*;
use crate::{relay::Relay, support::type_node};

/// The window of one receive, as the app asks for it.
const WINDOW: Duration = Duration::from_secs(2);
/// The window that brings the notify stream of each connection up, one interval after the first read.
const WARM_UP: Duration = Duration::from_secs(4);
/// The windows that end inside the 10 s after which `libp2p` ends a request to a node that does not
/// even agree on the protocol of the stream.
const WINDOWS_OF_ONE_REQUEST: u32 = 4;
/// All the windows with the silent node.
const WINDOWS_OF_SILENCE: u32 = 14;
/// The windows a node that runs again gets to answer both reads.
const WINDOWS_AFTER: usize = 5;

/// One window with no message: the transport error it ended with, if one did, and what the receiver
/// says of its reads after it.
async fn window(device: &Device, window: Duration) -> (Option<TransportError>, InboxReads) {
    let ended = device
        .handle
        .receive(device.receiver, window, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    let error = match ended {
        Err(HandleError::Sdk(SdkError::NothingReceived)) => None,
        Err(HandleError::Sdk(SdkError::Transport(error))) => Some(error),
        Err(other) => panic!("the window ended with {other:?}"),
        Ok(_) => panic!("nobody wrote to this device"),
    };
    let reads = device.handle.inbox_reads(device.receiver).await.unwrap();
    (error, reads)
}

fn both_answered(reads: &InboxReads) -> bool {
    [reads.mailbox(), reads.intro_queue()] == [&SourceRead::Answered; 2]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_node_holds_one_request_over_many_windows_and_the_connection_stays() {
    let (node, direct) = NodeProcess::identities_and_mailboxes();
    let relay = Relay::in_front_of(&direct);
    type_node(relay.address());
    let device = Device::start(relay.address(), &roles_of(relay.address())).await;
    let (error, reads) = window(&device, WARM_UP).await;
    assert_eq!(error, None);
    assert!(both_answered(&reads), "{reads:?}");
    let dials = relay.taken_connections();

    node.pause();
    let mut waits = WINDOW;
    for cut in 1..=WINDOWS_OF_ONE_REQUEST {
        let (error, reads) = window(&device, WINDOW).await;
        assert_eq!(error, None, "window {cut} is cut and gives no error");
        assert!(
            matches!(reads.mailbox(), SourceRead::NoAnswer { waited } if *waited >= waits),
            "the silence counts from its first read: {reads:?}"
        );
        assert_eq!(reads.intro_queue(), &SourceRead::Answered, "not reached");
        waits += WINDOW;
    }
    let mut failed = false;
    for _ in WINDOWS_OF_ONE_REQUEST..WINDOWS_OF_SILENCE {
        let (error, reads) = window(&device, WINDOW).await;
        assert!(
            matches!(error, None | Some(TransportError::TimedOut)),
            "no stream ran out: {error:?}"
        );
        failed |= reads.mailbox() == &SourceRead::Failed(TransportError::TimedOut);
    }
    assert!(failed, "the read ended at its own limit");

    node.resume();
    for _ in 0..WINDOWS_AFTER {
        if both_answered(&window(&device, WINDOW).await.1) {
            assert_eq!(relay.taken_connections(), dials, "no dial again");
            return;
        }
    }
    panic!("the reads are not answered after the node runs again");
}
