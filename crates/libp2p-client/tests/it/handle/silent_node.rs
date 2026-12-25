// SPDX-License-Identifier: AGPL-3.0-only
//! A node that holds its connections and answers nothing (`SIGSTOP`), read by the program in windows
//! that are shorter than the limit of one request. Each window cuts its read, whose stream stays on
//! the connection for up to 40 s, so the streams of the connection run out (ADR 0021 section 2.14,
//! "The client connection").

use pigeon_sdk::{
    InboxReads, SourceRead,
    error::{SdkError, TransportError},
};

use super::*;

/// The window of one receive, as the app asks for it.
const WINDOW: Duration = Duration::from_secs(2);
/// The window that brings the notify stream of each connection up, one interval after the first read.
const WARM_UP: Duration = Duration::from_secs(4);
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
async fn two_cut_reads_and_the_notify_stream_take_every_stream_and_the_next_read_fails() {
    let (node, address) = NodeProcess::identities_and_mailboxes();
    let device = Device::start(&address, &roles_of(&address)).await;
    let (error, reads) = window(&device, WARM_UP).await;
    assert_eq!(error, None);
    assert!(both_answered(&reads), "{reads:?}");

    node.pause();
    for cut in [1, 2] {
        let (error, reads) = window(&device, WINDOW).await;
        assert_eq!(error, None, "read {cut} is cut and gives no error");
        assert!(
            matches!(reads.mailbox(), SourceRead::NoAnswer { waited } if *waited >= cut * WINDOW),
            "the silence counts from its first read: {reads:?}"
        );
        assert_eq!(reads.intro_queue(), &SourceRead::Answered, "not reached");
    }

    let (error, reads) = window(&device, WINDOW).await;
    let error = error.expect("the third read has no stream left");
    assert!(matches!(error, TransportError::Request(_)), "{error:?}");
    assert!(
        format!("{error:?}").contains("ConnectionClosed"),
        "{error:?}"
    );
    assert_eq!(reads.mailbox(), &SourceRead::Failed(error));
    assert!(
        matches!(reads.intro_queue(), SourceRead::NoAnswer { .. }),
        "a mailbox that fails lets the round reach the queue: {reads:?}"
    );

    node.resume();
    for _ in 0..WINDOWS_AFTER {
        if both_answered(&window(&device, WINDOW).await.1) {
            return;
        }
    }
    panic!("the reads are not answered after the node runs again");
}
