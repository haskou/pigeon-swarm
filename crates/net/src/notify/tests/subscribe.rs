// SPDX-License-Identifier: AGPL-3.0-only
//! The subscribe read: the length comes from the protocol id, never a byte more
//! is taken, and a short, reset or late stream is an error (the caller then
//! closes with no status).

use std::{future::ready, io};

use libp2p::futures::io::Cursor;
use pigeon_proto::mailbox_v1::notify::{
    INTRO_NOTIFY_SUBSCRIBE_BYTES, IntroNotifySubscribe, MAILBOX_NOTIFY_SUBSCRIBE_BYTES,
    MailboxNotifySubscribe, NotifyKind, NotifySubscribe,
};

use super::super::read_subscribe;
use crate::test_io::{ThenReset, ThenStall};

fn mailbox_bytes() -> Vec<u8> {
    let mut bytes = vec![0x11; 32];
    bytes.extend([0x33; 64]);
    bytes
}

fn intro_bytes() -> Vec<u8> {
    let mut bytes = vec![0x22; 32];
    bytes.push(0x05);
    bytes.extend([0x33; 64]);
    bytes
}

async fn never() {
    std::future::pending::<()>().await;
}

#[tokio::test]
async fn a_mailbox_subscribe_is_96_bytes_and_a_stream_of_exactly_that_is_read() {
    let mut stream = Cursor::new(mailbox_bytes());
    let subscribe = read_subscribe(&mut stream, NotifyKind::Mailbox, never())
        .await
        .unwrap();
    assert_eq!(stream.position(), 96);
    let NotifySubscribe::Mailbox(MailboxNotifySubscribe {
        mailbox_id,
        auth_proof,
    }) = subscribe
    else {
        panic!("{subscribe:?}");
    };
    assert_eq!(mailbox_id.as_bytes(), &[0x11; 32]);
    assert_eq!(auth_proof, [0x33; 64]);
}

#[tokio::test]
async fn an_intro_subscribe_is_97_bytes() {
    let mut stream = Cursor::new(intro_bytes());
    let subscribe = read_subscribe(&mut stream, NotifyKind::Intro, never())
        .await
        .unwrap();
    assert_eq!(stream.position(), 97);
    assert_eq!(
        subscribe,
        NotifySubscribe::Intro(IntroNotifySubscribe {
            account_id: [0x22; 32],
            device_id: 0x05,
            auth_proof: [0x33; 64],
        })
    );
}

#[tokio::test]
async fn bytes_after_the_layout_are_left_unread() {
    for (kind, mut bytes, layout) in [
        (
            NotifyKind::Mailbox,
            mailbox_bytes(),
            MAILBOX_NOTIFY_SUBSCRIBE_BYTES,
        ),
        (
            NotifyKind::Intro,
            intro_bytes(),
            INTRO_NOTIFY_SUBSCRIBE_BYTES,
        ),
    ] {
        bytes.extend([0xee; 500]);
        let mut stream = Cursor::new(bytes);
        read_subscribe(&mut stream, kind, never()).await.unwrap();
        assert_eq!(
            stream.position(),
            u64::try_from(layout).unwrap(),
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn a_stream_one_byte_short_ends_with_an_eof_under_each_protocol_id() {
    for (kind, bytes) in [
        (NotifyKind::Mailbox, mailbox_bytes()),
        (NotifyKind::Intro, intro_bytes()),
    ] {
        let short = bytes[..bytes.len() - 1].to_vec();
        let error = read_subscribe(&mut Cursor::new(short), kind, never())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{kind:?}");
    }
}

#[tokio::test]
async fn the_protocol_id_and_not_the_bytes_decides_the_length() {
    let error = read_subscribe(
        &mut Cursor::new(mailbox_bytes()),
        NotifyKind::Intro,
        never(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn an_empty_stream_is_short() {
    let error = read_subscribe(&mut Cursor::new(Vec::new()), NotifyKind::Mailbox, never())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn a_reset_before_all_bytes_arrived_is_the_error_of_the_stream() {
    let partial = mailbox_bytes()[..40].to_vec();
    let error = read_subscribe(
        &mut ThenReset(Cursor::new(partial)),
        NotifyKind::Mailbox,
        never(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn a_stream_that_stalls_short_is_late_when_the_wait_is_over() {
    let partial = mailbox_bytes()[..40].to_vec();
    let error = read_subscribe(
        &mut ThenStall(Cursor::new(partial)),
        NotifyKind::Mailbox,
        ready(()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn a_stream_that_never_delivers_a_byte_is_late_when_the_wait_is_over() {
    let error = read_subscribe(
        &mut ThenStall(Cursor::new(Vec::new())),
        NotifyKind::Intro,
        ready(()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn bytes_that_are_all_there_are_in_time_even_when_the_wait_is_over() {
    let subscribe = read_subscribe(
        &mut Cursor::new(mailbox_bytes()),
        NotifyKind::Mailbox,
        ready(()),
    )
    .await
    .unwrap();
    assert_eq!(subscribe.kind(), NotifyKind::Mailbox);
}

#[tokio::test]
async fn a_stream_that_stalls_after_the_whole_layout_is_not_waited_for() {
    let subscribe = read_subscribe(
        &mut ThenStall(Cursor::new(intro_bytes())),
        NotifyKind::Intro,
        never(),
    )
    .await
    .unwrap();
    assert_eq!(subscribe.kind(), NotifyKind::Intro);
}
