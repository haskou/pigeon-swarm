// SPDX-License-Identifier: AGPL-3.0-only
//! Reads and answers of a hop: exact lengths and a fixed wait.

use std::time::Duration;

use libp2p::futures::{AsyncReadExt as _, AsyncWriteExt as _, future::join};
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopFrameError, HopKind, InnerProtocol};
use tokio::time::Instant;

use super::{
    super::{HopAskError, HopReadError, answer_hop, ask_hop, read_hop},
    HANDSHAKE, peer, peer_bytes,
    pipe::pipe,
};

fn frame() -> HopFrame {
    HopFrame {
        kind: HopKind::Request,
        inner: InnerProtocol::Blocks,
        peer: peer_bytes(&peer(3)),
    }
}

/// The 40 bytes of [`frame`], by their layout.
fn frame_bytes() -> Vec<u8> {
    [&[0x01, 0x01][..], &peer(3).to_bytes()].concat()
}

#[tokio::test(start_paused = true)]
async fn a_frame_is_read_in_exactly_40_bytes() {
    let (mut other, mut stream) = pipe(1024);
    let watch = stream.watch();
    let sent = [&frame_bytes()[..], b"\x16\x03\x01"].concat();
    other.write_all(&sent).await.expect("room");

    let read = read_hop(&mut stream, HANDSHAKE).await;

    assert!(matches!(read, Ok(read) if read == frame()), "{read:?}");
    assert_eq!(watch.read(), 40, "the rest belongs to the inner channel");
}

#[tokio::test(start_paused = true)]
async fn a_stream_without_its_40_bytes_ends_after_the_handshake_time() {
    for sent in [0, 39] {
        let (mut other, mut stream) = pipe(1024);
        other.write_all(&frame_bytes()[..sent]).await.expect("room");
        let start = Instant::now();

        let read = read_hop(&mut stream, HANDSHAKE).await;

        assert!(matches!(read, Err(HopReadError::TimedOut)), "{read:?}");
        assert_eq!(start.elapsed().as_secs(), 5, "{sent} bytes");
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_that_is_cut_or_refused_is_an_error_of_its_own() {
    let (mut other, mut stream) = pipe(1024);
    other.write_all(&frame_bytes()[..39]).await.expect("room");
    drop(other);
    let read = read_hop(&mut stream, HANDSHAKE).await;
    let is_cut = matches!(&read, Err(HopReadError::Interrupted(error))
        if error.kind() == std::io::ErrorKind::UnexpectedEof);
    assert!(is_cut, "{read:?}");

    let (mut other, mut stream) = pipe(1024);
    let mut bytes = frame_bytes();
    bytes[1] = 0x02;
    other.write_all(&bytes).await.expect("room");
    let read = read_hop(&mut stream, HANDSHAKE).await;
    let refused = HopFrameError::InnerProtocol;
    assert!(
        matches!(read, Err(HopReadError::Refused(error)) if error == refused),
        "{read:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_hop_is_asked_with_its_frame_and_answered_with_one_byte() {
    for (code, byte) in [(HopCode::Ok, 0x00), (HopCode::TargetUnavailable, 0x06)] {
        let (mut asking, mut other) = pipe(1024);
        let watch = asking.watch();
        let answering = async {
            let mut read = [0; 40];
            other.read_exact(&mut read).await.expect("a frame");
            answer_hop(&mut other, code).await.expect("room");
            // The first byte of the inner channel may come right behind it.
            other.write_all(&[0x16]).await.expect("room");
            (read, other.watch().written())
        };

        let frame = frame();
        let asked = ask_hop(&mut asking, &frame, HANDSHAKE);
        let whole = tokio::time::timeout(HANDSHAKE, join(asked, answering)).await;
        assert!(whole.is_ok(), "the 40 bytes of the frame never came");
        let (answer, (read, written)) = whole.expect("both ends");

        assert_eq!(read[..], frame_bytes());
        assert_eq!(written, [byte, 0x16]);
        assert!(
            matches!(answer, Ok(answer) if answer == code),
            "{answer:?} for {code:?}"
        );
        assert_eq!(watch.read(), 1, "the next byte is of the inner channel");
    }
}

#[tokio::test(start_paused = true)]
async fn a_hop_without_a_good_answer_is_no_open_hop() {
    let (mut asking, _silent) = pipe(1024);
    let start = Instant::now();
    let answer = ask_hop(&mut asking, &frame(), HANDSHAKE).await;
    assert!(matches!(answer, Err(HopAskError::TimedOut)), "{answer:?}");
    assert_eq!(start.elapsed(), Duration::from_secs(5));

    let (mut asking, mut other) = pipe(1024);
    other.write_all(&[0x07]).await.expect("room");
    let answer = ask_hop(&mut asking, &frame(), HANDSHAKE).await;
    assert!(
        matches!(answer, Err(HopAskError::UnknownCode(0x07))),
        "{answer:?}"
    );

    let (mut asking, mut other) = pipe(1024);
    other.close().await.expect("a close");
    let answer = ask_hop(&mut asking, &frame(), HANDSHAKE).await;
    assert!(
        matches!(answer, Err(HopAskError::Interrupted(_))),
        "{answer:?}"
    );
}
