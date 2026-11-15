// SPDX-License-Identifier: AGPL-3.0-only
//! The read budget of the node codec of `/pigeon/directory/0` and the reserve an
//! answer holds (PS-1215, holder SL-HOLD-PS1215 P5 and P6): a request over the
//! budget is refused after its first byte and before any body byte, and the
//! budget is whole again after every way a request or an answer can end. The
//! same cases as the mailbox protocol (`mailbox_v1::budget_tests`), because the
//! two protocols share the ledger and must release in the one way. Nothing here
//! waits for time.

use std::{io, sync::Arc};

use libp2p::{
    futures::{FutureExt as _, io::Cursor},
    request_response::Codec as _,
};

use super::*;
use crate::{
    budget::ByteBudget,
    directory::codec::{DirectoryAnswer, DirectoryCodec, DirectoryNodeRequest, protocol},
    test_io::{StalledWriter, ThenReset, ThenStall},
};

/// The first byte of every request kind, the field tags of `DirectoryRequest`.
const REQUEST_TAGS: [u8; 5] = [0x0a, 0x12, 0x1a, 0x22, 0x2a];

fn fetch() -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::Profile,
        account_id: ACCOUNT,
    }
}

fn fetch_cap() -> u64 {
    MAX_FETCH_REQUEST_BYTES as u64
}

fn codec_of(budget: &Arc<ByteBudget>) -> DirectoryCodec {
    DirectoryCodec::new(Arc::clone(budget))
}

/// A stream that starts with `tag` and then holds `len - 1` zero bytes.
fn stream_of(tag: u8, len: usize) -> Cursor<Vec<u8>> {
    let mut bytes = vec![0_u8; len];
    bytes[0] = tag;
    Cursor::new(bytes)
}

#[tokio::test]
async fn a_directory_request_over_the_read_budget_is_dropped_at_the_first_byte() {
    for tag in REQUEST_TAGS {
        let cap = caps::request_cap(tag).unwrap() as u64;
        let budget = ByteBudget::new(cap - 1);
        let mut wire = stream_of(tag, 64);
        let read = codec_of(&budget)
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert!(
            matches!(read, DirectoryNodeRequest::OverBudget),
            "{tag:#04x}: {read:?}"
        );
        // The first byte, which names the cap, and nothing after it.
        assert_eq!(wire.position(), 1, "{tag:#04x}");
        assert_eq!(budget.free(), cap - 1, "{tag:#04x}: nothing stays reserved");
    }
}

#[tokio::test]
async fn a_directory_request_reserves_the_cap_of_its_own_kind() {
    for tag in REQUEST_TAGS {
        let cap = caps::request_cap(tag).unwrap() as u64;
        // Exactly the cap of the kind: it fits, so the reserve is not the cap of
        // the largest message (a fetch must not reserve 64 KiB). The bytes are
        // refused by the decoder and the reserve is released with them.
        let budget = ByteBudget::new(cap);
        let read = codec_of(&budget)
            .read_request(&protocol(), &mut stream_of(tag, 64))
            .await
            .unwrap();
        assert!(
            matches!(read, DirectoryNodeRequest::Wire { .. }),
            "{tag:#04x} must reserve its own cap of {cap}: {read:?}"
        );
        assert_eq!(budget.free(), cap, "{tag:#04x}");
    }
}

#[tokio::test]
async fn the_directory_read_reserve_is_held_until_the_node_drops_the_request() {
    let budget = ByteBudget::new(fetch_cap());
    let bytes = fetch().encode().unwrap();
    let mut codec = codec_of(&budget);
    let read = codec
        .read_request(&protocol(), &mut Cursor::new(bytes.clone()))
        .await
        .unwrap();
    let DirectoryNodeRequest::Wire {
        request,
        reserve: Some(reserve),
    } = read
    else {
        panic!("a fetch that fits is a held request: {read:?}");
    };
    assert_eq!(request, fetch());
    assert_eq!(
        reserve.bytes(),
        fetch_cap(),
        "the cap of the kind, not its size"
    );
    // The request is out of the codec and the budget is still held.
    assert_eq!(budget.free(), 0);
    let second = codec
        .read_request(&protocol(), &mut Cursor::new(bytes.clone()))
        .await
        .unwrap();
    assert!(
        matches!(second, DirectoryNodeRequest::OverBudget),
        "{second:?}"
    );
    drop(reserve);
    assert_eq!(budget.free(), fetch_cap());
    let third = codec
        .read_request(&protocol(), &mut Cursor::new(bytes))
        .await
        .unwrap();
    assert!(
        matches!(third, DirectoryNodeRequest::Wire { .. }),
        "{third:?}"
    );
}

#[tokio::test]
async fn an_unreadable_directory_request_and_an_empty_stream_hold_no_reserve() {
    let budget = ByteBudget::new(fetch_cap());
    let mut codec = codec_of(&budget);
    // A body the decoder refuses: its bytes are gone, nothing is held.
    let refused = codec
        .read_request(&protocol(), &mut stream_of(0x12, 16))
        .await
        .unwrap();
    assert!(
        matches!(
            refused,
            DirectoryNodeRequest::Wire {
                request: DirectoryRequest::Unreadable(_),
                reserve: None
            }
        ),
        "{refused:?}"
    );
    // A first byte that starts no request: not read further, nothing reserved.
    let mut unknown = Cursor::new(vec![0xff; 4096]);
    let read = codec.read_request(&protocol(), &mut unknown).await.unwrap();
    assert!(
        matches!(
            read,
            DirectoryNodeRequest::Wire {
                request: DirectoryRequest::Unreadable(DirectoryWireError::UnknownBody),
                reserve: None
            }
        ),
        "{read:?}"
    );
    assert_eq!(unknown.position(), 1);
    // An empty stream.
    let empty = codec
        .read_request(&protocol(), &mut Cursor::new(Vec::new()))
        .await
        .unwrap();
    assert!(
        matches!(
            empty,
            DirectoryNodeRequest::Wire {
                request: DirectoryRequest::Unreadable(_),
                reserve: None
            }
        ),
        "{empty:?}"
    );
    assert_eq!(budget.free(), fetch_cap());
}

#[tokio::test]
async fn the_directory_read_budget_is_whole_after_an_answer_a_refusal_a_reset_and_a_timeout() {
    let budget = ByteBudget::new(fetch_cap());
    let mut codec = codec_of(&budget);
    let bytes = fetch().encode().unwrap();

    // An answer: the node serves the request and drops it.
    let read = codec
        .read_request(&protocol(), &mut Cursor::new(bytes.clone()))
        .await
        .unwrap();
    assert_eq!(budget.free(), 0);
    drop(read);
    assert_eq!(budget.free(), fetch_cap(), "after an answer");

    // A refusal: the message is over its cap, which is an error of the stream
    // that holds nothing.
    let error = codec
        .read_request(&protocol(), &mut stream_of(0x12, 4096))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(budget.free(), fetch_cap(), "after a refusal");

    // A reset: the stream fails after the first byte, while the reserve is held.
    let error = codec
        .read_request(
            &protocol(),
            &mut ThenReset(Cursor::new(bytes[..10].to_vec())),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(budget.free(), fetch_cap(), "after a reset");

    // A timeout: the library drops the future of a stream that stopped sending.
    let mut stalled = ThenStall(Cursor::new(bytes[..10].to_vec()));
    let name = protocol();
    let mut read = Box::pin(codec.read_request(&name, &mut stalled));
    assert!(
        read.as_mut().now_or_never().is_none(),
        "the read is stalled"
    );
    assert_eq!(budget.free(), 0, "the stalled read holds its reserve");
    drop(read);
    assert_eq!(budget.free(), fetch_cap(), "after a timeout");
}

#[tokio::test]
async fn a_directory_answer_holds_its_reserve_until_the_write_ends_or_the_future_is_dropped() {
    let budget = ByteBudget::new(MAX_DIRECTORY_MESSAGE_BYTES as u64);
    let mut codec = codec_of(&budget);
    let answer = || {
        DirectoryAnswer::held(
            DirectoryResponse::error(ErrorCode::NotFound),
            budget.try_acquire(MAX_DIRECTORY_MESSAGE_BYTES).unwrap(),
        )
    };

    // The write ends: the hold goes with it, and not before.
    let mut wire = Cursor::new(Vec::new());
    let name = protocol();
    let write = codec.write_response(&name, &mut wire, answer());
    assert_eq!(budget.free(), 0, "held while the write has not run");
    write.await.unwrap();
    assert_eq!(
        budget.free(),
        MAX_DIRECTORY_MESSAGE_BYTES as u64,
        "after the write"
    );

    // The peer does not read: the write is pending, the hold stays; the library
    // drops the future when the stream times out, and the hold goes.
    let mut stalled = StalledWriter;
    let mut write = Box::pin(codec.write_response(&name, &mut stalled, answer()));
    assert!(write.as_mut().now_or_never().is_none(), "the write stalled");
    assert_eq!(budget.free(), 0, "a stalled reader keeps the reserve");
    drop(write);
    assert_eq!(
        budget.free(),
        MAX_DIRECTORY_MESSAGE_BYTES as u64,
        "after a timeout"
    );
}

#[test]
fn a_directory_answer_debug_names_the_response_and_whether_it_holds() {
    let held = DirectoryAnswer::held(DirectoryResponse::error(ErrorCode::NotFound), ());
    assert!(format!("{held:?}").contains("held: true"));
}
