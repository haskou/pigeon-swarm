// SPDX-License-Identifier: AGPL-3.0-only
//! What keeps the place of a served stream: its first whole request, and then
//! 64 KiB of finished blocks each time.

use libp2p::futures::FutureExt as _;

use super::{
    super::{Refusal, serve},
    memory_stream::{Then, stream},
    stand_in::{Object, Shelf},
};

/// The reports of progress while `requests` are served, each as the number of
/// answer bytes that had arrived before it.
fn reports(shelf: &Shelf, requests: &[Vec<u8>]) -> Vec<usize> {
    let (stream, other) = stream(requests.concat(), Then::End);
    let result = serve(stream, shelf).now_or_never();
    assert!(matches!(result, Some(Ok(()))), "{result:?}");
    other.progress()
}

#[test]
fn only_64_kib_of_blocks_restart_the_clock() {
    let one_byte = Object::new(1, 16, 1);
    let half = Object::new(2, 16, 32_768);
    // The second block has 65 535 bytes and a proof of 32.
    let almost = Object::new(3, 16, 65_536 + 65_535);
    let full = Object::new(4, 16, 3 * 65_536);
    let shelf = || Shelf::of(&[&one_byte, &half, &almost, &full]);

    let first = reports(&shelf(), &[one_byte.manifest_request()]);
    assert_eq!(first, [0], "the first whole request");

    let refused = full.range_request(0, 0);
    let requests = [
        full.manifest_request(),
        refused.clone(),
        full.manifest_request(),
        full.range_request(3, 1),
    ];
    let small_talk = reports(&shelf(), &requests);
    assert_eq!(small_talk, [0], "manifests, refusals, later requests");
    let after_refusal = reports(&shelf(), &[refused, full.manifest_request()]);
    assert_eq!(after_refusal, [0], "a first request that is refused");
    let busy = shelf().refusing(&[Refusal::Busy; 3]);
    let refusals = reports(&busy, &vec![full.range_request(0, 1); 3]);
    assert_eq!(refusals, [0], "a node without room");

    let bytes = reports(&shelf(), &vec![one_byte.range_request(0, 1); 3]);
    assert_eq!(bytes, [0], "blocks of one byte");

    // Two blocks of 32 KiB count together, over two answers.
    let halves = reports(&shelf(), &vec![half.range_request(0, 1); 2]);
    assert_eq!(halves, [0, 2 * half.answer(0, 1).len()]);

    // 65 535 bytes are not enough, and codes and proofs do not count; one byte
    // more is.
    let short = [almost.range_request(1, 1), full.manifest_request()];
    assert_eq!(reports(&shelf(), &short), [0], "65 535 bytes");
    let enough = [almost.range_request(1, 1), one_byte.range_request(0, 1)];
    let end = almost.answer(1, 1).len() + one_byte.answer(0, 1).len();
    assert_eq!(reports(&shelf(), &enough), [0, end], "65 536 bytes");

    // Each report starts a new count.
    let block = full.answer(0, 1).len();
    let every = reports(&shelf(), &[full.range_request(0, 3)]);
    assert_eq!(
        every,
        [
            0,
            block,
            block + full.answer(1, 1).len(),
            full.answer(0, 3).len()
        ]
    );
    let again = [full.range_request(0, 1), almost.range_request(1, 1)];
    assert_eq!(reports(&shelf(), &again), [0, block], "65 535 bytes more");

    // A block of 1 MiB reports once, when all of it is sent.
    let large = Object::new(5, 20, 1 << 20);
    let once = reports(&Shelf::of(&[&large]), &[large.range_request(0, 1)]);
    assert_eq!(once, [0, large.answer(0, 1).len()], "a block of 1 MiB");
}
