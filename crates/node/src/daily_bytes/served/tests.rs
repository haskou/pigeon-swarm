// SPDX-License-Identifier: AGPL-3.0-only
//! What one answer pays: whole blocks, the least charge once, and nothing for a refusal.

use std::time::Duration;

use super::*;
use crate::connection_gate::native_source;

/// A share of 1 MiB for each peer and each source.
const DAY: u64 = 8 << 20;
const SHARE: u64 = 1 << 20;

fn stranger() -> Payer {
    Payer::Stranger {
        peer: PeerId::random(),
        source: Some(native_source(0x2a00, 1, 1, 1)),
    }
}

fn admitted(bytes: &mut ServedBytes, payer: Payer, now: Instant) -> ServedRequest {
    bytes.admit(payer, now).expect("room for the least charge")
}

#[test]
fn a_block_over_the_share_costs_nothing_and_one_that_fits_is_paid_whole() {
    let now = Instant::now();
    let mut bytes = ServedBytes::new(DAY, false, now);
    let payer = stranger();
    let mut request = admitted(&mut bytes, payer, now);

    // The least charge pays for the first 64 KiB, so the share has room for exactly 1 MiB.
    for _ in 0..3 {
        assert!(!bytes.take_block(&mut request, SHARE + 1, now));
    }
    assert!(bytes.take_block(&mut request, SHARE, now));
    assert!(!bytes.take_block(&mut request, 1, now), "the share is over");
    assert!(bytes.admit(payer, now).is_none());

    // The day paid for that one block.
    let mut listed = admitted(&mut bytes, Payer::Listed(PeerId::random()), now);
    assert!(!bytes.take_block(&mut listed, DAY - SHARE + 1, now));
    assert!(bytes.take_block(&mut listed, DAY - SHARE, now));
}

#[test]
fn short_blocks_of_one_answer_are_paid_with_the_least_charge_until_it_is_used_up() {
    let now = Instant::now();
    let mut bytes = ServedBytes::new(DAY, false, now);
    let mut request = admitted(&mut bytes, stranger(), now);
    let block = 40 * 1024;

    assert!(bytes.take_block(&mut request, block, now));
    assert!(bytes.take_block(&mut request, block, now));

    // Of the 80 KiB, 16 KiB came on top of the least charge.
    assert!(!bytes.take_block(&mut request, SHARE - 2 * block + 1, now));
    assert!(bytes.take_block(&mut request, SHARE - 2 * block, now));
}

#[test]
fn an_eighth_of_the_day_is_kept_and_a_stranger_gets_its_bytes_back_in_time() {
    let now = Instant::now();
    let mut bytes = ServedBytes::new(DAY, true, now);
    let mut listed = admitted(&mut bytes, Payer::Listed(PeerId::random()), now);
    assert!(bytes.take_block(&mut listed, DAY - SHARE - LEAST_CHARGE + 1, now));

    assert!(bytes.admit(stranger(), now).is_none(), "one byte short");
    let later = now + Duration::from_secs(1);
    assert!(bytes.admit(stranger(), later).is_some());
}
