// SPDX-License-Identifier: AGPL-3.0-only
//! What a debug line shows of a read and of a verdict: lengths and counts, never the bytes of the
//! record, a key or a network id.

use super::*;

#[test]
fn a_read_and_a_verdict_show_lengths_and_counts_and_no_byte_of_the_record() {
    let (first, second) = (key(), key());
    let public = network(b"private-network-name");
    let record = Record::of(vec![(
        public.clone(),
        schedule(&[], vec![parts(1_000, 5_000, false, &[first])]),
    )]);
    let read = RoundRead::stored(vec![0xA5; 40], |_| {
        Ok::<_, Infallible>(record.schedules.clone())
    })
    .unwrap();
    let verdict = join_at(&record, (&[second], &[public]), (4_999, 9_000))
        .0
        .unwrap();
    assert_eq!(
        format!("{read:?}"),
        "RoundRead { bytes_len: Some(40), networks: 1 }"
    );
    assert_eq!(
        format!("{:?}", RoundRead::absent()),
        "RoundRead { bytes_len: None, networks: 0 }"
    );
    assert_eq!(
        format!("{verdict:?}"),
        "RoundVerdict { read_len: Some(4), transition: Join, subjects: 1 }"
    );
}
