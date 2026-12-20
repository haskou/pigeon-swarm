// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the entry list and the issuer index: one to eight entries,
//! strictly ascending, an issuer below the count. They are held once, by
//! `Invitation::new` and the count check the reader runs before it decodes an
//! entry, so each rule is shown from the reader and from the writer.

use super::{
    InvitationError,
    tests::{
        COUNT_AT_WITH_TOKEN, COUNT_AT_WITHOUT_TOKEN, EXPIRES_MS, ISSUER_AT, KEY_A, KEY_B, entry_a,
        entry_bytes, expiry_of, global_ip6, ip4, ip4_tcp, ip6_quic, join, p2p, parse, payload,
        refusal_of_payload, text, udp_quic,
    },
};

// --- the reader --------------------------------------------------------------

#[test]
fn a_count_of_nine_is_refused_before_the_entries_are_decoded() {
    let mut bytes = payload(EXPIRES_MS, None, &[]);
    bytes[COUNT_AT_WITHOUT_TOKEN] = 9;
    // Nine entry slots of garbage: a reader that decodes before the count
    // check reports a malformed entry instead.
    bytes.extend(std::iter::repeat_n(0xff, 40));
    assert_eq!(
        refusal_of_payload(&bytes),
        Some(InvitationError::EntryCount)
    );
}

#[test]
fn a_count_of_zero_is_refused() {
    let bytes = payload(EXPIRES_MS, None, &[]);
    assert_eq!(
        refusal_of_payload(&bytes),
        Some(InvitationError::EntryCount)
    );
}

#[test]
fn eight_entries_are_accepted_at_the_entry_cap() {
    let entries: Vec<Vec<u8>> = (1..=8)
        .map(|port| ip4_tcp([1, 2, 3, 4], port, &KEY_A))
        .collect();
    let invitation = parse(&text(&payload(EXPIRES_MS, None, &entries))).unwrap();
    assert_eq!(entry_bytes(&invitation), entries);
}

#[test]
fn an_issuer_index_equal_to_the_count_is_refused() {
    let second = ip4_tcp([5, 6, 7, 8], 4001, &KEY_B);
    let entries = [entry_a(), second];
    assert_eq!(
        expiry_of(parse(&text(&payload(EXPIRES_MS, Some(1), &entries)))),
        Ok(EXPIRES_MS)
    );
    let mut bytes = payload(EXPIRES_MS, Some(1), &entries);
    bytes[ISSUER_AT] = 2;
    assert_eq!(refusal_of_payload(&bytes), Some(InvitationError::Malformed));
    bytes[ISSUER_AT] = 0xff;
    assert_eq!(refusal_of_payload(&bytes), Some(InvitationError::Malformed));
    assert_eq!(COUNT_AT_WITH_TOKEN, ISSUER_AT + 1);
}

#[test]
fn entries_out_of_order_are_refused_not_sorted() {
    let low = ip4_tcp([1, 2, 3, 4], 4001, &KEY_A);
    let high = ip4_tcp([5, 6, 7, 8], 4001, &KEY_A);
    assert_eq!(
        expiry_of(parse(&text(&payload(
            EXPIRES_MS,
            None,
            &[low.clone(), high.clone()]
        )))),
        Ok(EXPIRES_MS)
    );
    assert_eq!(
        refusal_of_payload(&payload(EXPIRES_MS, None, &[high, low])),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn a_repeated_entry_is_refused() {
    assert_eq!(
        refusal_of_payload(&payload(EXPIRES_MS, None, &[entry_a(), entry_a()])),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn a_shorter_entry_that_prefixes_a_longer_one_sorts_first() {
    // An ip4 entry (code 0x04) sorts before an ip6 entry (code 0x29) whatever
    // their lengths; the order is on the entry bytes, not on the length byte.
    let ip4_entry = ip4_tcp([200, 2, 3, 4], 4001, &KEY_A);
    let ip6_entry = ip6_quic(global_ip6(1), 4001, &KEY_A);
    assert_eq!(
        expiry_of(parse(&text(&payload(
            EXPIRES_MS,
            None,
            &[ip4_entry.clone(), ip6_entry.clone()]
        )))),
        Ok(EXPIRES_MS)
    );
    assert_eq!(
        refusal_of_payload(&payload(EXPIRES_MS, None, &[ip6_entry, ip4_entry])),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn two_entries_may_name_the_same_peer() {
    let tcp_entry = ip4_tcp([1, 2, 3, 4], 4001, &KEY_A);
    let quic_entry = join(&[ip4([1, 2, 3, 4]), udp_quic(4001), p2p(&KEY_A)]);
    let invitation = parse(&text(&payload(
        EXPIRES_MS,
        None,
        &[tcp_entry.clone(), quic_entry.clone()],
    )))
    .unwrap();
    assert_eq!(entry_bytes(&invitation), vec![tcp_entry, quic_entry]);
}

// --- the writer: the same rules through the constructor -----------------------

mod through_the_constructor {
    use super::super::{
        Invitation, InvitationEntry, InvitationError,
        write_tests::{EXPIRES_MS, ip4_entry, ip6_entry, token},
    };

    #[test]
    fn no_entry_or_nine_entries_are_refused() {
        assert_eq!(
            Invitation::new(EXPIRES_MS, None, Vec::new()).err(),
            Some(InvitationError::EntryCount)
        );
        let nine: Vec<InvitationEntry> = (1..=9).map(ip6_entry).collect();
        assert_eq!(
            Invitation::new(EXPIRES_MS, None, nine).err(),
            Some(InvitationError::EntryCount)
        );
    }

    #[test]
    fn entries_out_of_order_or_repeated_are_refused() {
        let low = ip4_entry(4, 4001);
        let high = ip4_entry(5, 4001);
        assert!(Invitation::new(EXPIRES_MS, None, vec![low.clone(), high.clone()]).is_ok());
        assert_eq!(
            Invitation::new(EXPIRES_MS, None, vec![high, low.clone()]).err(),
            Some(InvitationError::Malformed)
        );
        assert_eq!(
            Invitation::new(EXPIRES_MS, None, vec![low.clone(), low]).err(),
            Some(InvitationError::Malformed)
        );
    }

    #[test]
    fn an_issuer_index_at_or_past_the_count_is_refused() {
        let entries = vec![ip4_entry(4, 4001), ip4_entry(5, 4001)];
        assert!(Invitation::new(EXPIRES_MS, Some((token(), 1)), entries.clone()).is_ok());
        assert_eq!(
            Invitation::new(EXPIRES_MS, Some((token(), 2)), entries).err(),
            Some(InvitationError::Malformed)
        );
    }
}
