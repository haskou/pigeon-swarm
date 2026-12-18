// SPDX-License-Identifier: AGPL-3.0-only
//! The caps of rule 5 and the flag of rule 6, one behaviour each.

use pigeon_proto::mailbox_id::MailboxId;

use crate::{
    config::NotifyLimits,
    connection_gate::{Level, SourceKeys, SourcePrefix, native_source},
    notify::{Admitted, NoCapacity, NoticeKey, NotifyHub},
};

fn mailbox(n: u8) -> NoticeKey {
    NoticeKey::Mailbox(MailboxId::new([n; 32]))
}

fn intro(n: u8) -> NoticeKey {
    NoticeKey::Intro {
        account_id: [n; 32],
        device_id: 1,
    }
}

const FIRST: SourceKeys = SourceKeys::single_level(SourcePrefix::V4(1));
const SECOND: SourceKeys = SourceKeys::single_level(SourcePrefix::V4(2));

/// A hub whose node cap is `per_node` and whose prefix cap is `per_prefix`
/// (half of a share of twice that).
fn hub(per_node: u32, per_prefix: u32) -> NotifyHub {
    NotifyHub::new(NotifyLimits::new(Some(per_node), 100, per_prefix * 2).unwrap())
}

fn admitted(hub: &NotifyHub, key: NoticeKey, source: SourceKeys) -> Admitted {
    hub.admit(key, source).unwrap()
}

#[test]
fn a_stream_is_accepted_below_both_caps_and_counted() {
    let hub = hub(2, 2);
    let _first = admitted(&hub, mailbox(1), FIRST);
    assert_eq!(
        (hub.held(), hub.held_by(FIRST), hub.held_by(SECOND)),
        (1, 1, 0)
    );
}

#[test]
fn the_node_cap_refuses_the_stream_after_the_last_place_with_no_capacity() {
    let hub = hub(2, 8);
    let _a = admitted(&hub, mailbox(1), FIRST);
    let _b = admitted(&hub, mailbox(2), SECOND);
    assert_eq!(hub.admit(mailbox(3), FIRST).unwrap_err(), NoCapacity);
    assert_eq!(hub.held(), 2);
}

#[test]
fn the_prefix_cap_refuses_a_third_stream_of_one_prefix_and_not_of_another() {
    let hub = hub(8, 2);
    let _a = admitted(&hub, mailbox(1), FIRST);
    let _b = admitted(&hub, mailbox(2), FIRST);
    assert_eq!(hub.admit(mailbox(3), FIRST).unwrap_err(), NoCapacity);
    // Another prefix has its own places, under the same node cap.
    let _c = admitted(&hub, mailbox(3), SECOND);
    assert_eq!((hub.held_by(FIRST), hub.held_by(SECOND)), (2, 1));
}

#[test]
fn a_newer_stream_of_a_mailbox_replaces_the_older_which_is_closed() {
    let hub = hub(4, 4);
    let old = admitted(&hub, mailbox(1), FIRST);
    let new = admitted(&hub, mailbox(1), FIRST);
    assert!(old.signal.is_closed());
    assert!(!new.signal.is_closed());
    assert_eq!(hub.held(), 1);
    // The old task gives its place back later: it must not take the new one.
    drop(old);
    assert_eq!((hub.held(), hub.held_by(FIRST)), (1, 1));
    drop(new);
    assert_eq!((hub.held(), hub.held_by(FIRST)), (0, 0));
}

#[test]
fn a_replacing_stream_is_counted_as_if_the_old_one_were_gone() {
    // A reconnecting holder at both caps is accepted at once.
    let hub = hub(1, 1);
    let old = admitted(&hub, mailbox(1), FIRST);
    let new = hub.admit(mailbox(1), FIRST).unwrap();
    assert!(old.signal.is_closed());
    assert_eq!(hub.held(), 1);
    drop(new);
}

#[test]
fn a_replacing_stream_from_a_full_prefix_is_refused_and_keeps_the_old_stream() {
    let hub = hub(8, 1);
    let old = admitted(&hub, mailbox(1), FIRST);
    let _other = admitted(&hub, mailbox(2), SECOND);
    // The same mailbox from the second prefix: that prefix is full.
    assert_eq!(hub.admit(mailbox(1), SECOND).unwrap_err(), NoCapacity);
    assert!(!old.signal.is_closed());
    assert_eq!((hub.held_by(FIRST), hub.held_by(SECOND)), (1, 1));
}

#[test]
fn a_replacing_stream_from_another_prefix_moves_the_count_with_it() {
    let hub = hub(8, 1);
    let old = admitted(&hub, mailbox(1), FIRST);
    let new = admitted(&hub, mailbox(1), SECOND);
    assert!(old.signal.is_closed());
    assert_eq!((hub.held_by(FIRST), hub.held_by(SECOND)), (0, 1));
    drop(old);
    drop(new);
    assert_eq!(hub.held(), 0);
}

#[test]
fn a_mailbox_and_an_intro_queue_are_different_keys() {
    let hub = hub(4, 4);
    let _mailbox = admitted(&hub, mailbox(1), FIRST);
    let _intro = admitted(&hub, intro(1), FIRST);
    assert_eq!(hub.held(), 2);
}

#[test]
fn a_dropped_stream_gives_its_place_to_the_next() {
    let hub = hub(1, 1);
    let first = admitted(&hub, mailbox(1), FIRST);
    assert!(hub.admit(mailbox(2), FIRST).is_err());
    drop(first);
    assert!(hub.admit(mailbox(2), FIRST).is_ok());
}

#[test]
fn a_landing_sets_the_flag_of_the_stream_of_its_key_only() {
    let hub = hub(4, 4);
    let a = admitted(&hub, mailbox(1), FIRST);
    let b = admitted(&hub, mailbox(2), FIRST);
    hub.landed(&mailbox(1));
    assert!(a.signal.take_pending());
    assert!(!b.signal.take_pending());
}

#[test]
fn landings_while_a_frame_is_unanswered_give_one_notice() {
    let hub = hub(4, 4);
    let stream = admitted(&hub, mailbox(1), FIRST);
    for _ in 0..5 {
        hub.landed(&mailbox(1));
    }
    assert!(stream.signal.take_pending());
    assert!(!stream.signal.take_pending());
}

#[test]
fn a_flag_that_was_not_written_can_be_put_back() {
    let hub = hub(4, 4);
    let stream = admitted(&hub, mailbox(1), FIRST);
    hub.landed(&mailbox(1));
    assert!(stream.signal.take_pending());
    stream.signal.restore_pending();
    assert!(stream.signal.take_pending());
}

#[test]
fn a_landing_for_a_key_with_no_stream_changes_nothing() {
    let hub = hub(4, 4);
    hub.landed(&mailbox(9));
    let stream = admitted(&hub, mailbox(9), FIRST);
    assert!(!stream.signal.take_pending(), "the flag starts clear");
}

#[test]
fn closing_a_key_closes_its_stream_and_no_other() {
    let hub = hub(4, 4);
    let a = admitted(&hub, mailbox(1), FIRST);
    let b = admitted(&hub, intro(1), FIRST);
    hub.close(&mailbox(1));
    assert!(a.signal.is_closed());
    assert!(!b.signal.is_closed());
}

#[tokio::test]
async fn a_landing_wakes_a_waiting_stream_and_a_landing_before_the_wait_is_not_lost() {
    let hub = hub(4, 4);
    let stream = admitted(&hub, mailbox(1), FIRST);
    // Before the wait: the permit is kept.
    hub.landed(&mailbox(1));
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.signal.woken())
        .await
        .unwrap();
    // During the wait.
    let waiting = tokio::spawn({
        let signal = std::sync::Arc::clone(&stream.signal);
        async move { signal.woken().await }
    });
    tokio::task::yield_now().await;
    hub.close(&mailbox(1));
    tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn a_prefix_that_gives_one_place_back_keeps_the_others() {
    let hub = hub(8, 2);
    let first = admitted(&hub, mailbox(1), FIRST);
    let _second = admitted(&hub, mailbox(2), FIRST);
    drop(first);
    assert_eq!(hub.held_by(FIRST), 1);
    // The freed place is the only one that fits again.
    let _third = admitted(&hub, mailbox(3), FIRST);
    assert_eq!(hub.admit(mailbox(4), FIRST).unwrap_err(), NoCapacity);
}

#[test]
fn the_debug_text_of_a_key_names_the_kind_and_never_an_account() {
    assert_eq!(
        format!("{:?}", mailbox(7)),
        format!("Mailbox({:?})", MailboxId::new([7; 32]))
    );
    let shown = format!("{:?}", intro(9));
    assert_eq!(shown, "Intro { device_id: 1, .. }");
    assert!(!shown.contains('9'));
}

#[test]
fn the_debug_text_of_a_place_names_no_key() {
    let held = admitted(&hub(1, 1), intro(9), FIRST);
    assert_eq!(format!("{:?}", held.place), "Place { .. }");
}

/// The `/56` source `2001:db8:<site>:<subnet>00::`, cut at the defaults.
fn native(site: u16, subnet: u16) -> SourceKeys {
    native_source(0x2001, 0x0db8, site, subnet)
}

/// The default caps of the node: 59 streams of the node and 8 of a base prefix.
fn default_hub() -> NotifyHub {
    NotifyHub::new(NotifyLimits::new(None, 118, 16).unwrap())
}

#[test]
fn forty_base_prefixes_of_one_site_hold_eight_streams_and_another_site_is_served() {
    let hub = default_hub();
    let one_site: Vec<_> = (0..40).map(|subnet| native(1, subnet)).collect();

    let held: Vec<_> = (0..40_u8)
        .zip(&one_site)
        .filter_map(|(n, source)| hub.admit(mailbox(n), *source).ok())
        .collect();

    assert_eq!(held.len(), 8, "the /48 cap is the per-prefix cap, 8");
    assert!(hub.admit(mailbox(200), native(2, 0)).is_ok(), "another /48");
}

#[test]
fn many_sites_of_one_allocation_hold_twenty_nine_streams_of_the_fifty_nine_of_the_node() {
    let hub = default_hub();

    let held: Vec<_> = (0..40_u8)
        .filter_map(|site| hub.admit(mailbox(site), native(u16::from(site), 0)).ok())
        .collect();

    assert_eq!(held.len(), 29, "the /32 cap is min(4 x 8, 59 / 2)");
    assert_eq!(hub.held(), 29);
    assert!(
        hub.admit(mailbox(200), native_source(0x2001, 0x0db9, 0, 0))
            .is_ok(),
        "another /32"
    );
}

#[test]
fn a_refused_stream_charges_no_level() {
    let hub = hub(60, 2);
    let _a = admitted(&hub, mailbox(1), native(1, 0));
    let _b = admitted(&hub, mailbox(2), native(1, 1));
    assert_eq!(hub.table_sizes(), [2, 1, 1]);

    assert_eq!(hub.admit(mailbox(3), native(1, 2)).unwrap_err(), NoCapacity);

    assert_eq!(hub.table_sizes(), [2, 1, 1]);
    assert_eq!(hub.held_at(native(1, 0), Level::Site), 2);
}

#[test]
fn a_dropped_stream_gives_back_every_level_and_leaves_no_entry() {
    let hub = hub(60, 2);
    let a = admitted(&hub, mailbox(1), native(1, 0));
    let b = admitted(&hub, mailbox(2), native(2, 0));
    assert_eq!(hub.table_sizes(), [2, 2, 1]);

    drop(a);
    assert_eq!(hub.table_sizes(), [1, 1, 1]);
    assert_eq!(hub.held_at(native(2, 0), Level::Allocation), 1);
    drop(b);

    assert_eq!(hub.table_sizes(), [0, 0, 0]);
}

#[test]
fn a_new_stream_of_the_same_source_replaces_the_older_at_every_level_at_the_caps() {
    // Two streams at the /48 cap of 2; the reconnect of one of them counts it as gone at
    // the base, the /48 and the /32.
    let hub = hub(60, 2);
    let _a = admitted(&hub, mailbox(1), native(1, 0));
    let _b = admitted(&hub, mailbox(2), native(1, 1));

    let new = admitted(&hub, mailbox(1), native(1, 0));

    assert_eq!(hub.held_at(native(1, 0), Level::Base), 1);
    assert_eq!(hub.held_at(native(1, 0), Level::Site), 2);
    assert_eq!(hub.held(), 2);
    drop(new);
}

#[test]
fn a_replacement_from_another_base_prefix_of_the_site_frees_the_site_and_the_allocation_only() {
    let hub = hub(60, 2);
    let old = admitted(&hub, mailbox(1), native(1, 0));
    let _other = admitted(&hub, mailbox(2), native(1, 1));
    assert!(!old.signal.is_closed());

    // From a third /56 of the same /48: the /48 is at its cap, and the older stream counts as
    // gone there (the two share the /48) but not at the base, which is another key.
    let new = admitted(&hub, mailbox(1), native(1, 2));

    assert!(old.signal.is_closed(), "the older stream is closed");
    assert_eq!(hub.held_at(native(1, 0), Level::Base), 0);
    assert_eq!(hub.held_at(native(1, 2), Level::Base), 1);
    assert_eq!(hub.held_at(native(1, 2), Level::Site), 2);
    assert_eq!(hub.held_at(native(1, 2), Level::Allocation), 2);
    drop(new);
}

#[test]
fn a_replacement_into_a_full_site_is_refused_and_keeps_the_older_stream() {
    // The new site is at its cap of 2 and shares no key with the older stream there: the
    // refusal keeps the older stream and every count.
    let hub = hub(60, 2);
    let old = admitted(&hub, mailbox(1), native(1, 0));
    let _x = admitted(&hub, mailbox(2), native(2, 0));
    let _y = admitted(&hub, mailbox(3), native(2, 1));

    assert_eq!(hub.admit(mailbox(1), native(2, 2)).unwrap_err(), NoCapacity);

    assert!(
        !old.signal.is_closed(),
        "a refused stream leaves the older alone"
    );
    assert_eq!(hub.held_at(native(1, 0), Level::Base), 1);
    assert_eq!(hub.held_at(native(2, 0), Level::Site), 2);
    assert_eq!(hub.table_sizes(), [3, 2, 1]);
}

#[test]
fn a_replacement_frees_the_allocation_count_of_a_site_that_shares_it() {
    // The /32 is at its cap of 4 (min(4 x 2, 8 / 2)); the replacement frees one of those 4
    // although it comes from another /48, and the new /48 has room.
    let hub = hub(8, 2);
    let held: Vec<_> = (0..4)
        .map(|site| admitted(&hub, mailbox(u8::try_from(site).unwrap()), native(site, 0)))
        .collect();
    assert_eq!(
        hub.admit(mailbox(9), native(9, 0)).unwrap_err(),
        NoCapacity,
        "the /32 is full"
    );

    let new = admitted(&hub, mailbox(0), native(9, 0));

    assert_eq!(hub.held_at(native(9, 0), Level::Allocation), 4);
    assert_eq!(hub.held_at(native(0, 0), Level::Site), 0);
    drop((held, new));
}

#[test]
fn each_group_table_holds_at_most_as_many_entries_as_the_base_table_up_to_the_node_cap() {
    // A node cap of 8 and distinct /32s: every table fills to the node cap, never beyond,
    // and the next new key is refused by the node without an entry at any level.
    let hub = hub(8, 2);
    let held: Vec<_> = (0..8)
        .map(|second| {
            admitted(
                &hub,
                mailbox(u8::try_from(second).unwrap()),
                native_source(0x2001, 0x0db8 + second, 0, 0),
            )
        })
        .collect();
    let sizes = hub.table_sizes();
    assert_eq!(sizes, [8, 8, 8]);
    assert!(sizes[1] <= sizes[0] && sizes[2] <= sizes[0]);

    assert_eq!(
        hub.admit(mailbox(100), native_source(0x2001, 0x1000, 0, 0))
            .unwrap_err(),
        NoCapacity
    );
    assert_eq!(hub.table_sizes(), sizes);
    drop(held);
    assert_eq!(hub.table_sizes(), [0, 0, 0]);
}
