// SPDX-License-Identifier: AGPL-3.0-only
//! The bootstrap of a node: the order of its sources and the fallback between
//! them, who may write the cache, and what counts as an authenticated peer.
//! The swarm is not started: each test reports to [`Bootstrap`] the events the
//! swarm would, so every case is exact and fast; the whole path over real
//! connections is the end-to-end flow of the invitation and the peer cache.

use std::{sync::Arc, time::Duration};

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, transport::PortUse},
    identity::Keypair,
    swarm::ConnectionId,
};
use pigeon_net::dial_filter::DialPolicy;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    invitation::{Invitation, InvitationEntry},
    mailbox_v1::AdmissionTokenBytes,
};

use super::{
    Bootstrap, CACHE_DIALS_PER_ROUND, Dial, SAVE_INTERVAL_MS,
    test_support::{envelope_of, info_of, pinned, tcp},
};
use crate::{
    identity::test_keypair,
    logging::{subscriber, test_support::Capture},
    peer_cache::{CacheEntry, PeerCache, PeerCacheCap, encode_entries},
};

const NOW_SECS: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_SECS * 1_000;
const DAY_MS: u64 = 86_400_000;
const TIMEOUT: Duration = Duration::from_secs(15);

/// A peer of the test, with the key that signs for it.
struct Peer {
    key: Keypair,
    id: PeerId,
}

fn peer() -> Peer {
    let key = test_keypair();
    let id = key.public().to_peer_id();
    Peer { key, id }
}

/// A cache entry for `peer` last proved `age_ms` ago at `ip`.
fn entry(peer: &Peer, ip: [u8; 4], age_ms: u64) -> CacheEntry {
    CacheEntry {
        peer_id: peer.id,
        addresses: vec![pinned(ip, peer.id)],
        last_success_ms: NOW_MS - age_ms,
        failed_dials: 0,
    }
}

fn cache_of(mut entries: Vec<CacheEntry>, policy: DialPolicy) -> PeerCache {
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    PeerCache::decode(&encode_entries(&entries), PeerCacheCap::default(), policy).unwrap()
}

/// A cache file that can never exist (`/dev/null` is no directory), so a test
/// that does not look at the file leaves none behind.
const NO_FILE: &str = "/dev/null/peer-cache.bin";

/// A bootstrap on a clock the test moves, holding `cache` and `invitation`.
fn bootstrap_of(
    cache: PeerCache,
    invitation: Vec<Multiaddr>,
    policy: DialPolicy,
) -> (Bootstrap, ManualClock) {
    let clock = ManualClock::at_unix_secs(NOW_SECS);
    let bootstrap = Bootstrap::idle(policy, TIMEOUT)
        .with_clock(Arc::new(clock.clone()))
        .starting_from(cache, NO_FILE.into(), invitation);
    (bootstrap, clock)
}

fn public_bootstrap(
    entries: Vec<CacheEntry>,
    invitation: Vec<Multiaddr>,
) -> (Bootstrap, ManualClock) {
    bootstrap_of(
        cache_of(entries, DialPolicy::Public),
        invitation,
        DialPolicy::Public,
    )
}

fn dialer(address: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address,
        role_override: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    }
}

fn listener() -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: tcp([203, 0, 114, 1]),
        send_back_addr: tcp([203, 0, 114, 2]),
    }
}

/// The peers of `dials`, in order.
fn peers_of(dials: &[Dial]) -> Vec<PeerId> {
    dials.iter().map(Dial::peer).collect()
}

/// Reports what the swarm reports when `peer` authenticates on `connection`
/// opened at `point`: the proof first, then the Identify message. The count
/// of authenticated peers after it, when it changed.
fn authenticate(
    bootstrap: &mut Bootstrap,
    connection: ConnectionId,
    peer: &Peer,
    point: &ConnectedPoint,
) -> Option<u32> {
    bootstrap.opened(connection, peer.id, point);
    assert_eq!(bootstrap.node_verified(connection), None);
    let info = info_of(&peer.key, Some(envelope_of(&peer.key)));
    bootstrap.identified(connection, peer.id, &info)
}

/// The connection a dial would open: the swarm names it by the dial.
fn connection_of(dial: &Dial) -> ConnectionId {
    dial.connection()
}

fn fail(bootstrap: &mut Bootstrap, dials: &[Dial]) {
    for dial in dials {
        bootstrap.dial_failed(connection_of(dial));
    }
}

// --- the order of the sources and the fallback ---------------------------------------

#[test]
fn the_cache_is_dialled_before_the_invitation() {
    let (cached, invited) = (peer(), peer());
    let invitation = vec![pinned([203, 0, 114, 8], invited.id)];
    let (mut bootstrap, _) =
        public_bootstrap(vec![entry(&cached, [203, 0, 114, 7], DAY_MS)], invitation);

    let dials = bootstrap.tick();

    assert_eq!(peers_of(&dials), vec![cached.id]);
    assert_eq!(dials[0].addresses(), &[pinned([203, 0, 114, 7], cached.id)]);
}

#[test]
fn a_cache_that_gives_no_authenticated_peer_is_followed_by_the_invitation() {
    let (cached, invited) = (peer(), peer());
    let invited_address = pinned([203, 0, 114, 8], invited.id);
    let (mut bootstrap, _) = public_bootstrap(
        vec![entry(&cached, [203, 0, 114, 7], DAY_MS)],
        vec![invited_address.clone()],
    );
    let first = bootstrap.tick();
    assert_eq!(bootstrap.tick().len(), 0, "a round in flight dials no more");

    fail(&mut bootstrap, &first);
    let second = bootstrap.tick();

    assert_eq!(peers_of(&second), vec![invited.id]);
    assert_eq!(second[0].addresses(), &[invited_address]);
}

#[test]
fn a_failed_invitation_round_starts_again_from_the_cache_at_the_next_tick() {
    let (cached, invited) = (peer(), peer());
    let (mut bootstrap, _) = public_bootstrap(
        vec![entry(&cached, [203, 0, 114, 7], DAY_MS)],
        vec![pinned([203, 0, 114, 8], invited.id)],
    );
    let cache_round = bootstrap.tick();
    fail(&mut bootstrap, &cache_round);
    let invitation_round = bootstrap.tick();
    fail(&mut bootstrap, &invitation_round);

    assert_eq!(bootstrap.tick().len(), 0, "no source twice in one tick");
    assert_eq!(peers_of(&bootstrap.tick()), vec![cached.id]);
}

#[test]
fn a_dial_the_swarm_did_not_start_ends_its_round_at_once() {
    let (cached, invited) = (peer(), peer());
    let (mut bootstrap, _) = public_bootstrap(
        vec![entry(&cached, [203, 0, 114, 7], DAY_MS)],
        vec![pinned([203, 0, 114, 8], invited.id)],
    );
    let dials = bootstrap.tick();

    bootstrap.dial_not_started(connection_of(&dials[0]));

    assert_eq!(peers_of(&bootstrap.tick()), vec![invited.id]);
}

#[test]
fn without_a_cache_the_first_tick_dials_the_invitation() {
    let invited = peer();
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![pinned([203, 0, 114, 8], invited.id)]);

    assert_eq!(peers_of(&bootstrap.tick()), vec![invited.id]);
}

#[test]
fn the_addresses_of_one_peer_are_one_dial() {
    let invited = peer();
    let addresses = vec![
        pinned([203, 0, 114, 8], invited.id),
        pinned([203, 0, 114, 9], invited.id),
    ];
    let (mut bootstrap, _) = public_bootstrap(vec![], addresses.clone());

    let dials = bootstrap.tick();

    assert_eq!(dials.len(), 1);
    assert_eq!(dials[0].addresses(), addresses.as_slice());
}

#[test]
fn a_node_with_neither_cache_nor_invitation_dials_nobody() {
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![]);

    assert!(bootstrap.tick().is_empty());
    assert!(bootstrap.tick().is_empty());
}

#[test]
fn an_authenticated_cache_dial_ends_the_bootstrap_without_the_invitation() {
    let (cached, invited) = (peer(), peer());
    let (mut bootstrap, _) = public_bootstrap(
        vec![entry(&cached, [203, 0, 114, 7], DAY_MS)],
        vec![pinned([203, 0, 114, 8], invited.id)],
    );
    let dials = bootstrap.tick();

    let count = authenticate(
        &mut bootstrap,
        connection_of(&dials[0]),
        &cached,
        &dialer(dials[0].addresses()[0].clone()),
    );

    assert_eq!(count, Some(1));
    assert!(bootstrap.tick().is_empty());
    assert!(bootstrap.tick().is_empty());
}

#[test]
fn a_node_that_lost_its_only_peer_dials_again() {
    let cached = peer();
    let (mut bootstrap, _) =
        public_bootstrap(vec![entry(&cached, [203, 0, 114, 7], DAY_MS)], vec![]);
    let dials = bootstrap.tick();
    let connection = connection_of(&dials[0]);
    authenticate(
        &mut bootstrap,
        connection,
        &cached,
        &dialer(dials[0].addresses()[0].clone()),
    );
    assert!(bootstrap.tick().is_empty());

    assert_eq!(bootstrap.closed(connection), Some(0));

    assert_eq!(peers_of(&bootstrap.tick()), vec![cached.id]);
}

#[test]
fn a_dial_that_outlives_the_timeout_fails_and_the_invitation_follows_in_the_same_tick() {
    let (cached, invited) = (peer(), peer());
    let (mut bootstrap, clock) = public_bootstrap(
        vec![entry(&cached, [203, 0, 114, 7], DAY_MS)],
        vec![pinned([203, 0, 114, 8], invited.id)],
    );
    assert_eq!(peers_of(&bootstrap.tick()), vec![cached.id]);

    clock.advance(TIMEOUT.checked_sub(Duration::from_millis(1)).unwrap());
    assert!(bootstrap.tick().is_empty());
    clock.advance(Duration::from_millis(1));

    assert_eq!(peers_of(&bootstrap.tick()), vec![invited.id]);
}

#[test]
fn a_long_cache_is_dialled_in_batches_that_walk_the_whole_plan() {
    let peers: Vec<Peer> = (0..CACHE_DIALS_PER_ROUND + 4).map(|_| peer()).collect();
    // One /16 each, so the plan holds every entry.
    let entries = peers
        .iter()
        .enumerate()
        .map(|(n, peer)| entry(peer, [60 + u8::try_from(n).unwrap(), 1, 0, 1], DAY_MS))
        .collect();
    let (mut bootstrap, _) = public_bootstrap(entries, vec![]);
    let plan: Vec<PeerId> = bootstrap
        .cache()
        .dial_plan(NOW_MS)
        .iter()
        .map(|address| crate::peer_cache::pinned_peer(address).unwrap())
        .collect();

    let first = bootstrap.tick();
    assert_eq!(peers_of(&first), plan[..CACHE_DIALS_PER_ROUND]);
    fail(&mut bootstrap, &first);
    assert!(bootstrap.tick().is_empty(), "no invitation to follow");
    let second = bootstrap.tick();
    assert_eq!(peers_of(&second), plan[CACHE_DIALS_PER_ROUND..]);
    fail(&mut bootstrap, &second);
    assert!(bootstrap.tick().is_empty());

    assert_eq!(
        peers_of(&bootstrap.tick()),
        plan[..CACHE_DIALS_PER_ROUND],
        "the walk starts again at the top of the plan"
    );
}

#[test]
fn a_cache_of_exactly_one_batch_is_dialled_again_in_full_after_a_failed_round() {
    let peers: Vec<Peer> = (0..CACHE_DIALS_PER_ROUND).map(|_| peer()).collect();
    let entries = peers
        .iter()
        .enumerate()
        .map(|(n, peer)| entry(peer, [60 + u8::try_from(n).unwrap(), 1, 0, 1], DAY_MS))
        .collect();
    let (mut bootstrap, _) = public_bootstrap(entries, vec![]);
    let first = bootstrap.tick();
    assert_eq!(first.len(), CACHE_DIALS_PER_ROUND);
    fail(&mut bootstrap, &first);
    assert!(bootstrap.tick().is_empty(), "no invitation to follow");

    let second = bootstrap.tick();

    assert_eq!(peers_of(&second), peers_of(&first));
}

#[test]
fn the_dial_addresses_of_a_peer_are_its_own_and_an_unknown_peer_has_none() {
    let (known, other) = (peer(), peer());
    let (bootstrap, _) = public_bootstrap(vec![entry(&known, [203, 0, 114, 7], DAY_MS)], vec![]);

    assert_eq!(
        bootstrap.cache().dial_addresses_of(known.id),
        vec![pinned([203, 0, 114, 7], known.id)]
    );
    assert_eq!(bootstrap.cache().dial_addresses_of(other.id), vec![]);
}

#[test]
fn a_peer_that_is_connected_already_is_not_dialled() {
    let (cached, other) = (peer(), peer());
    let (mut bootstrap, _) = public_bootstrap(
        vec![
            entry(&cached, [203, 0, 114, 7], DAY_MS),
            entry(&other, [60, 1, 0, 1], 2 * DAY_MS),
        ],
        vec![],
    );
    bootstrap.opened(ConnectionId::new_unchecked(900), cached.id, &listener());

    assert_eq!(peers_of(&bootstrap.tick()), vec![other.id]);
}

// --- the dial filter ----------------------------------------------------------------

#[test]
fn invitation_addresses_the_dial_filter_refuses_are_never_dialled() {
    let invited = peer();
    let invitation = vec![
        pinned([172, 18, 0, 2], invited.id),
        pinned([10, 0, 0, 7], invited.id),
    ];
    let (mut bootstrap, _) = public_bootstrap(vec![], invitation);

    assert_eq!(bootstrap.invitation_addresses().len(), 0);
    assert!(bootstrap.tick().is_empty());
}

#[test]
fn the_internal_override_admits_private_invitation_addresses_and_never_loopback() {
    let invited = peer();
    let private = pinned([172, 18, 0, 2], invited.id);
    let invitation = vec![private.clone(), pinned([127, 0, 0, 1], invited.id)];
    let (mut bootstrap, _) = bootstrap_of(
        PeerCache::empty(PeerCacheCap::default(), DialPolicy::PublicPlusInternal),
        invitation,
        DialPolicy::PublicPlusInternal,
    );

    let dials = bootstrap.tick();

    assert_eq!(dials.len(), 1);
    assert_eq!(dials[0].addresses(), &[private]);
}

#[test]
fn a_cache_entry_at_an_address_the_filter_refuses_is_skipped_at_dial_time() {
    let (edited, invited) = (peer(), peer());
    // A file edited, or written under the override, can hold a private address.
    let (mut bootstrap, _) = public_bootstrap(
        vec![entry(&edited, [10, 0, 0, 1], DAY_MS)],
        vec![pinned([203, 0, 114, 8], invited.id)],
    );

    assert_eq!(peers_of(&bootstrap.tick()), vec![invited.id]);
}

// --- who writes the cache -------------------------------------------------------------

#[test]
fn an_authenticated_dial_of_the_invitation_writes_the_peer_to_the_cache() {
    let invited = peer();
    let address = pinned([203, 0, 114, 8], invited.id);
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![address.clone()]);
    let dials = bootstrap.tick();

    authenticate(
        &mut bootstrap,
        connection_of(&dials[0]),
        &invited,
        &dialer(address.clone()),
    );

    let entries = bootstrap.cache().entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].peer_id, invited.id);
    assert_eq!(entries[0].addresses[0], address);
    assert_eq!(entries[0].last_success_ms, NOW_MS);
}

#[test]
fn an_inbound_connection_that_authenticates_is_counted_and_never_written() {
    let visitor = peer();
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![]);

    let count = authenticate(
        &mut bootstrap,
        ConnectionId::new_unchecked(1),
        &visitor,
        &listener(),
    );

    assert_eq!(count, Some(1));
    assert!(bootstrap.cache().entries().is_empty());
}

#[test]
fn a_connection_the_operator_listed_is_counted_and_never_written() {
    let listed = peer();
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![]);

    // A dial of `--peer`: no round made it, so its connection is not a dial of one.
    let count = authenticate(
        &mut bootstrap,
        ConnectionId::new_unchecked(1),
        &listed,
        &dialer(pinned([203, 0, 114, 8], listed.id)),
    );

    assert_eq!(count, Some(1));
    assert!(bootstrap.cache().entries().is_empty());
}

#[test]
fn a_dial_of_a_round_that_ended_by_timeout_writes_nothing_when_it_authenticates_late() {
    let invited = peer();
    let address = pinned([203, 0, 114, 8], invited.id);
    let (mut bootstrap, clock) = public_bootstrap(vec![], vec![address.clone()]);
    let dials = bootstrap.tick();
    clock.advance(TIMEOUT);
    assert!(bootstrap.tick().is_empty());

    let count = authenticate(
        &mut bootstrap,
        connection_of(&dials[0]),
        &invited,
        &dialer(address),
    );

    assert_eq!(count, Some(1));
    assert!(bootstrap.cache().entries().is_empty());
}

#[test]
fn a_proof_without_a_record_and_a_record_without_a_proof_make_no_authenticated_peer() {
    let (proved, introduced) = (peer(), peer());
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![]);
    let (first, second) = (
        ConnectionId::new_unchecked(1),
        ConnectionId::new_unchecked(2),
    );
    bootstrap.opened(first, proved.id, &listener());
    bootstrap.opened(second, introduced.id, &listener());

    assert_eq!(bootstrap.node_verified(first), None);
    let info = info_of(&introduced.key, Some(envelope_of(&introduced.key)));
    assert_eq!(bootstrap.identified(second, introduced.id, &info), None);
}

#[test]
fn an_identify_message_without_a_signed_record_does_not_count_though_it_lists_addresses() {
    let invited = peer();
    let address = pinned([203, 0, 114, 8], invited.id);
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![address.clone()]);
    let dials = bootstrap.tick();
    let connection = connection_of(&dials[0]);
    bootstrap.opened(connection, invited.id, &dialer(address));
    bootstrap.node_verified(connection);

    let unsigned = info_of(&invited.key, None);

    assert_eq!(
        bootstrap.identified(connection, invited.id, &unsigned),
        None
    );
    assert!(bootstrap.cache().entries().is_empty());
}

#[test]
fn an_edited_entry_with_another_peer_id_is_never_counted_as_a_connected_peer() {
    let (cached, impostor) = (peer(), peer());
    let (mut bootstrap, _) =
        public_bootstrap(vec![entry(&cached, [203, 0, 114, 7], DAY_MS)], vec![]);
    let dials = bootstrap.tick();
    let connection = connection_of(&dials[0]);
    let dialled = dials[0].addresses()[0].clone();
    assert_eq!(dialled, pinned([203, 0, 114, 7], cached.id));

    // The peer behind the address is not the one the entry names; everything
    // else it shows is in order.
    let count = authenticate(&mut bootstrap, connection, &impostor, &dialer(dialled));

    assert_eq!(count, None);
    assert!(
        bootstrap
            .cache()
            .entries()
            .iter()
            .all(|e| e.peer_id == cached.id)
    );
    assert_eq!(
        bootstrap.cache().entries()[0].last_success_ms,
        NOW_MS - DAY_MS
    );
}

#[test]
fn no_token_byte_of_an_invitation_reaches_the_cache_file() {
    let invited = peer();
    let token: [u8; 32] = std::array::from_fn(|index| 0xa0 ^ u8::try_from(index).unwrap());
    let address = pinned([203, 0, 114, 8], invited.id);
    let entry = InvitationEntry::from_bytes(&address.to_vec()).unwrap();
    let text = Invitation::new(
        NOW_MS + DAY_MS,
        Some((AdmissionTokenBytes::from_array(&token), 0)),
        vec![entry],
    )
    .unwrap()
    .to_text();
    let addresses: Vec<Multiaddr> = Invitation::parse(text.as_bytes(), NOW_MS)
        .unwrap()
        .into_entries()
        .iter()
        .map(|entry| Multiaddr::try_from(entry.as_ref().to_vec()).unwrap())
        .collect();
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-cache.bin");
    let clock = ManualClock::at_unix_secs(NOW_SECS);
    let mut bootstrap = Bootstrap::idle(DialPolicy::Public, TIMEOUT)
        .with_clock(Arc::new(clock))
        .starting_from(
            PeerCache::empty(PeerCacheCap::default(), DialPolicy::Public),
            file.clone(),
            addresses,
        );
    let dials = bootstrap.tick();
    authenticate(
        &mut bootstrap,
        connection_of(&dials[0]),
        &invited,
        &dialer(address),
    );

    let written = std::fs::read(&file).unwrap();

    assert!(written.len() > 8, "the cache was written");
    assert!(
        !written
            .windows(8)
            .any(|window| token.windows(8).any(|part| part == window))
    );
}

// --- failed dials ------------------------------------------------------------------

#[test]
fn a_failed_dial_counts_against_its_entry_only_when_another_dial_of_the_round_authenticated() {
    let (alive, dead) = (peer(), peer());
    let entries = vec![
        entry(&alive, [203, 0, 114, 7], DAY_MS),
        entry(&dead, [60, 1, 0, 1], DAY_MS),
    ];
    let (mut bootstrap, _) = public_bootstrap(entries.clone(), vec![]);
    let dials = bootstrap.tick();
    assert_eq!(dials.len(), 2);
    let alive_dial = dials.iter().find(|dial| dial.peer() == alive.id).unwrap();
    let dead_dial = dials.iter().find(|dial| dial.peer() == dead.id).unwrap();

    authenticate(
        &mut bootstrap,
        connection_of(alive_dial),
        &alive,
        &dialer(alive_dial.addresses()[0].clone()),
    );
    bootstrap.dial_failed(connection_of(dead_dial));
    bootstrap.tick();

    let failures = |bootstrap: &Bootstrap, peer: &Peer| {
        bootstrap
            .cache()
            .entries()
            .iter()
            .find(|e| e.peer_id == peer.id)
            .unwrap()
            .failed_dials
    };
    assert_eq!(failures(&bootstrap, &dead), 1);
    assert_eq!(failures(&bootstrap, &alive), 0);

    // An offline node burns no entry.
    let (mut offline, _) = public_bootstrap(entries, vec![]);
    let dials = offline.tick();
    fail(&mut offline, &dials);
    offline.tick();
    assert_eq!(failures(&offline, &dead), 0);
}

// --- the log ---------------------------------------------------------------------------

/// What `run` logs at the most verbose level, as text.
fn logged(run: impl FnOnce()) -> String {
    let capture = Capture::default();
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("trace")), run);
    capture.text()
}

#[test]
fn refused_invitation_addresses_are_counted_in_one_line_that_names_none() {
    let (listed, refused) = (peer(), peer());
    let private = pinned([10, 0, 0, 9], refused.id);

    let output = logged(|| {
        public_bootstrap(
            vec![],
            vec![pinned([203, 0, 114, 8], listed.id), private.clone()],
        );
    });

    assert_eq!(output.lines().count(), 1, "{output}");
    assert!(output.contains("refused=1"), "{output}");
    for secret in [
        private.to_string(),
        refused.id.to_string(),
        "10.0.0.9".into(),
    ] {
        assert!(!output.contains(&secret), "{output}");
    }
}

#[test]
fn an_invitation_the_dial_filter_admits_whole_logs_nothing() {
    let listed = peer();

    let output = logged(|| {
        public_bootstrap(vec![], vec![pinned([203, 0, 114, 8], listed.id)]);
    });

    assert_eq!(output, "");
}

#[test]
fn a_cache_file_that_cannot_be_written_is_one_line_with_the_error_kind_and_no_path() {
    let first = peer();
    let (mut bootstrap, _) = public_bootstrap(vec![], vec![pinned([203, 0, 114, 8], first.id)]);
    let dials = bootstrap.tick();

    let output = logged(|| authenticate_dialled(&mut bootstrap, &dials, &first));

    assert_eq!(output.lines().count(), 1, "{output}");
    assert!(output.contains("cannot be written"), "{output}");
    assert!(output.contains("kind="), "{output}");
    assert!(!output.contains("peer-cache.bin"), "{output}");
    assert!(!output.contains("/dev/null"), "{output}");
}

// --- the file -------------------------------------------------------------------------

/// A bootstrap that writes `file`, whose invitation holds two peers, with the
/// clock it reads.
fn writing_bootstrap(file: &std::path::Path, invited: [&Peer; 2]) -> (Bootstrap, ManualClock) {
    let clock = ManualClock::at_unix_secs(NOW_SECS);
    let bootstrap = Bootstrap::idle(DialPolicy::Public, TIMEOUT)
        .with_clock(Arc::new(clock.clone()))
        .starting_from(
            PeerCache::empty(PeerCacheCap::default(), DialPolicy::Public),
            file.to_owned(),
            vec![
                pinned([203, 0, 114, 8], invited[0].id),
                pinned([60, 1, 0, 1], invited[1].id),
            ],
        );
    (bootstrap, clock)
}

/// A bootstrap that writes `file`, whose cache holds `peers`, with a clock
/// that stands still.
fn caching_bootstrap(file: &std::path::Path, peers: [&Peer; 2]) -> Bootstrap {
    Bootstrap::idle(DialPolicy::Public, TIMEOUT)
        .with_clock(Arc::new(ManualClock::at_unix_secs(NOW_SECS)))
        .starting_from(
            cache_of(
                vec![
                    entry(peers[0], [203, 0, 114, 7], DAY_MS),
                    entry(peers[1], [60, 1, 0, 1], DAY_MS),
                ],
                DialPolicy::Public,
            ),
            file.to_owned(),
            vec![],
        )
}

fn written_entries(file: &std::path::Path) -> usize {
    PeerCache::load(file, PeerCacheCap::default(), DialPolicy::Public)
        .entries()
        .len()
}

/// Authenticates `peer` on the dial of `dials` that names it.
fn authenticate_dialled(bootstrap: &mut Bootstrap, dials: &[Dial], peer: &Peer) {
    let dial = dials.iter().find(|dial| dial.peer() == peer.id).unwrap();
    authenticate(
        bootstrap,
        connection_of(dial),
        peer,
        &dialer(dial.addresses()[0].clone()),
    );
}

#[test]
fn the_cache_file_is_written_at_the_first_success_and_then_at_most_every_ten_seconds() {
    let (first, second) = (peer(), peer());
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-cache.bin");
    let (mut bootstrap, clock) = writing_bootstrap(&file, [&first, &second]);
    let dials = bootstrap.tick();
    assert_eq!(dials.len(), 2);

    authenticate_dialled(&mut bootstrap, &dials, &first);
    assert_eq!(
        written_entries(&file),
        1,
        "the first success is written at once"
    );
    clock.advance(Duration::from_millis(SAVE_INTERVAL_MS - 1));
    authenticate_dialled(&mut bootstrap, &dials, &second);
    assert_eq!(
        written_entries(&file),
        1,
        "a change inside the window waits"
    );
    bootstrap.tick();
    assert_eq!(written_entries(&file), 1, "a tick inside the window waits");

    clock.advance(Duration::from_millis(1));
    bootstrap.tick();

    assert_eq!(
        written_entries(&file),
        2,
        "the change is written when the window ends"
    );
}

#[test]
fn a_change_that_waits_for_the_window_is_written_when_the_node_stops() {
    let (first, second) = (peer(), peer());
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-cache.bin");
    let (mut bootstrap, _) = writing_bootstrap(&file, [&first, &second]);
    let dials = bootstrap.tick();
    authenticate_dialled(&mut bootstrap, &dials, &first);
    authenticate_dialled(&mut bootstrap, &dials, &second);
    assert_eq!(written_entries(&file), 1);

    bootstrap.flush();

    assert_eq!(written_entries(&file), 2);
}

#[test]
fn the_failed_dials_of_a_round_that_authenticated_are_written_when_the_node_stops() {
    let (alive, dead) = (peer(), peer());
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-cache.bin");
    let mut bootstrap = caching_bootstrap(&file, [&alive, &dead]);
    let dials = bootstrap.tick();
    authenticate_dialled(&mut bootstrap, &dials, &alive);
    let dead_dial = dials.iter().find(|dial| dial.peer() == dead.id).unwrap();
    bootstrap.dial_failed(connection_of(dead_dial));
    bootstrap.tick();

    bootstrap.flush();

    let written = PeerCache::load(&file, PeerCacheCap::default(), DialPolicy::Public);
    let failures = |peer: &Peer| {
        written
            .entries()
            .iter()
            .find(|e| e.peer_id == peer.id)
            .unwrap()
            .failed_dials
    };
    assert_eq!((failures(&dead), failures(&alive)), (1, 0));
}

#[test]
fn stopping_a_node_whose_cache_did_not_change_writes_no_file() {
    let (first, second) = (peer(), peer());
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-cache.bin");
    let (mut bootstrap, _) = writing_bootstrap(&file, [&first, &second]);
    bootstrap.tick();

    bootstrap.flush();

    assert!(!file.exists());
}

#[test]
fn a_cache_round_that_failed_whole_leaves_the_file_alone_when_the_node_stops() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-cache.bin");
    let mut bootstrap = caching_bootstrap(&file, [&peer(), &peer()]);
    let dials = bootstrap.tick();
    fail(&mut bootstrap, &dials);
    bootstrap.tick();

    bootstrap.flush();

    assert!(!file.exists());
}

#[test]
fn a_round_that_authenticated_with_no_failed_dial_writes_the_file_once() {
    let (first, second) = (peer(), peer());
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-cache.bin");
    let mut bootstrap = caching_bootstrap(&file, [&first, &second]);
    let dials = bootstrap.tick();
    authenticate_dialled(&mut bootstrap, &dials, &first);
    bootstrap.dial_not_started(connection_of(
        dials.iter().find(|dial| dial.peer() == second.id).unwrap(),
    ));
    bootstrap.tick();
    std::fs::remove_file(&file).unwrap();

    bootstrap.flush();

    assert!(!file.exists(), "nothing changed since the write");
}

// --- the test dials of a full cache ------------------------------------------------------

/// A full cache of live entries, eight in each of 32 networks, each last
/// proved over a day ago: a newcomer finds no room and no stale entry, so the
/// oldest entry of the largest group is test dialled.
fn full_cache() -> (PeerCache, Vec<Peer>) {
    let mut peers = Vec::new();
    let mut entries = Vec::new();
    for group in 0..32_u8 {
        for member in 0..8_u8 {
            let peer = peer();
            let age = DAY_MS + u64::from(group) * 1_000 + u64::from(member);
            entries.push(entry(&peer, [60 + group, 1, 0, 1 + member], age));
            peers.push(peer);
        }
    }
    (cache_of(entries, DialPolicy::Public), peers)
}

/// A bootstrap on a full cache whose invitation peer authenticated after the
/// cache round failed, and the test dial that its write asked for.
struct TestDialScene {
    bootstrap: Bootstrap,
    clock: ManualClock,
    newcomer: Peer,
    candidate: Peer,
    test_dial: Dial,
}

fn test_dial_scene() -> TestDialScene {
    let newcomer = peer();
    let address = pinned([203, 0, 114, 8], newcomer.id);
    let (cache, peers) = full_cache();
    let (mut bootstrap, clock) = bootstrap_of(cache, vec![address.clone()], DialPolicy::Public);
    let cache_round = bootstrap.tick();
    assert_eq!(cache_round.len(), CACHE_DIALS_PER_ROUND);
    fail(&mut bootstrap, &cache_round);
    let invitation_round = bootstrap.tick();
    assert_eq!(peers_of(&invitation_round), vec![newcomer.id]);
    authenticate(
        &mut bootstrap,
        connection_of(&invitation_round[0]),
        &newcomer,
        &dialer(address),
    );
    assert_eq!(bootstrap.cache().entries().len(), 256, "the cache is full");
    let mut test_dials = bootstrap.tick();
    assert_eq!(test_dials.len(), 1, "one test dial, of the oldest entry");
    let test_dial = test_dials.remove(0);
    let candidate = peers
        .into_iter()
        .find(|p| p.id == test_dial.peer())
        .unwrap();
    TestDialScene {
        bootstrap,
        clock,
        newcomer,
        candidate,
        test_dial,
    }
}

fn cached_peers(bootstrap: &Bootstrap) -> Vec<PeerId> {
    bootstrap
        .cache()
        .entries()
        .iter()
        .map(|entry| entry.peer_id)
        .collect()
}

#[test]
fn a_test_dial_that_fails_gives_the_place_of_its_candidate_to_the_newcomer() {
    let mut scene = test_dial_scene();
    assert!(cached_peers(&scene.bootstrap).contains(&scene.candidate.id));

    scene.bootstrap.dial_failed(connection_of(&scene.test_dial));

    let peers = cached_peers(&scene.bootstrap);
    assert!(peers.contains(&scene.newcomer.id));
    assert!(!peers.contains(&scene.candidate.id));
    assert_eq!(peers.len(), 256);
}

#[test]
fn a_test_dial_that_outlives_the_timeout_gives_the_place_of_its_candidate_to_the_newcomer() {
    let mut scene = test_dial_scene();
    scene
        .clock
        .advance(TIMEOUT.checked_sub(Duration::from_millis(1)).unwrap());
    scene.bootstrap.tick();
    assert!(cached_peers(&scene.bootstrap).contains(&scene.candidate.id));

    scene.clock.advance(Duration::from_millis(1));
    scene.bootstrap.tick();

    let peers = cached_peers(&scene.bootstrap);
    assert!(peers.contains(&scene.newcomer.id));
    assert!(!peers.contains(&scene.candidate.id));
}

#[test]
fn a_test_dial_that_authenticates_keeps_its_candidate_and_drops_the_newcomer() {
    let mut scene = test_dial_scene();
    let answered = scene.test_dial.addresses()[0].clone();
    assert_eq!(
        scene
            .bootstrap
            .cache()
            .dial_addresses_of(scene.candidate.id)[0],
        answered
    );

    authenticate(
        &mut scene.bootstrap,
        connection_of(&scene.test_dial),
        &scene.candidate,
        &dialer(answered),
    );

    let peers = cached_peers(&scene.bootstrap);
    assert!(peers.contains(&scene.candidate.id));
    assert!(!peers.contains(&scene.newcomer.id));
}

/// A bootstrap on `cache` whose cache round failed whole and whose invitation
/// peer authenticates at the next round, after `around` ran on the bootstrap:
/// the newcomer, and what the tick after its write returns.
fn newcomer_into(
    cache: PeerCache,
    around: impl FnOnce(&mut Bootstrap),
) -> (Bootstrap, Peer, Vec<Dial>) {
    let newcomer = peer();
    let address = pinned([203, 0, 114, 8], newcomer.id);
    let (mut bootstrap, _) = bootstrap_of(cache, vec![address.clone()], DialPolicy::Public);
    // A cache with nothing to dial goes straight to the invitation.
    let mut invitation_round = bootstrap.tick();
    if invitation_round
        .iter()
        .any(|dial| dial.peer() != newcomer.id)
    {
        fail(&mut bootstrap, &invitation_round);
        invitation_round = bootstrap.tick();
    }
    assert_eq!(peers_of(&invitation_round), vec![newcomer.id]);
    around(&mut bootstrap);
    authenticate(
        &mut bootstrap,
        connection_of(&invitation_round[0]),
        &newcomer,
        &dialer(address),
    );
    let dials = bootstrap.tick();
    (bootstrap, newcomer, dials)
}

fn last_success_of(bootstrap: &Bootstrap, peer: PeerId) -> u64 {
    bootstrap
        .cache()
        .entries()
        .iter()
        .find(|entry| entry.peer_id == peer)
        .map(|entry| entry.last_success_ms)
        .unwrap()
}

#[test]
fn a_candidate_that_only_connected_in_is_test_dialled_and_its_entry_is_not_refreshed() {
    let (cache, peers) = full_cache();
    let before: Vec<(PeerId, u64)> = cache
        .entries()
        .iter()
        .map(|entry| (entry.peer_id, entry.last_success_ms))
        .collect();

    let (bootstrap, newcomer, dials) = newcomer_into(cache, |bootstrap| {
        for (n, peer) in peers.iter().enumerate() {
            let connection = ConnectionId::new_unchecked(1_000 + n);
            // Every cached peer holds a connection it opened, proof and record included.
            authenticate(bootstrap, connection, peer, &listener());
        }
    });

    assert_eq!(
        dials.len(),
        1,
        "a connection the peer opened is no answer: the test dial is made"
    );
    let candidate = dials[0].peer();
    assert!(
        !cached_peers(&bootstrap).contains(&newcomer.id),
        "the newcomer waits for the test dial"
    );
    let kept = before
        .iter()
        .find(|(peer, _)| *peer == candidate)
        .unwrap()
        .1;
    assert_eq!(last_success_of(&bootstrap, candidate), kept);
}

#[test]
fn a_candidate_this_node_dialled_and_authenticated_keeps_its_place_without_a_test_dial() {
    let (cache, peers) = full_cache();

    let (bootstrap, newcomer, dials) = newcomer_into(cache, |bootstrap| {
        for (n, peer) in peers.iter().enumerate() {
            let connection = ConnectionId::new_unchecked(1_000 + n);
            let address = pinned([203, 0, 114, 9], peer.id);
            authenticate(bootstrap, connection, peer, &dialer(address));
        }
    });

    assert!(
        dials.is_empty(),
        "the candidate answered a dial of this node already"
    );
    assert!(!cached_peers(&bootstrap).contains(&newcomer.id));
    assert_eq!(cached_peers(&bootstrap).len(), 256);
}

#[test]
fn a_candidate_with_no_address_to_dial_gives_its_place_to_the_newcomer_at_once() {
    // Private addresses load, and the public filter refuses them at dial time.
    let mut peers = Vec::new();
    let mut entries = Vec::new();
    for group in 0..32_u8 {
        for member in 0..8_u8 {
            let peer = peer();
            let age = DAY_MS + u64::from(group) * 1_000 + u64::from(member);
            entries.push(entry(&peer, [10, group, 0, 1 + member], age));
            peers.push(peer);
        }
    }

    let (bootstrap, newcomer, dials) = newcomer_into(cache_of(entries, DialPolicy::Public), |_| {});

    assert!(dials.is_empty(), "there is nothing to dial");
    assert!(cached_peers(&bootstrap).contains(&newcomer.id));
    assert_eq!(cached_peers(&bootstrap).len(), 256);
}

#[test]
fn a_peer_that_connected_in_does_not_end_the_bootstrap_rounds() {
    let (cached, visitor) = (peer(), peer());
    let (mut bootstrap, _) =
        public_bootstrap(vec![entry(&cached, [203, 0, 114, 7], DAY_MS)], vec![]);
    let count = authenticate(
        &mut bootstrap,
        ConnectionId::new_unchecked(1),
        &visitor,
        &listener(),
    );
    assert_eq!(count, Some(1), "the status still counts the visitor");

    let dials = bootstrap.tick();

    assert_eq!(peers_of(&dials), vec![cached.id]);
}
