<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm patch of `libp2p-quic` 0.14.0

`vendor/libp2p-quic` is the crates.io release `libp2p-quic` 0.14.0 with six changes of behaviour:
three settings of `Config` that are off by default, a socket that keeps refused Retry packets, a
listener that takes its packets unmerged, and a check of the peer that a dial names. A helper macro of one test file changes too (Q-M). The root
manifest and `fuzz/Cargo.toml` point `[patch.crates-io]` at this folder, so the node and the client
use this copy and no other. The patch reads no environment variable.

`SHA256SUMS` holds the sha256 of every other file of this folder, and `tools/guards/metadata_check.py`
holds the reviewed sha256 of `SHA256SUMS`; a changed file fails `just guards-scan`.

## Pristine source

- Pristine file: `libp2p-quic-0.14.0.crate` from crates.io, unpacked byte for byte before any change.
- Its sha256 is `4f78ca359466657b380e469fe8c04df2f4447d1430838e6c3cef4a1c51ccb2ee`, the checksum
  that `Cargo.lock` recorded for `libp2p-quic 0.14.0` before this patch.
- Licence: `MIT` (Parity Technologies, Protocol Labs), recorded for the whole folder in
  `REUSE.toml`. The release ships no licence file; its text is the header of each source file, and
  the patched files keep it.
- To read only the changed lines, unpack the `.crate` beside this folder and run
  `diff -ru libp2p-quic-0.14.0 vendor/libp2p-quic`. Each change carries a comment
  `pigeon: Q-C|Q-R|Q-G|Q-I|Q-P|Q-M, <reason>`; `src/retry_socket.rs`, `PIGEON-PATCH.md` and
  `SHA256SUMS` are the added files.

## Every changed place

| Rule | File | Place |
| --- | --- | --- |
| Q-C | `src/config.rs` | the type `CongestionController`, the field `Config::congestion_controller`, its default in `Config::new`, and the factory set on the transport config in `From<Config> for QuinnConfig` |
| Q-C | `src/lib.rs` | the export of `CongestionController` |
| Q-R | `src/config.rs` | the field `Config::retry_unvalidated_sources` and its default |
| Q-R | `src/transport.rs` | `MAX_RETRIES_PER_POLL`; the flag from `GenTransport::new` to `listen_on`; `new_retry_endpoint`, the endpoint of a listener with the setting on; the Retry and its bound in `Listener::poll_next`, before `incoming.accept()`; `send_waiting_retries` before each `Poll::Pending` there |
| Q-R | `src/retry_socket.rs` | the socket that keeps the Retry packets that the send buffer refuses, and their turn in a poll of the listener |
| Q-R | `src/lib.rs` | the module `retry_socket` |
| Q-R, for the tests | `src/config.rs`, `src/transport.rs`, `src/lib.rs` | the hidden field `Config::listener_socket` and its type `ListenerSocket`; the hidden re-export of `quinn` |
| Q-G | `src/transport.rs` | `take_packets_unmerged`, and its call in `GenTransport::listen_on` after the endpoint is made |
| Q-G | `Cargo.toml` | the dependency `nix` on Linux, with `net` and `socket` |
| Q-I | `src/config.rs` | the field `Config::max_incoming`, its default, and the call on the server config |
| Q-P | `src/config.rs` | `client_certificate` in `Config` and `QuinnConfig`, the shared `transport` in `QuinnConfig`, `STAND_IN_SEED` and `QuinnConfig::client_config_for` |
| Q-P | `src/transport.rs` | the client config of a dial in `GenTransport::dial` |
| Q-P | `src/provider/tokio.rs` | `derive(Debug)` on `Provider` |
| Q-P | `Cargo.toml` | the feature `ed25519` of `libp2p-identity` |
| Q-M | `tests/smoke.rs` | the macro `swap_protocol` has a `use` in place of `#[macro_export]` |

## Change Q-C: the congestion controller is a setting

The release always runs Cubic, the default of `quinn`, which loses most of its rate on a link that
drops packets (ADR 0009 section 1.2). `CongestionController::Bbr` selects the BBR of `quinn`. The
setting holds for dialled and accepted connections, because both share one transport config.

## Change Q-R: Retry for a source that is not validated

The release calls `accept()` on every Initial, so each one costs a key exchange and a signature,
from a spoofed source too (ADR 0003 F10 and section 3.3.1). With the setting on, an Initial whose
address is not validated gets a Retry packet; the cost before the refusal is the reading of one
Initial and one Retry. The token, its lifetime and its key are those of `quinn`, unchanged.

A listener answers at most 160 sources in one poll and then asks to be polled again. One task polls
every transport of a node, and the queue fills from another thread, so a loop that runs until the
queue is empty would stop TCP too while a flood lasts. 160 is `IO_LOOP_BOUND` of `quinn` 0.11.12,
its bound for the same purpose.

**A refused Retry is kept.** `quinn` offers a Retry to the socket once and drops it when the send
buffer is full, while a connection keeps its datagram and waits. A node that sends at full speed
keeps the buffer full, so new clients got no Retry and their connects failed (ADR 0009 section 2.5,
row c). With the setting on, the endpoint of a listener has a socket that keeps such a Retry:

| Case | What the socket does |
| --- | --- |
| Which packet is a Retry | the first four bits are set, and the version (bytes 1 to 4) is there and not 0; version 0 is a Version Negotiation answer, whose first byte is random but for two bits |
| A new Retry, none waits | it is offered; refused, it waits |
| A new Retry, others wait | it goes to the end and is not offered |
| 160 wait (`MAX_RETRIES_PER_POLL`) | the oldest is dropped for the new one, so a full poll of the listener loses none |
| Any other send, one datagram or a batch | one waiting Retry is offered first, then the send; when that Retry is refused, the send gets `WouldBlock` and is not offered, and its connection keeps it |
| Before each `Poll::Pending` of the listener | at most 20 waiting packets are offered, the turn of one connection (`MAX_TRANSMIT_DATAGRAMS` of `quinn` 0.11.12); when more wait the listener wakes itself, and on a refusal it asks once to be woken when there is room |
| A Retry fails for another reason than room | it is dropped, and the send behind it still goes |

While connections send, a flood gets one small packet before each of their sends and, in each poll
of the listener, at most 160 new packets and 20 that waited, so the connections keep their turn.
The queue is locked for one send at a time. Its `Debug` text is the count, because the packets hold
the addresses and tokens of sources. A Retry has no age limit: an old one costs its source one
ignored packet, and at most 160 of 132 bytes wait.

With the setting off, a listener has the socket of the release but for change Q-G. With it on, a client pays one more
round trip. The node of Pigeon turns the setting on (`crates/node/src/node/swarm.rs`).

The field `Config::listener_socket` puts a layer between the real socket and this one. Only the
tests set it, to refuse packets on command; it is hidden, it is `None` by default, and it does
nothing with the setting off. The re-export of `quinn` gives those tests the types.

## Change Q-G: a listener takes its packets unmerged

`quinn-udp` 0.5.16 asks the kernel to merge packets (`UDP_GRO`) for every socket that it takes, and
has no setting for it. The kernel then joins up to 64 packets of one source before a firewall rule
sees them, and the rule counts one and reads the first byte only, so one address passed the limit of
the node guide (ADR 0003 section 3.3.1, E1). The listener turns the option off, through the second
handle that it keeps of the same socket, right after `quinn` took the socket.

- **Always on, Linux only.** No setting turns it off. A kernel that does not know the option merges
  nothing; any other refusal of the call stops the listener with an error.
- **What keeps the release:** a dial has a socket of its own, unless it goes out from the port of a
  listener. Sending is unchanged: batches leave as one send.
- **Between the two calls** packets can still arrive merged; `quinn` cuts them, as in the release.
- **Not covered.** A sender on the same machine hands over many packets as one whatever the socket
  asks, and so does a device with `rx-gro-list` or `rx-udp-gro-forwarding` on (threat model 2.9).

## Change Q-I: the cap of waiting attempts is a setting

`max_incoming` is the setting of `quinn` with the same name: how many attempts of one listener wait
for `accept()`. `quinn-proto` 0.11.19 drops an Initial above it with no answer, so the source sees a
timeout and no refusal. Attempts that will get a Retry count until the listener is polled.

## Change Q-P: a dial checks the peer it names in the handshake

The release builds one TLS config with no expected peer and ignores the `/p2p` part of a dialled
address. Whoever answers finishes the handshake and gets the certificate of the dialer, which holds
its `PeerId` (ADR 0003 F11); the swarm compares the ids only afterwards. With this change a dial of
an address with `/p2p` fails in the handshake when another peer answers, before the dialer sends
its certificate. An address without `/p2p` takes whoever answers, as released.

- **No identity key is kept.** The expected peer is part of the TLS config, so a dial that names one
  needs a config of its own, and `libp2p_tls::make_client_config` makes a certificate with the
  identity key each time. The transport must not hold that key after it is built (ADR 0031 section
  5.5). So the config is made with a stand-in key of fixed bytes, and its certificate is replaced by
  the one that `Config::new` made. The stand-in is no secret and its certificate is never sent.
- **The address-validation tokens stay with their dial.** `quinn` stores tokens by server name, and
  libp2p uses one name for every peer. A shared store would send the token of one peer to another;
  a config per dial has a store of its own. Dials without `/p2p` still share one, as released.
- **Cost.** One P-256 key pair and two signatures for each dial that names its peer, before the
  handshake.
- **Not covered.** The hole-punch branch of `dial` (role `Listener`, new port) waits for the other
  side to connect and uses the server config. It logs another `PeerId` and goes on, as released; the
  swarm compares the ids afterwards. Only hole punching sets that role, and the node punches over
  TCP alone: it refuses a request that names a QUIC address before any dial
  (`an_address_is_tcp_at_one_ip_alone_or_with_the_id_of_its_node` in
  `crates/node/src/punch/addresses/tests.rs`). The connection gate of the node refuses a dial in
  that role through a relay before it starts (`a_dial_through_a_relay_in_the_listener_role_never_starts`
  in `crates/node/src/node/relay_events/tests/relayed.rs`). Work that adds hole punching over QUIC
  has to close this. The TCP upgrade of `libp2p-tls` also passes no expected peer.
- A client that dials over QUIC gets a transport error for another peer, not
  `DialError::WrongPeerId`; `crates/libp2p-client/src/resolve.rs` maps both to one state.

## Change Q-M: a test file exports no macro

`tests/smoke.rs` of the release marks a helper macro with `#[macro_export]`. The census
(`just census`) searches the source text, test files included, and has no reviewed row for a macro
of a vendored package, so it refuses this one. A `use` of the macro replaces the attribute. No
product code changes.

## Tests

`crates/node/tests/quic_patch.rs` drives every change of behaviour on real handshakes over loopback, with
a test of each default beside it; its module `retry_socket` puts a socket that refuses on command
under the listener. Q-M has no test: `just census` fails without it.

| Rule | Test that fails without the change |
| --- | --- |
| Q-C | `the_bbr_setting_is_the_controller_of_the_connection` |
| Q-R | `with_retry_a_source_that_never_echoes_the_token_gets_a_retry_and_no_accept`, `with_retry_a_client_that_echoes_the_token_connects` |
| Q-R, the bound | `a_queue_of_unvalidated_sources_is_answered_in_bounded_polls`, `a_listener_that_stopped_at_its_bound_goes_on_with_no_new_attempt` |
| Q-R, a refused packet | `a_retry_that_the_socket_refuses_is_sent_when_there_is_room`, `a_full_queue_drops_its_oldest_retry`, `a_version_negotiation_answer_never_waits` |
| Q-R, beside a connection | `waiting_retries_leave_one_before_each_datagram_of_a_connection`, `a_waiting_retry_that_fails_is_dropped_and_the_connection_goes_on`, `a_stream_arrives_whole_while_retries_wait_and_every_second_send_is_refused`, `a_datagram_behind_a_refused_retry_stays_with_its_connection` |
| Q-R, the turn of the listener | `the_listener_sends_twenty_waiting_retries_in_one_poll_and_goes_on_by_itself`, `a_socket_that_says_writable_and_refuses_does_not_hold_the_listener`, `a_queue_longer_than_one_poll_leaves_a_turn_to_the_waiting_retries` |
| Q-R, the setting off | `without_the_setting_a_listener_sends_no_retry` |
| Q-G | `the_kernel_merges_no_packets_for_a_listener` |
| Q-I | `an_attempt_beyond_max_incoming_never_reaches_accept` |
| Q-P | `a_dial_that_expects_another_peer_fails_in_the_handshake_and_shows_no_identity`, `the_expected_peer_belongs_to_its_own_dial_only`, `a_swarm_that_dials_a_peer_stops_at_another_one_before_the_handshake_ends` |
| Q-P, the certificate and the settings of a named dial | `a_dial_that_expects_the_peer_that_answers_connects_under_its_own_identity`, `a_dial_that_names_its_peer_keeps_the_settings_of_the_transport` |
| Q-P, no key kept | `a_built_transport_keeps_no_identity_key` |
| Q-C, Q-R, Q-I, the defaults | `every_setting_starts_as_the_release_has_it` |

The `cfg(test)` tests and `tests/` of the release do not run here: a patched dependency is no
workspace member.

## Upstream status and removal condition

No pull request has been sent upstream. The development version 0.15.0 of `libp2p-quic` turns the
client token store off (pull request 6899 of `libp2p/rust-libp2p`), and pull request 6756, which adds
a rate-limited Retry, was open on 2026-12-27. Neither has the other changes.

Remove this folder, its row of `VENDORED_PACKAGES`, its rows of `deny.toml` and
`vendor/released.json`, both `[patch.crates-io]` entries and its entries of `REUSE.toml`,
`about.toml` and `.forgejo/gate-paths.txt` when a release meets all of these:

- the congestion controller and `max_incoming` are settings;
- unvalidated sources can get a Retry, with a bound on the work of one poll;
- a Retry that the socket refuses is sent when there is room;
- a listener can leave `UDP_GRO` off;
- a dial that names its peer checks it in the handshake;
- the transport keeps no identity key after it is built;
- `crates/node/tests/quic_patch.rs` passes with nothing but renamed settings.
