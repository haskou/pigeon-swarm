<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm patch of `libp2p-quic` 0.14.0

`vendor/libp2p-quic` is the crates.io release `libp2p-quic` 0.14.0 with five changes of behaviour:
four settings of `Config` that are off by default, and a check of the peer that a dial names. A
helper macro of one test file changes too (Q-M). The root manifest
and `fuzz/Cargo.toml` point `[patch.crates-io]` at this folder, so the node and the client use this
copy and no other. The patch reads no environment variable.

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
  `pigeon: Q-C|Q-R|Q-I|Q-G|Q-P|Q-M, <reason>`; `PIGEON-PATCH.md` and `SHA256SUMS` are the added files.

## Every changed place

| Rule | File | Place |
| --- | --- | --- |
| Q-C | `src/config.rs` | the type `CongestionController`, the field `Config::congestion_controller`, its default in `Config::new`, and the factory set on the transport config in `From<Config> for QuinnConfig` |
| Q-C | `src/lib.rs` | the export of `CongestionController` |
| Q-R | `src/config.rs` | the field `Config::retry_unvalidated_sources` and its default |
| Q-R | `src/transport.rs` | `MAX_RETRIES_PER_POLL`; the flag from `GenTransport::new` through `listen_on` to `Listener::new`; the Retry and its bound in `Listener::poll_next`, before `incoming.accept()` |
| Q-I | `src/config.rs` | the field `Config::max_incoming`, its default, and the call on the server config |
| Q-G | `src/config.rs` | the field `Config::grease_quic_bit`, its default, and the call on the endpoint config |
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

Known limit: with the setting on, a client pays one more round trip. The defect that some connects
fail with a Retry (ADR 0009 section 2.5, row c) is open, so nothing in Pigeon turns the setting on.

## Change Q-I: the cap of waiting attempts is a setting

`max_incoming` is the setting of `quinn` with the same name: how many attempts of one listener wait
for `accept()`. `quinn-proto` 0.11.19 drops an Initial above it with no answer, so the source sees a
timeout and no refusal. Attempts that will get a Retry count until the listener is polled.

## Change Q-G: the greasing of the fixed bit is a setting

`grease_quic_bit` is the setting of `quinn` with the same name. An endpoint that allows greasing
gets packets whose fixed bit is cleared, which a packet filter that recognises QUIC by that bit
does not match.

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
  swarm compares the ids afterwards. Pigeon has no relay and no hole punching today, and work that
  adds them has to close this. The TCP upgrade of `libp2p-tls` also passes no expected peer.
- A client that dials over QUIC gets a transport error for another peer, not
  `DialError::WrongPeerId`; `crates/libp2p-client/src/resolve.rs` maps both to one state.

## Change Q-M: a test file exports no macro

`tests/smoke.rs` of the release marks a helper macro with `#[macro_export]`. The census
(`just census`) searches the source text, test files included, and has no reviewed row for a macro
of a vendored package, so it refuses this one. A `use` of the macro replaces the attribute. No
product code changes.

## Tests

`crates/node/tests/quic_patch.rs` drives every change of behaviour on real handshakes over loopback, with
a test of each default beside it. Q-M has no test: `just census` fails without it.

| Rule | Test that fails without the change |
| --- | --- |
| Q-C | `the_bbr_setting_is_the_controller_of_the_connection` |
| Q-R | `with_retry_a_source_that_never_echoes_the_token_gets_a_retry_and_no_accept`, `with_retry_a_client_that_echoes_the_token_connects` |
| Q-R, the bound | `a_queue_of_unvalidated_sources_is_answered_in_bounded_polls`, `a_listener_that_stopped_at_its_bound_goes_on_with_no_new_attempt` |
| Q-I | `an_attempt_beyond_max_incoming_never_reaches_accept` |
| Q-G | `with_greasing_off_no_peer_clears_the_fixed_bit` |
| Q-P | `a_dial_that_expects_another_peer_fails_in_the_handshake_and_shows_no_identity`, `the_expected_peer_belongs_to_its_own_dial_only`, `a_swarm_that_dials_a_peer_stops_at_another_one_before_the_handshake_ends` |
| Q-P, the certificate and the settings of a named dial | `a_dial_that_expects_the_peer_that_answers_connects_under_its_own_identity`, `a_dial_that_names_its_peer_keeps_the_settings_of_the_transport` |
| Q-P, no key kept | `a_built_transport_keeps_no_identity_key` |
| Q-C, Q-R, Q-I, Q-G, the defaults | `every_setting_starts_as_the_release_has_it` |

The `cfg(test)` tests and `tests/` of the release do not run here: a patched dependency is no
workspace member.

## Upstream status and removal condition

No pull request has been sent upstream. The development version 0.15.0 of `libp2p-quic` turns the
client token store off (pull request 6899 of `libp2p/rust-libp2p`), and pull request 6756, which adds
a rate-limited Retry, was open on 2026-12-27. Neither has the other changes.

Remove this folder, its row of `VENDORED_PACKAGES`, its rows of `deny.toml` and
`vendor/released.json`, both `[patch.crates-io]` entries and its entries of `REUSE.toml`,
`about.toml` and `.forgejo/gate-paths.txt` when a release meets all of these:

- the congestion controller, `max_incoming` and `grease_quic_bit` are settings;
- unvalidated sources can get a Retry, with a bound on the work of one poll;
- a dial that names its peer checks it in the handshake;
- the transport keeps no identity key after it is built;
- `crates/node/tests/quic_patch.rs` passes with nothing but renamed settings.
