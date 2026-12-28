<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Log hygiene of the node

The node writes its log to stderr. `RUST_LOG` is the operator's knob, and an
operator who is debugging will set `RUST_LOG=trace`. This document records what
that setting can print, from the node's own code and from its dependencies, and
what the node does about it.

**Rule.** No `RUST_LOG` value may make the node print a blob, a mailbox id, a
proof, a challenge nonce or a key. Where a dependency can print such a value
(or a bearer token), the node holds that dependency at a lower level than
`RUST_LOG` asks for.

## Method

Read, in the pinned versions of the lockfile, every `trace!`, `debug!`, `info!`,
`warn!` and `error!` call (and every `log::` call) of the crates that the node
links: `libp2p` 0.57.1 and its sub-crates, `multistream-select`, `yamux`,
`futures-rustls`, `quinn`, `quinn-proto`, `quinn-udp`, `rustls`, `rusqlite` and
`libsqlite3-sys`. For each call, ask whether its arguments can be payload bytes,
key material, proofs or tokens, directly or through a `Debug` or `Display` impl.
Then confirm the worst findings by running the node at `RUST_LOG=trace`
(`crates/node/tests/integration/log_hygiene.rs`).

Sources: the registry checkouts of the crates above under
`/usr/local/cargo/registry/src/` inside `./dev`.

## Findings

Levels are those at which the call exists. "Capped" means the node holds the
target at its ceiling in `LOG_CAPS` (`crates/platform/src/log_caps.rs`; `WARN`, `DEBUG` or `ERROR`, see "What the node
does") whatever `RUST_LOG` says; "Dropped" means no record of it reaches the log
at all (see "The `log` bridge").

| Dependency | Call site | What it prints | Verdict |
| --- | --- | --- | --- |
| `yamux` 0.14.1 | `connection.rs`, `trace!("{}/{}: data frame for unknown stream ...: {:?}", ..., frame)` (and the same for window updates) | `Frame<T>` derives `Debug` and holds `body: Vec<u8>`: the whole frame body | **Leak.** `yamux` sits above TLS, so the body is the decrypted request: blob, proof, nonce. Dropped (see "The `log` bridge"). |
| `yamux` 0.14.1 | `frame/io.rs`, `connection/stream.rs` and the rest | Headers, stream ids, byte counts, states (`ReadState`/`WriteState` print only `buffer-len`) | Metadata only: its `debug!`, `warn!` and `error!` sites print ids, states and round-trip times. Dropped with the rest of `yamux`. |
| `quinn-proto` 0.11.19 | `connection/mod.rs`, `trace!("got frame {:?}", f)` for every frame except `CRYPTO`, `STREAM` and `DATAGRAM` (those are special-cased to print only a length) | `NEW_TOKEN` (address-validation token bytes), `NEW_CONNECTION_ID` (the stateless-reset token, in the clear), `PATH_CHALLENGE`/`PATH_RESPONSE` values, `CONNECTION_CLOSE` reasons | **Leak of bearer tokens.** A stateless-reset token lets anyone who sees it tear the connection down. Observed in a `RUST_LOG=trace` run (`reset_token: ResetToken([...])`). Capped at `DEBUG`. |
| `quinn-proto` 0.11.19 | `debug!`/`warn!` calls | Connection ids, remote addresses, packet and frame kinds, error text. No payload, no key | Safe at `DEBUG`. |
| `rustls` 0.23.46 | `trace!`/`debug!` calls (whole handshake messages, session tickets, certificate chains) | Would print tickets and handshake data | **Compiled out.** `rustls` has no `log` dependency in `Cargo.lock`: its `logging` feature is off, so its macros expand to nothing, and with the feature on it would log through `log`, not `tracing`. No cap. Re-audit if the feature is ever enabled (it would then be a `log` record; see "The `log` bridge"). |
| `libp2p-tls` 0.7.0 (`vendor/libp2p-tls`) / `futures-rustls` 0.26.0 | none (no `log` or `tracing` call in either). `libp2p-core` writes the line of a finished upgrade, `Upgraded inbound stream` with `upgrade=/tls/1.0.0` | Nothing | Safe. No cap. |
| `multistream-select` 0.14.0 | `protocol.rs` `trace!(message=?msg)`, `dialer_select.rs`, `listener_select.rs` | Protocol names (`Message` has no payload variant) | Safe. No cap. |
| `libp2p-identify` 0.48.0 | `protocol.rs` `trace!(?info, "Received")` | The peer's public key, listen addresses, observed address, protocol list, agent string | No secret. Addresses are network metadata that the node already logs at `INFO` (`listening`, `connected`). |
| `libp2p-identify` 0.48.0 | `handler.rs`, `tracing::warn!("Dropping inbound stream because we are at capacity")` | A fixed text, no peer data; one line for every inbound identify stream over the 10 per connection (`MAX_CONCURRENT_STREAMS_PER_CONNECTION`) | **Flood.** The library drops the stream before the node is told, so the node cannot count it, and a peer that opens identify streams in a loop would write one `WARN` line each at `RUST_LOG=info`. Capped at `ERROR` (see "What the node does"). |
| `libp2p-request-response` 0.30.0 | `handler.rs`, `tracing::warn!("Dropping inbound stream because we are at capacity")` | A fixed text, no peer data; one line for every inbound stream a peer opens over `--max-streams-per-connection` | **Flood.** The library drops the stream before the node is told, so the node cannot count it, and a peer that opens streams in a loop would write one `WARN` line each at `RUST_LOG=info`. Capped at `ERROR` (see "What the node does"). |
| `libp2p-request-response` 0.30.0 | `debug!`/`trace!` and the other `warn!` calls | Request ids and errors, never a request | No secret. Hidden above `ERROR` by the cap of the row above. |
| `libp2p-relay` 0.22.0 (`vendor/libp2p-relay`) | `behaviour/handler.rs` and `priv_client/handler.rs`, `tracing::warn!("Dropping inbound stream because we are at capacity")` | A fixed text, no peer data; one line for every inbound relay stream over the 10 per connection (`MAX_CONCURRENT_STREAMS_PER_CONNECTION`) | **Flood.** The library drops the stream before the node is told, so the node cannot count it, and a peer that opens relay streams in a loop would write one `WARN` line each at `RUST_LOG=info`. Capped at `ERROR` (see "What the node does"). |
| `libp2p-relay` 0.22.0 (`vendor/libp2p-relay`) | `debug!`/`trace!` and the other `warn!` calls | Peer ids, error values, fixed texts; never a relayed byte | No secret. Hidden above `ERROR` by the cap of the row above. |
| `libp2p-dcutr` 0.15.0 | `handler/relayed.rs`, `tracing::warn!("New inbound connect stream while still upgrading previous one. ...")` and the same for an outbound one | A fixed text, no peer data; one line for each exchange that a peer opens beside a running one, so at most 2 for a relayed connection: the node ends it at the fourth exchange | **Flood**, one connection after the other. The node is not told. Capped at `ERROR` (see "What the node does"). |
| `libp2p-dcutr` 0.15.0 | `debug!` calls | Peer ids, and the addresses that a peer names for a direct connection | No secret. Hidden above `ERROR` by the cap of the row above. |
| `libp2p-swarm`, `-core`, `-tcp`, `-quic`, `-ping`, `-yamux` | `debug!`/`trace!` calls | Peer ids, multiaddrs, connection ids, error values, protocol names, round-trip times | Safe. No cap. |
| `quinn` 0.11.12 | `error!`, `debug!` | I/O errors | Safe. |
| `quinn-udp` 0.5.16 | `lib.rs`, `log_sendmsg_error`, `warn!("sendmsg error: {:?}, Transmit: ...")` for the first failed send of a socket, then at most once every 60 seconds | The destination and the source address of the send that failed | **Address of a dial at the default level.** A node name can resolve to an address that the host has no route to. Capped at `ERROR`. |
| `quinn-udp` 0.5.16 | the other `info!`, `warn!` and `debug!` calls | Socket-option failures, the error code of a failed send with no address, the kernel version | Safe. Hidden above `ERROR` by the cap of the row above. |
| `rusqlite` 0.42.0 / `libsqlite3-sys` 0.40.0 | none (no `log` or `tracing` calls: `Cargo.lock` lists no `log` or `tracing` dependency of either). The SQL trace and profile hooks exist only behind the `trace` feature, which the workspace does not enable, and the node installs no `sqlite3_config(SQLITE_CONFIG_LOG)` handler. The node enables the `hooks` feature for one authorizer (`crates/node/src/records/connection_lock.rs`), which returns a verdict and logs nothing | Nothing. A `rusqlite::Error` that reaches our code is the cause of `StoreError` (`store.rs`) or `RecordStoreError` (`records/error.rs`), and the error chain shows its `Display`: SQLite's own message (constraint and column names, never a bound value) | Safe. A new `rusqlite` feature or a log hook needs this table redone. |
| `pigeon-node` | Every `tracing::` call in `crates/node/src` | Peer ids, listen addresses, the `Display` of `StoreError`, `ProtoError`, dial and request failures, response error codes. Nothing logs a `Request`, a `Response` body, a blob, a proof or a nonce. `ProtoError` documents "never carries message content" | Safe. Guarded by the process test below. |
| `pigeon-proto`, `pigeon-crypto` (linked into the node) | `Debug` of `Request`/`Response` redacts payloads; `DeviceAuthKey` has no `Debug`/`Display` | Not applicable | Safe. |

`libsignal` and `signal_crypto`: both binaries hold them at `WARN` through
`LOG_CAPS` (libsignal logs account id hex and prekey ids at `info`; the node links
it through `pigeon-crypto`).

### The `log` bridge

`yamux` logs through the `log` crate, not `tracing`. `tracing_subscriber`'s
`.init()` installs a `log` to `tracing` bridge. The bridge keeps the record's
real target when it asks the filter (`tracing-log`, `dispatch_record`), so a
name-based cap such as `yamux=DEBUG` does match bridged records. Without a cap,
`RUST_LOG=trace` lets all of `yamux` through, including the frame body above.

The node does not need those records, so it installs its subscriber with
`tracing::subscriber::set_global_default`, which does not install the bridge:
`log` records go nowhere at any `RUST_LOG`. The cost is that `yamux`'s own
warnings are not shown; a failed connection is still reported by `libp2p-swarm`
through `tracing`.

Guidance for later: bringing the records back is fine if the bridge is installed
together with a `yamux` cap at `DEBUG` (its `debug!`, `warn!` and `error!`
sites print only ids, states and round-trip times), and the process test below
keeps its yamux assertion adapted to that cap.

## What the node does

`crates/node/src/logging.rs`:

- The subscriber has one `fmt` layer behind two filters that must both pass:
  the operator's `RUST_LOG` (an unset or unparsable value means `info`) and a
  `Targets` cap built from `LOG_CAPS`. The cap is a second filter, so no
  `RUST_LOG` value (`trace`, `quinn_proto=trace`) can raise it.
- `LOG_CAPS` (`pigeon_platform::log_caps`, one table for the node and the CLI):
  `libsignal` and `signal_crypto` at `WARN`, `quinn_proto` at `DEBUG`,
  `quinn_udp` at `ERROR`, `libp2p_request_response` at `ERROR`,
  `libp2p_identify` at `ERROR`, `libp2p_relay` at `ERROR` and `libp2p_dcutr`
  at `ERROR`. Each
  entry carries its reason and the call site found by the audit. A prefix covers the
  sub-modules (and, as a side effect, crates whose names start the same way,
  which only makes the cap stricter).
- `libp2p_request_response` is held at `ERROR` for a different reason than
  `quinn_proto`: not a secret, but a flood. The call site is `handler.rs`,
  `tracing::warn!("Dropping inbound stream because we are at capacity")`, which
  runs once for every inbound stream a peer opens over `--max-streams-per-connection`.
  The library drops the stream before the node is told, so the node cannot count
  or aggregate it, and one connection opening streams in a loop would write one
  `WARN` line per stream, at any `RUST_LOG`. The cap hides every other `WARN` of
  that crate too (it logs request ids and errors only, see the table above), which
  is the price of the ceiling.
- `libp2p_identify` is held at `ERROR` for the same reason. The call site is
  `handler.rs`, `tracing::warn!("Dropping inbound stream because we are at
  capacity")`, which runs once for every inbound identify stream a peer opens over
  the 10 the library accepts per connection (the node's stream limit `V` lets a
  peer open that many on top of the two request protocols, ADR 0021 section 2.14).
  The library drops the stream before the node is told, so the node cannot count
  it. The cap also hides the `trace` line of the peer's `Info` and the other
  `WARN` lines of that crate, the price of the ceiling.
- `libp2p_relay` is held at `ERROR` for the same reason. The call sites are
  `behaviour/handler.rs` (the relay) and `priv_client/handler.rs` (its client),
  `tracing::warn!("Dropping inbound stream because we are at capacity")`, which
  runs once for every inbound relay stream a peer opens over the 10 the library
  accepts per connection. The cap also hides the other `WARN` lines of that crate.
- `libp2p_dcutr` is held at `ERROR` for the same reason. The call site is
  `handler/relayed.rs`, `tracing::warn!("New inbound connect stream while still
  upgrading previous one. ...")`, which runs for each exchange that a peer opens
  beside a running one. The cap also hides the `DEBUG` lines with the addresses
  that a peer named.
- The node's own per-request lines that a peer could multiply are not logged one
  by one either: a request dropped for its connection's rate and a response that
  could not be sent because the requester went away are counted
  (`crates/node/src/node/drop_summary.rs`) and written as one `WARN` line per
  protocol every 60 seconds, with two counts and no peer id or address. The
  counting sender `pigeon_net::answer::CountingSender`, which
  `DropSummary::send_answer` holds, is the only caller of
  `request_response::Behaviour::send_response` in the node (any other call is a
  `clippy::disallowed_methods` error in `crates/node/clippy.toml`), so the
  failure of a send never reaches a caller that could log it. The lines
  that stay per request are at `DEBUG` only (`mailbox/1 request refused`, `inbound
  mailbox/1 request failed`, `inbound directory request failed`, `connection
  refused by the connection gate`), so a default or `RUST_LOG=info` node writes
  none of them.
- `main.rs` installs it with `set_global_default` (no `log` bridge).
- Output is plain text without colour codes.

## Tests

- `logging::tests` (unit): for every capped target, `RUST_LOG` values that ask
  for more than its ceiling (`trace`, `quinn_proto=trace`,
  `libp2p_request_response=trace`, `libp2p_identify=trace`) do not print the events
  above it; the events up to its ceiling still print (only `ERROR` for
  `libp2p_request_response` and `libp2p_identify`: their `WARN` line for a dropped
  stream is not printed at the default filter, a thousand times over, each pinned by
  its own test); other targets
  are untouched; an unparsable filter falls back to `info`. A test checks that
  the emitting helper covers exactly `LOG_CAPS`, so a new entry cannot go
  untested, and another that the filter applies every row of the table. The CLI has
  the same row test and a test that it caps the per-stream warning of the libp2p
  crates (`crates/cli/src/logging.rs`); the table itself is tested in
  `crates/platform/src/log_caps.rs`.
- `crates/node/tests/integration/log_hygiene.rs` (process): runs the real `pigeon-node`
  binary at `RUST_LOG=trace`, registers a mailbox, writes a planted blob marker
  and reads it back with a signed `Get`, once over TCP (TLS + `yamux`) and
  once over QUIC (`quinn`). It then searches the node's whole output
  for the blob, the mailbox id, both proofs and both nonces in hex (both cases),
  decimal lists, `\x` escapes and, for printable values, as text, matching only
  the first 12 bytes so a truncated print is caught. It also fails if
  `quinn_proto` produced a `TRACE` line or if any `yamux` record got through,
  and it requires the `TRACE` line of `libp2p_core` for a finished
  `/tls/1.0.0` upgrade (TCP only: QUIC runs its handshake inside `quinn`) and one for a
  `/udp/` QUIC connection (everything `quinn_proto` traces is capped, so the
  connection span is the QUIC-only evidence). Controls: the detector has its own test that it finds every rendering;
  the test asserts the run did produce `TRACE` lines, so it cannot pass on an
  empty log; with the cap removed it fails on `quinn_proto` lines carrying the
  stateless-reset tokens, and with the `log` bridge installed and no `yamux` cap it fails on
  `yamux::` lines (both checked).

The private signing key is not among the planted values: the node never receives
it, and `DeviceAuthKey` offers no way to read it. The proofs and the public data
that the node does receive are.

## Maintenance

- A new dependency that does network or storage I/O gets the same pass before
  it is merged: read its log calls, add a row, cap it if it can print a value.
- Do not enable the `rusqlite` `trace` feature, or add a log handler to SQLite,
  without redoing the `rusqlite` row.
- A new cap is a row of `LOG_CAPS` (`crates/platform/src/log_caps.rs`) with its
  reason: the node and the CLI both read that table, so neither needs a change.
