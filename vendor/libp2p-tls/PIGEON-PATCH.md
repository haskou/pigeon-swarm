<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm patch of `libp2p-tls` 0.7.0

`vendor/libp2p-tls` is the crates.io release `libp2p-tls` 0.7.0 with three changes, each made in
`make_client_config` and in `make_server_config` (`src/lib.rs`). The root manifest and
`fuzz/Cargo.toml` point `[patch.crates-io]` at this folder, so `libp2p` (TCP) and `libp2p-quic`
(QUIC) build their TLS configuration from this copy and no other.

The folder was read for security at commit `94289df713bbb81096d344caab0cc116b87f2791`: every
line that differs from the release, as text; nothing was run in that reading. Its content then had the git
tree hash `13707a19720b61275998f2061dd800512284f9d4` (`git rev-parse <commit>:vendor/libp2p-tls`
prints it). Changed after that reading: this file, and `SHA256SUMS`, which was added and holds the
sha256 of every other file as it is now. `tools/guards/metadata_check.py` holds the reviewed sha256 of
`SHA256SUMS`; a changed file fails `just guards-scan`.

## Pristine source

- Pristine file: `libp2p-tls-0.7.0.crate` from crates.io, unpacked byte for byte before any change.
- Its sha256 is `01dc85ad2bbc3506502f430a00dd913ec87f31e1894291cb9b923168babb6485`, the checksum
  that `Cargo.lock` recorded for `libp2p-tls 0.7.0` before this patch.
- Licence: `MIT` (Parity Technologies, Protocol Labs), recorded for the whole folder in
  `REUSE.toml`. The release ships no licence file; its text is the header of each source file, and
  the patched file keeps it.
- To read only the changed lines, unpack the `.crate` beside this folder and run
  `diff -ru libp2p-tls-0.7.0 vendor/libp2p-tls`. Each change carries a comment
  `pigeon: G|K|R, <reason>`; `PIGEON-PATCH.md` and `SHA256SUMS` are the added files.

## Change G: one key exchange group

`provider.kx_groups` holds `X25519MLKEM768` alone. The release takes the default list of
`rustls` 0.23.46: `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1`. With that list a peer that
offers no hybrid group gets a classical handshake, whose recorded traffic a quantum computer opens
later (ADR 0012 sections 2.1 and 7). With this change such a handshake fails on both sides, and
there is no retry on another group or another secure channel.

## Change K: no key log

The line `crypto.key_log = Arc::new(rustls::KeyLogFile::new())` is gone, so the `rustls` default
stays, which logs nothing. The release writes the session secrets of every handshake to the file
that `SSLKEYLOGFILE` names. The binaries still refuse to start when that variable is set
(`crates/platform/src/key_log.rs`); this change covers a process that forgets the refusal.

## Change R: no session resumption

The server sends no ticket (`send_tls13_tickets = 0`; `max_tls13_tickets`, what a client may ask
for, is 0 by default) and the client keeps none (`Resumption::disabled()`). With the defaults of
`rustls` 0.23.46 the server stores the whole certificate of the client for each ticket, 2 tickets
for each handshake and 256 in all, and the client stores up to 8 tickets, each with a copy of the
server certificate. The peer chooses that certificate and `rustls` admits 64 KiB of it, so any
stranger could keep 16 MiB in a node after its connections closed, outside every memory bound of
ADR 0021 section 2.14. Nothing uses resumption: a client connection is a new swarm with a new key
(ADR 0018 section 4.3), and early data is off.

## What the patch leaves alone

- The signatures of both functions, the three cipher suites (`quinn` needs `AES-128-GCM`), TLS 1.3
  as the only version, the ALPN `libp2p`, the mandatory client certificate, `verifier.rs`,
  `certificate.rs`, `upgrade.rs` and `Cargo.toml`.
- No parameter, Cargo feature or environment variable brings another group, the key log or the
  tickets back.

## Tests

- `crates/node/tests/integration/transport_group.rs`: the exact group list of both functions, that
  neither keeps a session, and the group negotiated on a TCP connection with the swarm of the node
  as listener and as dialer.
- `crates/libp2p-client/tests/it/transport_group.rs`: the group that the client negotiates.
- The `cfg(test)` tests and `tests/smoke.rs` of the release do not run here: a patched dependency
  is no workspace member. The one unit test of `src/lib.rs` still holds with the three changes.
- `VENDORED_PACKAGES` in `tools/guards/metadata_check.py` pins the sha256 of `SHA256SUMS`, which pins
  every other file of this folder, so an edit that no review saw fails `just guards-scan`.

## Upstream status and removal condition

Upstream merged an option `require_post_quantum` on 2026-12-09 (pull request 6854 of
`libp2p/rust-libp2p`), not in a release yet. It does not replace this copy: it is off by default
and set per transport, its `Config` keeps a clone of the identity key pair (against ADR 0031
section 5.5), and it still installs the key log. No pull request has been sent upstream.

Remove this folder, its row of `VENDORED_PACKAGES`, its rows of `deny.toml` and
`vendor/released.json`, both `[patch.crates-io]` entries, its entries of `REUSE.toml` and
`.forgejo/gate-paths.txt`, and the no-`source` check of `crates/platform/src/key_log.rs` when a
release meets all of these:

- one setting per transport makes it hybrid-only;
- it keeps no key pair after the transport is built;
- it installs no key log, or every shipped process refuses `SSLKEYLOGFILE`;
- it keeps no tickets, or lets the caller turn them off on both sides;
- no other change of this folder is needed by then.
