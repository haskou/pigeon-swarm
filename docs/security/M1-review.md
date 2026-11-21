<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# M1 security review

This page holds the security review of milestone M1. Today it holds five parts: the classification of the limit cards
planned for M2 against the surfaces M1 ships, the [review of slice M1.1](#slice-m11-g0-review-before-its-demo), the
[review of slice M1.2](#slice-m12-review-before-its-demo), with the limit findings that slice closed, the
[review of slice M1.3](#slice-m13-review-before-its-demo) and the
[review of slice M1.4](#slice-m14-review-before-its-demo). Each later slice adds its own short review here. The final M1
review extends this page with the review of seed derivation, the password and factor combination, the `DeviceList`
merge and every custom construction of M1.

## Classification of M2 limit cards on the surfaces M1 ships

The decision rows dated 2026-11-03 in [spec section 1](../architecture/v1-design.md#1-decisions) ("M2 limit cards moved
to M1", "Mailbox byte share, QUIC off in M1 and the Windows relay", "Restored profile, gate rows and limit
classification") and the 2026-11-01 surface rule ask for this: a limit stays open on M1 only if it is judged. Each card
below ends in exactly one outcome.

- **Outcome 1, moved to M1.** The finding is fixed inside M1, in the slice named.
- **Outcome 2, residual.** The row in an ADR, the user's sign-off on that row and the test that pins the bound land on a
  host card in M1. A later card closes the finding, and the gate of its milestone depends on that card.
- **Outcome 3, no action.** The card has no M1 surface, or the finding is LOW and no app user can reach it. A LOW also
  has a row on the M5 hardening list. A reopen condition says what brings the card back; the final M1 review rechecks
  every condition on the final tree, and a condition that fired makes the card unjudged, which blocks that review. A
  user-reachable defect, a known escape or a finding of MEDIUM or above cannot take this outcome.

Cards are named by their title on the studio board, shortened where the title ends in a parenthesis or names other
cards. This classification changes no custom construction, so no
construction checklist applies here; the byte share and the QUIC listener are reviewed on their own cards.

### The limits the exploits below use

These are the defaults in force on the tree this classification read. All of them are configurable and validated at
start-up.

| Limit | Value | Source |
|---|---|---|
| Established incoming connections, handshake slots | 512, 128 | `--max-incoming-connections`, `--max-pending-incoming`, `crates/node/src/config/definition/serving.rs` |
| Connections per peer, per source prefix | 4, 16 | `--max-connections-per-peer`, `--max-incoming-per-prefix`, same file |
| Source prefix | IPv4 /32, IPv6 /56 | `--ipv4-prefix-bits`, `--ipv6-prefix-bits`, same file |
| Requests per connection | 10 per second, burst 20 | `--requests-per-second`, `--request-burst`, same file |
| Arrivals these allow | 160 per second per prefix, 5 120 per second per node | The products of the limits above, [spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas) |
| Listen addresses | TCP on IPv4 | `address_arguments`, `crates/node/src/config/definition/serving.rs`; `e2e/compose.yml`, `PIGEON_LISTEN` |
| Node quota | 1 GiB, 10 000 blobs per mailbox | `--max-total-bytes`, `--max-blobs-per-mailbox`, `crates/node/src/config/definition/serving.rs` |
| New mailboxes and new identities | Refused unless the owner opts in; the owner then must set the limit | `--allow-new-mailboxes` with `--max-mailboxes`, `crates/node/src/config/definition/policy.rs`; `--allow-new-identities` with `--max-identities`, `crates/node/src/config/identity_admission.rs` |
| Largest blob, largest directory message | 256 KiB, 64 KiB | `MAX_BLOB_BYTES`, `crates/proto/src/limits.rs`; `MAX_DIRECTORY_MESSAGE_BYTES`, `crates/proto/src/directory/limits.rs` |
| Handshake time limit | 10 s, not in node configuration | `DEFAULT_CONNECTION_TIMEOUT`, libp2p 0.57.1 `src/builder/phase/swarm.rs`; `crates/node/src/node/swarm.rs` keeps it |
| Inbound streams per connection | 100 per protocol | `max_concurrent_streams` default, libp2p-request-response 0.30.0 `src/lib.rs`; `crates/node/src/node/swarm.rs` keeps it |

Costs are given as counts of operations, or in time where a measurement exists in the repository
([ADR 0021 section 2.14](../adr/0021-mailbox-write-permission.md#214-cost-per-write-on-the-node)).

### Summary

| Label | Card title on the board | Severity on the M1 surface | Outcome |
|---|---|---|---|
| L01 | Node: limit inbound mailbox streams per connection; aggregate dropped-request logs | HIGH | 1, slice M1.3 |
| L02 | Node: in-flight byte budget and explicit stream cap for /pigeon/mailbox/1 (memory DoS) | HIGH | 1, slice M1.3 |
| L03 | Node: verify the Register signature outside the store mutex and rate-limit Register | MEDIUM | 1, slice M1.3 |
| L04 | Mailbox read-and-confirm (delete after delivery) replacing the client seen counter | HIGH | 1, slice M1.3 |
| L05 | Node: decouple and index the parked request-bucket store | MEDIUM | 1, slice M1.2; closed, [see slice M1.2](#l05-parked-buckets-closed) |
| L06 | Node: global limit on concurrent record signature verifications | HIGH | 1, slice M1.2; closed, [see slice M1.2](#l06-global-verification-limit-closed) |
| L07 | Directory handler: per-peer limit on concurrent publish verifications | MEDIUM | 1, slice M1.2; closed, [see slice M1.2](#l07-per-source-verification-share-closed) |
| L08 | Node: quota admit pre-flight with leases and the attachment retention setting | HIGH | 1, through the per-mailbox byte cap, slice M1.3 |
| L09 | Node: handshake-pool lockout and established-slot reserve for configured peers | MEDIUM | 2 |
| L10 | Node: ReserveIntro custodianship oracle and untariffed lookup | MEDIUM | 2 |
| L11 | Recovery fetches the DeviceList from its swarm and joins every answer before choosing a device id | MEDIUM | 2 |
| L12 | libp2p-quic: vendored BBR and Retry/Incoming patch, and an upstream PR prepared | HIGH | 2 |
| L13 | E1/Retry hardening on public and private QUIC ports | HIGH | 2 |
| L14 | Mailbox slots (ADR 0021 section 4 and open point O3; a residual row, not a card) | MEDIUM | 2 |
| L15 | Investigate QUIC Retry member-connect failures under a saturated egress queue | None | 3, no M1 surface |
| L16 | Recovery path for a malformed batch sequence record | None | 3, no M1 surface |
| L17 | Drop or wipe the per-session prekey stores after the first open | None once the condition holds | 3, no M1 surface, conditional |
| L18 | Report the prekey a re-initiation inside an established session consumes | None once the condition holds | 3, no M1 surface, conditional |
| L19 | Node: cap connections above the IPv6 /56 grouping (/48 and 6to4) | LOW | 3, LOW |
| L20 | Answer a replayed CONFLICT list without signature work | LOW | 3, LOW |
| L21 | Node account-key cache: configurable size or LRU, verification outside the connection lock | LOW | 3, LOW |
| L22 | Node: /1 negative tests lost with the v0 stub (two-node no-forward, QUIC dial, /1 unserved) | LOW | 3, LOW |

### Outcome 1: moved to M1

**L01, stream cap, HIGH, slice M1.3.** No stream cap is set, so the library default of 100 applies to each connection,
and a request is read and decoded before the rate check. An attacker with 32 addresses holds all 512 connections
(512 / 16) and opens 100 `Put` streams on each, sending up to 256 KiB per stream:
512 x 100 x 256 KiB = 12.5 GiB of request bytes in memory on `/pigeon/mailbox/1` alone, while the rate limit only
decides what is served. The dropped-request line can also be flooded into the log.

**L02, in-flight byte budget, HIGH, slice M1.3.** The stream cap of L01 bounds streams, not memory. At the value already
decided, 16 streams per protocol, the same attacker still holds 512 x 16 x 256 KiB = 2 GiB of `Put` bytes in flight.
Nothing acquires a byte budget before the read, so a node with less memory than that is killed.

**L03, Register outside the lock, MEDIUM, slice M1.3; shipped.** *The finding.* `service.handle` ran inline on the
swarm loop (`crates/node/src/node/mailbox_v1_events.rs`), the `Register` signature was checked under the store lock, and
`Register` had no rate limit of its own. A flood of bad-signature `Register` requests at 5 120 per second cost
5 120 x 89 us (`t_xv`, measured in ADR 0021 section 2.14) = 0.46 seconds of every second on the one loop and under the
store lock, so every `Put` and `Get` of the node waited behind it.

*What shipped* ([spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas), decision row "Mailbox request
jobs and the `Register` rate"; [spec section 4.5.3](../architecture/v1-design.md#453-registration)):

- **The signature comes before the store lock.** After the size, the protobuf form and both keys, the node checks the
  signature on a blocking thread, before it takes the store mutex and before it reads the version floor
  (`verify_before_lock`, `crates/node/src/registry.rs`). A bad signature takes no lock, reads no floor and opens no
  transaction. A refusal at the floor, a tombstone, a repeat, closed admission or the quota adds one primary-key read
  under the mutex (the quota also reads the kept count, no scan) and opens no write transaction; only an accepted
  insert or replace writes.
- **A limiter per source prefix, before the job slot.** On the swarm loop, before anything else is spent, each
  `Register` is checked against a token bucket of its source prefix: a burst of 64 (one linking device registers one
  mailbox in each of at most 64 networks) and then 60 an hour, validated ranges 1 to 1 024 and 1 to 3 600
  (`--register-burst-per-prefix`, `--registers-per-hour-per-prefix`; `crates/node/src/registration/rate.rs`). Every
  admitted `Register` is charged, a forged one included, because the node cannot know the signature is bad without
  paying for it. The key is the source prefix, never the peer id; no configured peer is exempt, and the connections the
  node dialed share one key. A `Register` over the rate is dropped unanswered: it costs its decode and one in-memory
  lookup on the loop, and takes no slot, no thread and no signature check. The per-peer bound is the existing request
  bucket of each connection, 10 a second after a burst of 20.
- **Job classes off the loop.** The mailbox handlers run as jobs in three classes with bounds of their own:
  `Register` 16, writes 32 and reads 32 by default (ranges 1 to 256, 1 to 512 and 1 to 512), 593 blocking threads at
  the defaults with the directory jobs. A slot is taken on the loop before the task starts; a request that finds its
  class full is dropped unanswered and counted in one log line a minute (`crates/node/src/node/mailbox_jobs.rs`). A
  `Register` that finds its class full is still charged to its prefix.
- **The commits of one mailbox are bounded too:** at most 16 accepted `Register` commits at once and then 60 an hour
  per mailbox, whatever the prefixes they come from (`crates/node/src/registration/rate/mailbox_commits.rs`).

*Measured* (ADR 0021 section 2.14, "Register, contact `Put` and `Get` under load", rows and not gates: release build,
the `./dev` build container with 5 CPUs, `SQLite` rollback journal with `synchronous=FULL`, medians of 300 runs, three
runs). A bad signature costs 29.9 to 33.3 us, all of it outside the store mutex; a refusal at the floor 77.9 to 85.6 us;
an accepted `Register` 0.94 to 1.01 ms for a new mailbox and 0.90 to 1.00 ms for a replace, of which about 25 us is the
signature check outside the mutex and the rest the commit under it. The 89 us of the finding was measured on another
machine (6 CPUs), so the two figures are not comparable.

*What the flood costs now* (computed from the defaults and the measured rows, not measured on a node). The 5 120
requests a second of the finding, all bad-signature `Register`s, would cost about 5 120 x 33 us = 0.17 CPU-seconds a
second on the 16 `Register` threads, none of it on the loop or under the store mutex, so `Put` and `Get` do not wait
behind it. They cannot all be checked: one source prefix gets 64 signature checks and then one a minute, so the 32
prefixes that hold the 512 connections get 2 048 checks and then 32 a minute, and keeping 5 120 checks a second would
take about 80 new source prefixes every second (5 120 / 64), which is the prefix-scarcity class of
[threat model section 2.9](threat-model.md#29-denial-of-service-against-a-node-open-residuals).
`a_get_and_a_put_are_answered_while_every_register_slot_is_parked_on_a_real_thread`
(`crates/node/src/node/mailbox_jobs/tests.rs`), `a_bad_signature_is_refused_while_the_store_mutex_is_held` and
`a_refused_registration_opens_no_write_transaction` (`crates/node/src/store/sqlite/registry/tests.rs`) pin the order.

*What is left.* Accepted commits still share the one store mutex. A `Put` of 4 KiB that arrives while all 16
`Register` slots commit accepted replaces waits about 17 ms against about 1 ms on an idle store, and a `Get` 16 to 17
ms against 0.2 ms: contention is a count of commits ahead, not a wait bound. Only a valid record of a mailbox the node
holds, or of a new one on a node whose owner opened admission, commits; on a node with closed admission, the default,
an outsider holds no mailbox and forces no commit. With open admission the commits of the mailboxes an attacker holds
are a stated residual of spec section 4.5 ("Open admission, the commits of one mailbox"): at the defaults at most 17
commits a second sustained, about 3 percent of what the class serves, and a burst window of about 29 s, refilled in 16
minutes. The table of the limiter is bounded by `--max-parked-request-buckets` (65 536 by default); an attacker who
holds it at its cap makes every prefix without an entry wait up to a minute for its first `Register`, a residual the
user signed on 2026-11-11 (spec section 4.5, "Residual, `Register` prefix table at its cap").

**L04, read-and-confirm, HIGH and user-reachable, slice M1.3.** `NoConfirms` is wired in
`crates/node/src/mailbox_v1/wiring.rs`, so the node cannot delete a blob a client has received. Plain use is enough: a
mailbox only grows until it meets its 10 000 blobs or the node meets its 1 GiB, and then every `Put` answers
`QUOTA_EXCEEDED`.

**L05, parked buckets, MEDIUM and a known escape, slice M1.2.** The parked store holds 512 buckets in total and 16 per
prefix (`ParkingLimits`, `crates/node/src/node/request_policy.rs`). 33 prefixes hold 528, so the store evicts, and an
evicted prefix reconnects with a fresh burst of 20 past the bound the spec states. The spec text says the eviction
takes more prefixes than the incoming total; the real number is 33. Closed in slice M1.2: see
[L05, parked buckets: closed](#l05-parked-buckets-closed).

**L06, global verification limit, HIGH, slice M1.2.** The directory jobs are queued with no bound
(`crates/node/src/node/directory_jobs.rs`, whose module comment says so). Arrivals can reach 5 120 requests per second of
up to 64 KiB. A publish can need an ML-DSA-87 verification and can wait up to 5 s for the write lock, so when publishes
arrive faster than they finish the queue grows, with nothing to stop it before the node runs out of memory. Closed in slice M1.2: see
[L06, global verification limit: closed](#l06-global-verification-limit-closed).

**L07, per-peer verification limit, MEDIUM, slice M1.2.** Without a share per peer, one source prefix (16 connections,
burst 20 each, 320 requests at once) can take every permit of the limit of L06, and the publishes of everyone else wait
or are dropped. Fetches stay served, because they take no permit. Closed in slice M1.2: see
[L07, per-source verification share: closed](#l07-per-source-verification-share-closed).

**L08, per-mailbox bytes, HIGH and a known escape, slice M1.3, through "Node: per-mailbox byte cap so one writer cannot
fill a node".** 10 000 blobs of 256 KiB are about 2.4 GiB, which is more than the 1 GiB node total, so one write key
fills the node and every `Put` to every mailbox answers `QUOTA_EXCEEDED` until an operator wipes it. The byte cap takes
this whole finding in M1. The title card stays in slice M2.7 for what is left of it, the leased pre-flight and the
attachment retention. Neither has an M1 surface: the node forwards nothing to its peers (`crates/node/src/node.rs`), so
it has no replica count to reserve for, and `crates/node/src` has no attachment code. The final M1 review rechecks both
facts: no non-test `send_request` and no attachment code in `crates/node/src`. Gate M2 depends on the title card.

### Outcome 2: residual

The bound stated here is the one in force today; each host card pins its final form. Where no bound exists in numbers,
the host blocks and asks the user. Gate M2 means the "Gate M2" card, and "depends" is its dependency list on the board.

**L09, half-open connections, MEDIUM.**

- *Exploit:* 8 addresses each hold 16 handshakes (128 / 16) with connections that never finish, and renew them when they
  time out, about 13 new connections per second. New connections from every other source are refused as long as this
  goes on. 32 addresses that finish the handshake hold all 512 established slots in the same way, configured peers
  included, because no slot is reserved for them. A node with an IPv6 listener lets one /48 do either (L19).
- *Current bound* (signed by the user 2026-11-08; the text is the one of
  [spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas), "Residual, half-open and established
  connections", verbatim): "128 handshake slots, 16 per source prefix (IPv4 /32, IPv6 /56), a TCP slot held at most 10 s and a QUIC slot at most 5 s: 8 IPv4 addresses opening about 13 TCP connections a second, or about 26 spoofed QUIC Initials a second while a QUIC listener is on, refuse every new incoming connection on every transport; 32 IPv4 addresses with completed handshakes and one stream per connection per 60 s, no request needed, hold all 512 established slots, configured peers dialing in included; with an IPv6 listener, off by default, one /48, or one IPv4 address through 6to4, does either; open connections keep working, a client idle 60 s is refused at its next connect; limit numbers are the defaults, the time and request numbers are computed, not measured". The attack lasts as long as the attacker keeps paying for it. The numbers are
  pinned by `crates/node/tests/integration/half_open.rs`.
- *Why a residual:* a smaller share per prefix only changes how many addresses it takes, and addresses are cheap
  ([threat model section 2.9](threat-model.md#29-denial-of-service-against-a-node-open-residuals)).
- *Host:* "Node: limit inbound mailbox streams per connection; aggregate dropped-request logs", slice M1.3. The row also
  states the established case and the IPv6 case of L19.
- *Closing cards:* the title card of L09 (the handshake timeout in the validated configuration, a reserve of
  established slots for `--peer` nodes, a pending share) and the card of L19 (connections above the IPv6 `/56`), both
  slice M2.1, Gate M2. Gate M2 depends on each: yes. The benchmark card of the data plane only measures the handshake
  pool (ADR 0009 section 2.5, row d).

**L10, key custody, MEDIUM.**

- *Exploit:* the answer to `ReserveIntro` tells a custodian from any other node: a ticket or `DENIED`. A `DENIED` for a
  device the node does not hold is never charged to the limiter (`crates/node/src/intro/service/reserve.rs`), so an
  attacker with a list of accounts and device ids learns which ones this node does not hold at the request rate alone
  and pays only on a hit. Time no longer tells the answers apart: every refusal makes the same custodian lookup under
  the intro state lock as an accepted request, before the limiter is read (ADR 0021 section 2.14, "`ReserveIntro` equal
  work"), so the answer shape is the only signal.
- *Current bound* (signed by the user on 2026-11-11;
  [ADR 0021 section 4](../adr/0021-mailbox-write-permission.md#4-consequences), "Key custody"): a refusal is not charged
  to any bucket, so a prober learns custody at the request rate of the defaults: 10 a second after a burst of 20 per
  connection, 160 a second per source prefix and 5 120 a second per node. Each probe costs one custodian lookup,
  measured at 29.5 to 33.2 us in release (ADR 0021 section 2.14), so probes cost the node at most 5 120 x 33 us, about
  0.17 CPU-seconds a second, and nothing is stored for a refused one. A hit is charged: one prefix gets a burst of 20 and
  then 100 tickets an hour over all targets, and a burst of 5 and then 10 an hour per target. The `Register` limiter of
  L03 does not apply here: `ReserveIntro` runs in the read class and has its own limiter. Pinned by
  `a_prober_from_one_prefix_learns_custody_at_the_request_rate_and_nothing_else_is_charged`
  (`crates/node/tests/integration/intro_node.rs`): more than 20 refused `ReserveIntro` from one prefix are all
  `DENIED`, a custodian `ReserveIntro` from the same prefix still gets a ticket, and `FetchBundle` for the unserved
  device answers `NOT_FOUND`.
- *Why a residual:* the directory answers `NOT_FOUND` for a bundle the node does not hold
  (`crates/node/src/directory/service.rs`, `fetch_bundle`), so equalising `ReserveIntro` alone hides nothing: custody of
  a bundle is public anyway. Spec section 4.5.8 and spec section 4.9.11 now say the same thing: the pool state an
  answer does not reveal is the one-time prekey count and the requester's rate state, and whether the node holds a
  device's bundle is public through `FetchBundle`.
- *Host:* "Node: verify the Register signature outside the store mutex and rate-limit Register", slice M1.3, which
  carries the row, the user's sign-off and the pinning test.
- *Closing card:* the title card of L10, slice M2.6, Gate M2. Gate M2 depends on it: yes.

**L11, recovery from a stale node, MEDIUM.**

- *Exploit:* recovery asks one node (`crates/sdk/src/recovery/fetch.rs`) and takes the lowest free id of the one list it
  gets (`crates/sdk/src/recovery/activate.rs`). A stale or withholding node serves an older `DeviceList`. The recovering
  device signs a version above it that keeps every entry, so a key revoked by a later list stays listed as active in a
  list signed with the seed, and the chosen id may be one a later list has given to another key. A current node refuses
  that list, so the recovered device stays unknown there until it reaches one. A contact that reaches only the stale
  node seals to the revoked key with or without a recovery: that exposure is rated HIGH on the host card below, and this
  MEDIUM is what recovery adds to it.
- *Current bound:* the node cannot forge a list and can only withhold
  ([threat model section 2.8](threat-model.md#28-someone-who-can-write-to-the-nodes-own-disk)); a contact learns the
  tombstones of any verified list it receives; a current node answers `STALE`. There is no bound in time or in numbers,
  so the host blocks and asks the user if it finds none.
- *Why a residual:* the fix asks every node of the account's swarm, and M1 has no swarm. The node count, the quorum and
  the timeout are not in the spec yet.
- *Host:* "Stale contact list on the M1 send path: residual row, sign-off and pinning test", slice M1.3.
- *Closing card:* the title card of L11, slice M2.6, Gate M2. Gate M2 depends on it: yes.

**L12 and L13, QUIC flood if an owner turns QUIC on, HIGH.** These are one residual with two closing cards.

- *Exploit:* every Initial makes the node pay one ECDHE and one signature before anything of the node runs, and the
  source address can be spoofed, so no connection limit applies. Spoofed Initials at 10 000 per second cut a running
  transfer from 947 Mbit/s to between 267 and 815 Mbit/s, and 13 of 36 member connects timed out
  ([ADR 0009 section 1.2](../adr/0009-data-plane.md#12-results-s7-3-runs-unless-stated-docker-vm-with-4-vcpus-so-cpu-bound-numbers-are-lower-bounds),
  [ADR 0003 section 3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic)).
- *Today:* QUIC is off by default since the card "Node: no QUIC listener by default" (`address_arguments`, `crates/node/src/config/definition/serving.rs`,
  lists TCP only; `PIGEON_LISTEN` for the `dht` and the nodes in `e2e/compose.yml` is TCP only; `e2e/harness/run.sh`
  fails on a `quic-v1` `LISTEN` line).
- *Fix on the M1 surface:* "Node: no QUIC listener by default", slice M1.3, turns the surface off. No M1 flow uses QUIC.
- *Current bound for an owner who turns it on* (signed by the user 2026-11-08), verbatim: "QUIC listens only on an address its owner passes to --listen; with a QUIC listener on, every Initial costs the node one ECDHE and one signature before any limit, from any spoofed source, and the node caps neither their rate nor that cost: 10 000 spoofed Initials a second (about 12 MB/s) cut a running transfer from 947 to between 267 and 815 Mbit/s and timed out 13 of 36 member connects (ADR 0009 section 1.2, a Docker VM with 4 vCPUs); each Initial also takes one of the 128 shared handshake slots for up to 5 s, so about 26 spoofed Initials a second (about 31 KB/s) from 8 or more spoofed IPv4 addresses refuse every new incoming connection on TCP and QUIC while they last and up to 5 s after; to each spoofed source the node sends at most three times the bytes it received; open connections keep working, slower under the flood, and a client idle 60 s is refused at its next connect; limit numbers are the defaults, the 26 a second and the 5 s are computed and pinned by tests, the 10 000 a second numbers are measured"
- *Host:* "Node: no QUIC listener by default", slice M1.3.
- *Closing cards:* the title card of L12, slice M2.3, Gate M2, Gate M2 depends on it: yes. The title card of L13, slice
  M2.3, Gate M2, Gate M2 depends on it: yes; this card restores the default listener.

**L14, mailbox slots, MEDIUM.**

- *Exploit:* on a node that opted in, a registration takes one slot of `--max-mailboxes`, costs one fresh key, one
  signature check and one accepted commit, and is never released: `MailboxRegistry::remove` has no caller outside tests
  (`crates/node/src/registry.rs`). A 1 GiB node holds 1 024 slots at the floor of the byte share. The `Register` limiter
  of L03 lets one source prefix fill them in about 16 hours (a burst of 64, then 60 an hour); several prefixes fill
  them in proportion, and 16 prefixes fill them with their bursts alone (16 x 64 = 1 024), which costs the node about
  1 024 accepted commits of about 1 ms each under the store mutex (ADR 0021 section 2.14). A connection is no longer a
  figure of its own, because the limiter counts per prefix. Every new mailbox is then refused
  (`RegisterRefusal::QuotaExceeded`, `admit_new`, same file) until the owner acts. Mailboxes that exist keep working.
- *Current bound* ([ADR 0021 section 4](../adr/0021-mailbox-write-permission.md#4-consequences), "Mailbox slots"): the
  slots are the owner's `--max-mailboxes`, and a node with closed admission, the default, never adds a mailbox; the rate
  at which an open node gives them away is the `Register` limiter of each source prefix, above. Pinned by
  `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`) and
  `a_store_opens_at_one_mib_per_mailbox_and_is_refused_one_byte_below`
  (`crates/node/tests/integration/registration.rs`). The row is signed by the security lead under the user's delegation
  of 2026-11-12, so this outcome is complete.
- *Why a residual:* removing a registration is open point O3 of ADR 0021. A node cannot tell an abandoned mailbox from a
  quiet one, because a mailbox names no account and delivery mailboxes have no time-based expiry
  ([spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas)), so this needs a decision, not a limit.
- *Host:* "Node: per-mailbox byte cap so one writer cannot fill a node", slice M1.3.
- *Closing cards:* two cards of milestone M2: owner-issued single-use admission tokens with a per-source-prefix share of the
  slots (slice M2.1), and the reclaim of idle slots by the rule of O3 of ADR 0021, which needs a value from the user
  (slice M2.7). Gate M2 depends on both.

### Outcome 3: no action

#### No M1 surface

**L15, QUIC Retry connect failures.** With Retry on and a saturated egress queue, 6 of 36 member connects fail
([ADR 0009 section 2.5](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict), row c). M1
never answers with Retry: libp2p-quic 0.14.0 as released has no such path, and the root `Cargo.toml` has no `[patch]` of
it.

- *Reopens when:* the root `Cargo.toml` patches `libp2p-quic`, or any product code calls `Incoming::retry`, before Gate M1.
- *Card:* stays in slice M2.3. Gate M2 depends on it: yes.

**L16, malformed batch sequence record.** A stored record with a wrong format byte or length answers
`BatchSequenceMalformed` (`crates/store/src/batch_sequence.rs`) and would stop every batch to that node. Nothing in M1
reads or writes this record: `highest_sent` and `record_sent` have no caller outside `crates/store`. The refill that will
call them is in slice M2.8.

- *Reopens when:* `crates/sdk`, `crates/core`, `crates/cli` or `apps` calls either function outside tests before Gate M1.
- *Card:* stays in slice M2.8. Gate M2 depends on it: yes.

**L17 and L18, the account-only session path.** Both findings live only on this path, and M1 does not ship it. On it,
`Session::accept` copies every held prekey into each session for its lifetime, so a one-time prekey removed later stays
in the memory of earlier sessions (L17). A sender's re-initiation inside an established session spends a one-time prekey
that `Inbox::open` does not report, because it answers `spent_one_time_prekey: None`, so the sealed profile keeps a used
private key that a later thief of the disk and the password can use (L18). On the device-bound path neither happens:
`Session::decrypt` refuses a `PreKeySignalMessage`, the first message goes through `UnboundFirstMessage`, which reports
the prekey it really spent (`BoundFirstMessage::spent_one_time_prekey_id`, `crates/crypto/src/session/first_message.rs`,
pinned in `crates/crypto/src/session/guard_tests.rs`), and the inbox keeps no device-bound session in memory.

- *State today:* the condition is false. `Session::accept` is in `crates/crypto/src/session.rs`, `Inbox.sessions` is in
  `crates/core/src/inbox.rs`, and `crates/sdk/src/messenger.rs` calls `Inbox::open`. The outcome holds only after the
  check below passes. These findings are not graded here because M1 does not ship the path; if the check fails, the
  cards reopen and are graded then.
- *Reopens when:* at the M1.3 security review or at the final M1 review, "Switch send and receive to device-bound
  sessions and remove the account-only constructors" is not Done, or `Session::accept` or `Inbox.sessions` still
  exists, or a product caller keeps a `Session` made by `Session::accept_from_device` beyond one open (none exists
  today).
- *Cards:* both stay in slice M2.8. Gate M2 depends on each: yes.

#### LOW, with a row on the M5 hardening list

**L19, IPv6 above the /56.** One /48 holds 256 prefixes of 16 connections, 4 096 in all, which is more than the 512
established and the 128 handshake slots. A /48 is cheap, and a 6to4 address gives one to any holder of one IPv4 address,
because only the IPv4-mapped form is folded into its IPv4 address (`crates/node/src/connection_gate/source_prefix.rs`).
This needs a node that listens on IPv6. M1 does not: no default, no `e2e/compose.yml` entry and no guide text has an
`/ip6` address, and an owner would have to add one by hand. Even then the effect is the one of L09, which 8 or 32 IPv4
addresses reach, only cheaper, and L09 is the row (signed by the user 2026-11-08) that states it. No app user can reach it.

- *Reopens when:* the default listen, `e2e/compose.yml` or `docs/guide/node.md` gains an `/ip6` address before Gate M1, or
  the row of L09 does not state the IPv6 case.
- *Card:* stays in slice M2.1. Gate M2 depends on it: yes.

**L20, replayed CONFLICT list.** A list above the floor that the revival rule refuses is verified again each time it is
replayed: one `XEdDSA` and one ML-DSA-87 verification, up to 160 per second per prefix and 5 120 per second per node. This
adds no capability. An attacker with an account on the node pays the node the same by sending a list above the floor with
a valid `XEdDSA` signature and a bad ML-DSA-87 one
([spec section 4.9.5](../architecture/v1-design.md#495-order-of-checks), step 5), and a replay teaches
nothing the first copy did not. The limits of L06 and L07 bound both. No app user can reach it: the client sends only its
own lists.

- *Reopens when:* the cards of L06 or L07 are not Done at the final M1 review, or a `CONFLICT` list does not take a
  permit of their limit.
- *Card:* stays in slice M2.5. Gate M2 depends on it: yes.

**L21, account-key cache.** `KEY_CACHE_ENTRIES` is 4 096 and a full cache is emptied whole
(`crates/node/src/records/identity_doc/sqlite.rs`). An attacker cycles stale lists, which are public, over more accounts
than that, and each lookup then verifies the stored document again: one ML-DSA-87 verification per request, up to 5 120
per second per node. The limit of L06 does not bound this path, because a stale answer takes no permit, so the only bound
is the request rate. The precondition is more than 4 096 accounts on one node, which needs an owner who opted in with
`--max-identities` above 4 096; M1 has no replication or bridge that brings accounts in another way. No app user can
reach it.

- *Reopens when:* a default, `e2e/compose.yml` or `docs/guide/node.md` sets `--max-identities` above 4 096,
  `KEY_CACHE_ENTRIES` is lowered, or records can arrive by replication or a bridge before Gate M1.
- *Card:* stays in slice M2.5. Gate M2 depends on it: yes.

**L22, negative tests of `/pigeon/mailbox/1`.** The behaviours hold today and only their tests are missing. The node makes
no outbound request (`send_request` does not appear in `crates/node/src`), a node without the service drops the stream
(`crates/node/src/node/mailbox_v1_events.rs`), and the handler does not depend on the transport. The exploit is a later
regression nobody sees: a change that forwards a `Put` to a `--peer` gives a client's write replica treatment at the next
node. An app user cannot reach a test gap.

- *Reopens when:* `crates/node/src` gains a non-test `send_request` on `/pigeon/mailbox/1` before Gate M1, or QUIC comes
  back as a default listener in M1.
- *Card:* stays in slice M2.5. Gate M2 depends on it: yes.

## Slice M1.1 (G0): review before its demo

The demo of this slice is that the guards the first demo relies on run green. This review looks across the eight cards
of the slice, at the seams between them; it does not replace their card reviews. It read the tree at the commit that
closes the slice. No file under `crates/crypto/src` changed in the slice: the session record, the provenance byte and the
key adapter are as they were, and what changed is what holds them.

**Verdict.** No critical or high finding is open. The demo may run, on the condition below. One medium, two lows that are
escapes and one note are open; each names its fix.

**Condition of the demo.** Run `just guards` and `just ci-selftest` on a new target volume with the compiler cache off
(`DEV_VOL_TARGET=<new volume> DEV_SCCACHE=0`). The evidence of the slice mixes owner logs on reused volumes, and a source
edit with an old modification time leaves a stale green on a reused volume. `ci-selftest` belongs in the demo because the
compiler oracle of
[ADR 0004 section 10](../adr/0004-crate-graph.md#10-the-attacker-class-of-the-guards-and-the-residual-that-sits-outside-the-repository),
row 7, lives there and not in `just ci`.

### Custom constructions touched

| Construction | Touched how | Matches the spec |
|---|---|---|
| CB1 session record and provenance byte ([spec §3.11.4](../architecture/v1-design.md#3114-the-bound-reply-session-cb1), R1, R2) | What may write a row or build a record: refused writers, clippy entries, a test-only planting function. The layout and the import did not change | Yes. Finding S1 is about the residual that covers it, not the rules |
| Key parse rules ([spec section 3.13.7](../architecture/v1-design.md#3137-accountid-a1-and-canonical-identity-keys-a2-adr-0001-29)) | The holder of inferred conversions and macro literals moved from a syntax scan to the key-type lint. `keys/curve.rs` did not change | Yes |
| Restored profile ([ADR 0002 section 2.10, R7](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)) | A residual row and three tests. No new construction | The row is true for what it lists and incomplete: finding S1 |
| Guards: the flag scan and its compiler oracle, the key-type lint, the clippy entries and their reviewed sites | Guards, not cryptography | Yes, with findings S2 and S3 |

### Checklist: CB1 session record and provenance byte

- **DoS cost before rejection.** Local only. A record comes from the `SQLCipher` database, and the attacker classes here
  cannot write it without the database key. The prefix refusal compares 11 bytes before any SQL. An import and a commit
  each parse and re-encode the record once.
- **Bypass paths.** The five public writers refuse the `session.v1.` namespace before SQL, by value, so a hand-built name
  fails too (`a_hand_built_name_in_the_namespace_is_refused_by_every_writer`). `RecordWriter` is private to the crate. The
  name is compared byte for byte, the key column uses the default `BINARY` collation, and the table reads only the name
  derived from the address (`a_name_in_another_case_is_another_name_and_the_table_does_not_read_it`). Deletes stay open on
  purpose: no record means the next send starts from a verified bundle. The clippy entries do not follow a re-export:
  finding S2.
- **Revocation and expiry timing.** `delete_key_rows_in` exists, and its caller and the start-up sweep land in slice M1.3,
  so this item stays open until then. It is not on the surface of this demo. A restored profile undoes a deletion: finding
  S1.
- **Bootstrap and stale state.** A row with a missing or unknown byte, another address, or a cut or non-canonical record
  counts as no record, and the send starts a new state from a verified bundle (R2, R4). A failure to read is an error, not
  an empty answer.
- **Secrets in env, disk or logs.** The record has no `Debug`, `Display`, `Clone` or `Serialize`; compile-fail cases in
  `crates/crypto/tests/ui/fail/` prove each. The hand-written `ZeroizeOnDrop` marker is bound to the field
  type by `an_exported_record_wipes_its_bytes_on_drop`, which destructures the field.
  `the_refusal_names_neither_the_row_nor_the_value` holds the new error.
- **Canonical form.** Provenance (1), device id (1), name (129), then a libsignal record that must re-encode to the same
  bytes. The address field must equal the row's address. The compare of a commit is over the exact bytes, in constant time.

### Checklist: key parse rules

- **DoS cost before rejection.** The length and the type byte are checked before libsignal parses and before the
  canonical check.
- **Bypass paths.** Three holders: the syntax rules for names inside `pigeon-crypto`, the key-type lint for every member
  outside `src/keys`, and the keys digest inside `src/keys`, which walks every file there
  (`the_digest_covers_every_adapter_file_and_the_layout`). Moving a shape from the crypto tests to the key-type lint loses
  no coverage on a card: the selector runs the lint for every member source path.
- **Revocation and expiry timing.** Not applicable: a parse rule has no time.
- **Bootstrap and stale state.** A libsignal bump is held by the `currency` stage, and the lint judges types, not impls,
  so a conversion added by a bump is refused with no new row.
- **Secrets in env, disk or logs.** The errors of the parser carry no key bytes.
- **Canonical form.** Exactly 33 bytes, type `0x05`, read by libsignal, canonical point, and re-serialization equal to
  the input (`keys/curve.rs`).

### Checklist: the guards

Cost before rejection and revocation timing do not apply: these run on the gate, on repository files.

- **Bypass paths.** The flag scan reads a closed list of files, and its oracle does not run every position: finding S3. The key-type lint
  reports through the compiler's error path and not as a lint, so a lint cap does not silence it, and its `cargo-config`
  stage refuses a cargo configuration that is not the reviewed value. The clippy entries: finding S2.
- **Bootstrap and stale state.** The lint starts each run from a clean slate of the members. The tests of the guard tool
  and of the crates do not: hence the condition of the demo.
- **Secrets in env, disk or logs.** Reasons, digests and fixtures hold no secret.
- **Canonical form of every hashed input.** A reviewed site digests the text of its node and what its paths resolve to,
  and refuses a part of the node written elsewhere. A string row is length-prefixed, so two lists of texts cannot share a
  digest by where they are cut. The self-test pin is over the bytes of the file.

### Seams read with no new finding

- **Page splice and the byte.** The `SQLCipher` page authentication holds no version, so older pages of the same database
  can be spliced in, and a planted hot journal looks like the easy way to do it, because the journal mode is `DELETE`. This
  was reasoned and not probed. It stays low: a splice can only bring back a value that was committed, so it cannot raise a
  byte above what the row once held, and a spliced session page next to a current contact page is stopped by
  `active_device`.
- **The planting function and the entries.** Only `pigeon-sdk` has an allowed edge to the store, it does not re-export
  `sessions` today, and each call site is a reviewed row. The class left open is finding S2.
- **The lint-suppression rule and the key-type lint.** They hold different things and neither relies on the other. A lint
  cap is the row 7 case for clippy and does nothing to the key-type lint.
- **Pins.** The libsignal revision that the R7 cost and the conversion stubs cite is the one in `Cargo.lock`. The R7 cost
  is pinned by three tests on real libsignal, so a bump that changes it fails them.
- **The selector.** The store became an owner of a banned path in this slice, and the owner list has its row.
- **Limit classification.** The recovery residual (L11) is hosted in slice M1.3 and the recovery demo runs in slice M1.2,
  so that demo runs before the row is signed. It uses a throwaway seed and is not gate evidence, so this does not block
  it; the review of slice M1.2 states it.

### Findings

**S1, MEDIUM: a restored profile brings back a revoked key, and the signed row does not say so.**

- *What was read.* The store refusal proves that a `0x02` byte only comes from a commit. A restore is not a code route: it
  puts back committed rows that the revocation rule deleted, together with the older `DeviceList` of the contact, in the
  same file. `Profile::seal_for_device` then finds the key active in the held list, finds `0x02`, and sends with no fetch
  (rule R4). The start-up sweep sees only the restored revoked set, so it deletes nothing. The R7 row says that the harm
  "is the leak above, lost messages and old messages shown again", and this is not in that list. Reasoned from the code and
  the rules, not probed: the deletion of revoked rows has not landed yet.
- *Exploit.* Bob revokes a stolen device. Alice has learned it and has deleted its row. A local writer of her profile
  folder, or Alice herself with a backup, puts back an older copy. Her next send to Bob seals a copy for the revoked key,
  with no fetch that could teach her the revocation. The thief reads every counter above the ones the stolen device had
  already used.
- *Bound.* The node does not bound it. The copy goes to the mailbox of the revoked device, which only that device can
  rotate, and a revoked device keeps reading its own mailboxes
  ([spec §4.5.7](../architecture/v1-design.md#457-revocation-of-the-permission-blocking-own-device-revoke-the-rotation), residual 1, the F07
  window). The rotation after an own-device revoke protects the mailboxes of the remaining devices, not this one. The first
  verified list that reaches Alice ends it, and the `0x02` send path fetches none.
- *Why medium.* The harm is the F07 window that ADR 0021 accepts for a contact that has not learned a revocation; the
  restore reopens it for a contact that has. It needs the theft of the device and, in addition, a rollback, so it is
  strictly harder than the stale-contact exposure of the send path, which is rated high. The honest case, a user who
  restores a backup while a contact's device is stolen, is user-reachable, so it cannot wait on a hardening list.
- *Fix.* Correct the harm sentence of R7 and of the threat model, and add a test that pins the bound once the deletion of
  revoked rows has landed. A residual needs that no proportional
  fix exists, and one does, so this is decided (security first, 2026-11-03): the first send to each device after each profile
  open runs the R3 fetch whatever the byte says, and no answer keeps the message queued. The cost is one list fetch per device
  per run and a first send that waits while offline. The same fetch narrows the stale-contact exposure of the send path. This
  changes R4 (spec decision log). It belongs in slice M1.3, with the stale-contact residual row, and before Gate M1.

**S2, LOW and an escape: the clippy entries do not follow a re-export.**

- *What was read and run.* The entries on `from_stored_bytes`, `write_record`, the two `confirm_send_ready` and
  `plant_row_for_a_test` sit in the `clippy.toml` of the crates with an allowed edge to the owner. Clippy reads the file of
  the crate it lints, and it does not judge a `pub use`. `pigeon-client` and `pigeon-sdk-node` have none of these entries,
  `pigeon-cli` lacks two of them, and `pigeon-sdk` has no pin of its public surface. A probe in a small workspace on the
  pinned clippy showed all three facts: a middle crate with the entry and `pub use leaf::banned` is green; a top crate with
  no entry that calls `mid::banned()` is green; a top crate with an entry for `leaf::banned`, reached only through the
  middle crate, is refused.
- *Exploit.* A contributor who is refused in `pigeon-sdk` adds one `pub use` there and makes the call from `pigeon-client`.
  The graph guard, clippy and the suppression scan all pass, and a flipped byte imports as send-ready with no R3. No code
  does this today.
- *Fix.* Move the five entries to the shared ban list, `tools/guards/clippy-bans.toml`. A member then gets each entry for
  its resolved closure, so a re-export or a new edge needs no hand entry, and deleting an entry fails the rule. The shared
  list also gives each entry a permanent proof that it fires, where the controls of these entries so far ran once as
  mutations. The list needs a way to exempt the crate that owns an item. An escape cannot wait on a hardening list: this
  goes on a card in M1, before the send-path cards widen the public surface of the SDK.

**S3, LOW and an escape: a flag file named on the `ci` recipe reaches no oracle.**

- *What was read.* The holder of the flag rule draws three lines: constant text in a read file is a spelling and a finding,
  a flag in a file that a build file names is held by the compiler oracle, and only run-time assembly is row 6. Row 7 says
  the same of `RUSTFLAGS=@file`. The oracle runs each clippy row with the environment of whoever starts `ci-selftest`, and
  the live checks of the card-tier stage run through `tools/dev/ci-crate.sh`. A top-level export in `tools/dev/ci-stages.sh`
  is therefore seen, because that script is sourced there. The `ci` recipe line of the `justfile`, and the bodies of
  `ci_run_stages` and `ci_stage_invoke`, are run by no self-test with a real compiler.
- *Exploit.* A contributor prefixes the recipe line,
  `RUSTFLAGS=@tools/dev/x.args CI_STAGE_CMD=... bash tools/dev/ci-stages.sh`, and adds that file with `--cap-lints allow`.
  The scan finds no cap word in the line and does not read the file; the row comparison reads only the clippy recipes;
  `just ci-selftest` is another recipe, so the oracle stays green. Every stage of `just ci`, the gate included, then runs
  under the cap, and rustc accepts a flag file in this variable (probed on the flag rule's card). A banned call or a source
  `allow(unsafe_code)` that reached the tree goes unseen at the gate. Not probed end to end. The card tier is a separate
  path and still refuses them, which is why this stays low.
- *The unread scripts.* No stage sources or runs scripts by a glob or a directory walk, so a new script in a new folder
  needs an edit of a gate file to run. The scripts outside the read list today (`tools/guards/key-bans/rustdoc.sh`,
  `tools/refactor/public-api.sh`, `e2e/flows/*/run.sh`) are not stages whose lint result the gate relies on; a cap there
  hides nothing from the clippy rows. The hardening row about a new subdirectory stays low for this reason; its words "the
  oracle still fires" hold only for a variable exported by the caller.
- *Fix.* Close the positions the oracle does not run. The scan treats a `RUSTFLAGS`-family name followed by `@`, and
  `--config` followed by a path, in a read file as a finding, on the same positive form as the cap rule; or the clippy
  stage itself runs the planted oracle case. This goes on a card in M1 with its holder note first, not on the hardening
  list.

**S4, note: an ignored test names a dropped card.** `module_aliases_of_a_guarded_crate_are_reported` in
`crates/crypto/tests/it/source_rules.rs` is ignored as a known limit and says a later card turns it on, and that card was
dropped. The limit concerns the guarded imports, not the key parse rules, and clippy entries hold what those imports
reach. Resolved in slice M1.3: the test and its table `KNOWN_LIMIT_IMPORTS` were deleted with the signed removal list of
the test audit; the clippy entries still forbid every method those imports would reach.

## Slice M1.2: review before its demo

The demo of this slice is unlock, password change and recovery on Linux (flows F04, F05 and F08a). This review looks
across the cards of the slice at its end, at the seams between them and at what the slice end still owed; it does not
replace their card reviews. It read the tree at the commit that closes the slice and re-read four focus constructions
there: the second factor in the Linux Secret Service, the password change, the resume of an interrupted recovery with
its pending publication record, and the promotion of the key file. The other constructions were re-checked only where
two cards meet or where a card review left a condition for the slice end. This section records its verdict, the three
limit findings of the [classification](#summary) that the slice closed, and its findings.

**Verdict.** No critical or high finding is open. The demo may run, under the conditions below. The three limit
findings the slice was to close, L05, L06 (high) and L07, are closed. Of the three medium findings of the review,
finding M3 is closed, finding M1 has its text fixed and its construction moved to milestone M4, and finding M2 is open
and must close before Gate M1. None of them blocks the demo.

**Conditions of the demo.**

- A throwaway seed and password, in the Docker end-to-end image, never against the host keychain. No demo counts as
  gate evidence.
- The recovery residual L11 (recovery asks one node and takes the lowest free device id of the one list it gets, so a
  stale or withholding node can make it sign a list that keeps a key a later list revoked) is hosted in slice M1.3,
  and Gate M1 depends on the card that hosts it. The recovery demo of this slice therefore runs before that row is
  signed, as the [review of slice M1.1](#seams-read-with-no-new-finding) said this review would state. That is
  acceptable only because the demo uses a throwaway seed against a node of the end-to-end image and is not gate
  evidence: nothing a user holds depends on it.
- Two residual rows of [ADR 0008 section 3](../adr/0008-keystore-second-factor.md#3-consequences), the removal of a
  profile and a failed set-up of the second factor, were pending when this review was first written. The user signed
  the first and confirmed the second on 2026-11-07, and each row in the ADR equals its holder text word for word. A
  rendering defect of that change, the second row joined to the last line of the first, is fixed.

**Evidence.** The review itself ran no build and no test. It read the results below from the logs of the slice end,
which the producer ran and which name no commit, so the tree they ran on is the producer's statement. The full suite of
stages, with the web target, passed 13 of 13 stages: 6107 tests run and passed, 70 skipped, and the Secret Service stage
passed its 63 daemon tests with every ban on the bus and system-call crates firing (19 entries). The self-test of the
stages passed, and the test that reaches a Secret Service in another process namespace passed on the host. In that run
the pinning tests of the residual rows of ADR 0008 section 3 and of the amendment of ADR 0014 on the recovery resume
each passed. The review also read the first error of each of the 66 compile-fail expected outputs the slice changed: each is the intended refusal (a missing
trait, a private constructor or field, a test-only constructor outside the test build, a second use of a lock or an
attempt, a wrong role), and none fails for an unrelated reason.

### Custom constructions touched in slice M1.2

| Construction | Touched how | Matches the spec |
|---|---|---|
| Second factor (T1) in the Linux Secret Service (ADR 0008 section 2.3, spec §3.15.5 and §3.15.7) | New adapter: plain session, store mark, boot tag, item name, peer uid check, time bounds | Yes. The plain-session residual was signed on 2026-11-04 and the provider swap residual on 2026-11-05 |
| Durable list of T1 attempts, superseded names and their clean-up (spec §3.15.7, [spec section 3.3](../architecture/v1-design.md#33-local-key-protection)) | New file format and rules in platform and store | Yes; the profile removal residual was signed on 2026-11-07 |
| Key-protection tier choice and T1 set-up from the profile flow (ADR 0008 section 2.3, spec §3.15.7) | New dispatch and order: prepare, record, create, wrap | Yes; the failed set-up residual was confirmed on 2026-11-07 |
| T1 re-wrap of an existing root key (spec §3.3.5, §3.3.7 and §3.15.3) | New entry in crypto, hedged draw, known-answer vector against OpenSSL | Yes |
| Password change (spec sections 3.3 and 3.3.7, flow F05) | New SDK and CLI path over existing crypto entries | The construction matches. Its user-facing claim did not: finding M1 |
| Unlock under a held lock, dispatch by kind (spec §3.15.5, rule 4) | The lock is taken on every unlock; a variant without the lock exists only in tests | Yes |
| Key-file promotion and leftover temporary files | New promotion minted from the profile lock, with a directory sync; leftovers removed under the lock; bans on raw file mutators | Yes |
| Recovery resume and the pending publication record (spec sections 4.9.6 and 4.9.9, spec §3.8.9) | New `SQLCipher` record; resend of the kept bytes; structural parse split from the canonical gate | Yes. A resend answered `STALE` after a purge signs nothing; that residual was signed on 2026-11-04 and closes with the exits from the publication dead ends in slice M1.3 |
| One engine and one signer for every own `DeviceList` publication (spec section 3.2) | Linking, recovery, revoke and rotation publish through one path | Yes |
| Signature gate for record verification ([spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas)) | New gate in crypto, first in first out; each gated entry calls it right before its first signature | Yes |
| Node verification limit, directory job bound, per-prefix publish share, kept request buckets (spec section 4.5) | Network-input limits: L05, L06 and L07 below | Yes; every residual signed or standing by user decision |
| Sealed monotonic clock and clock bans in the SDK; randomness check at the start of the CLI (ADR 0013) | New sealed type, clippy entries, start-up check | Yes |

The checklist (cost before rejection, bypass paths, revocation and expiry timing, bootstrap and stale state, secrets in
the environment, on disk or in logs, canonical form) was walked on each focus construction. Its open items are finding M1 (revocation timing of the password
change) and the residuals named above: L11 and the `STALE` answer after a purge on the recovery resume, and the signed
rows of the second factor. Every other item holds on the final tree.

### L05, parked buckets: closed

**The finding.** The parked store held 512 buckets in total, so 33 source prefixes made it evict, and an evicted prefix
reconnected with a fresh burst of 20 past the bound `k x (burst + rate x t)` that the spec states
([L05 above](#outcome-1-moved-to-m1)).

**What closes it** ([spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas), "Reconnecting does not
bring back the burst"):

- The kept buckets have their own total, `--max-parked-request-buckets`: default 65536, not below
  `--max-incoming-connections`, at most 262144, validated at start-up. They are no longer tied to the incoming total.
- The store is indexed, so closing a connection never scans it. A bucket that is full again is removed and does not
  count towards the total.
- Dropping a bucket is no reset. Until a dropped bucket would have been full, and while the store is at its total, a
  prefix with no kept bucket opens with an empty bucket, which earns at the request rate. The bound
  `k x (burst + rate x t)` therefore holds at any total, and the 33-prefix escape is gone.
- A request on a connection the node never saw open is refused. A connection the node dials starts with a full bucket.

**Constructions.** This section changes no construction. The two-index store, the deadline a dropped bucket sets, the
order in which an opening connection takes a bucket, the refusal of an unknown connection and the validation of the
setting were each matched against spec section 4.5 on the card review of the change, read on the code.

**What is left: a signed residual** (user decision 2026-11-04; spec section 4.5, "Residual, kept request buckets"). An
attacker who holds the store at its total makes every source prefix that has no kept bucket start with an empty bucket,
with no burst. Signed text, verbatim:
"first request within 100 ms dropped unanswered, then full rate; prefixes with a parked bucket, open connections and --peer unaffected; once withheld, parking costs handshakes only, no requests; handshake rate a node takes is unmeasured in the repo".
At the defaults, 4097 distinct source prefixes are the first that make the store drop a bucket, and keeping the store
at its total takes 32768 handshakes a second; once it is full, holding it costs handshakes and prefixes, not requests.
Each kept bucket costs the node about 0.55 KiB of memory in the worst case (one bucket per prefix): about 35 MiB at the
default 65536 and about 140 MiB at the ceiling 262144. All of these numbers are computed from the defaults and the
standard library layouts, not measured on a node. A restart clears the kept buckets. The prefix-scarcity class stays
open ([threat model section 2.9](threat-model.md#29-denial-of-service-against-a-node-open-residuals), "IPv6 grouping").

**Result at the slice end.** The card review read the code and did not run it, under the rule of this slice; the slice
end ran it. The two tests that pin the change, `a_connection_started_empty_earns_at_the_configured_rate` and
`the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits` in `crates/node/src/request_limiter/tests.rs`,
passed. Of the 24 mutation controls written for the change, 23 were killed. The one that survived is equivalent, and its
reason is recorded on its run: the store purges stale buckets when a connection opens, before it checks its total and
takes a bucket, so the first slot it finds is already a stale one and is the one evicted either way. L05 stays closed.

### L06, global verification limit: closed

**The finding.** The directory jobs were queued with no bound, so publishes that arrive faster than they finish grow
the queue until the node runs out of memory ([L06 above](#outcome-1-moved-to-m1)). It was rated high.

**What closes it** ([spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas)):

- One signature gate per node: a limit on the verifications in flight and a wait queue of bounded length. A further
  request is refused before any signature work.
- A bound on the directory jobs of each class, publish and fetch, with the blocking threads sized to twice the jobs
  plus one. A publish over the job bound is dropped before any task starts, and a fetch is still served while the
  publish jobs are full.

**Tests and controls.** The pinning tests passed in the slice-end run, among them
`a_publish_job_over_the_bound_is_dropped_before_any_task_starts`, `a_fetch_is_served_while_publish_jobs_are_full`,
`a_device_list_above_the_floor_is_dropped_by_a_full_gate_and_the_floor_stays` and
`a_revocation_refused_at_a_full_queue_is_taken_on_retry`. The mutation controls ran against green baselines, after the
slice fixed the tests that had failed whatever the code did, so a kill marked vacuous before that fix is a real kill: 20 killed, one build
failure, and one patch that drifted from the final code (finding M2).

**What is left.** Two residuals of the spec row on the verification limit: a dropped revocation stays pending until it
is retried, and a publish can be dropped at the job bound while the queue still has room. They stood under the
delegated user rule of 2026-11-04, and the user decided on 2026-11-07 that they stand.

### L07, per-source verification share: closed

**The finding.** Without a share per source, one source prefix could take every permit of the limit of L06, and the
publishes of everyone else would wait or be dropped ([L07 above](#outcome-1-moved-to-m1)).

**What closes it** ([spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas)): a share of 2 publishes in
flight per source prefix, keyed by the prefix and never by the peer id, taken before the job slot and released with it.
The directory service takes only a request that has passed admission, so no path reaches it around the share.

**Tests and controls.** The pinning tests passed, among them `the_publish_over_the_share_is_refused_and_holds_nothing`,
`another_prefix_keeps_its_own_share` and `a_stale_publish_counts_against_its_own_prefix_and_no_other`. The mutation
controls ran against green baselines: 24 killed, one build failure, one covered by another control, and one patch that
drifted from the final code (finding M2).

**What is left.** Two residuals of the spec row on the publish share, signed by the user on 2026-11-06.

### Findings of the slice M1.2 review

**Finding M1, MEDIUM: a password change does not lock out someone who holds a copy of the key file and the old
password, and the user text said it did.**

- *What was read.* The doc comment of `Profile::change_password` and the `change-password` section of
  `docs/guide/cli.md` said that after a change the old password opens nothing. The spec makes the change a re-wrap only
  ([spec section 3.3](../architecture/v1-design.md#33-local-key-protection)), and the wrapped database key is carried
  over byte for byte. Both sentences were true of the key file on disk and false of any copy of it: a backup, a
  file-system snapshot, a synchronised folder, or a copy an attacker took.
- *Exploit.* A user's profile password leaks. An attacker who read the profile folder at any time before the change
  holds the old key file. The user changes the password and believes the attacker is locked out. The attacker opens the
  old key file with the old password, which gives the root key and the database key; neither changes, so they also open
  every later copy of the database the attacker obtains. On the T1 tier the attacker also needs the item in the user's
  login keyring, which the change keeps.
- *Why medium.* A user reaches it by following the documented advice, and it concerns keys. It is not high because it
  needs the old password, a copy of the key file and, for later data, a later copy of the database.
- *Fix and status.* The text is fixed: the doc comment, the user guide and
  [threat model section 2.2](threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database) now say that a copy
  of the key file taken before the change still opens with the old password, and opens later copies of the database.
  The construction that cuts such a holder off, a change that rotates the root key and rekeys the database, was already
  decided by the user on 2026-10-23 as the option for a suspected compromise, and it ships with the milestone M4 card
  that rotates the root key and the database key. Until then the gap of an old key-file copy is an open residual,
  stated in threat model section 2.2. Finding M1 does not block Gate M1.

**Finding M2, MEDIUM: mutation controls of the focus constructions that the cards deferred to the slice end have no
verdict.**

- *What was read.* Under the rule of this slice the card reviews deferred their mutation controls to the slice end. The
  slice-end campaign stopped when the free Docker disk ran out, and the user dropped it on 2026-11-07; mutation
  controls now run per card. The controls that ran neither at card review nor in the campaign are: five on the password
  change, whose killer is the end-to-end flow of an unlock with the factor, which the mutation tool cannot run; three on
  the key-file promotion, one of which promotes the staging database before the key file is created; 13 on the T1
  factor in the Linux Secret Service, which drifted from the final tree and were never regenerated; 21 on the tier
  choice; five on the profile removal; seven on the clean-up of leftover temporary files, which drifted; and one each
  on L06 and L07, which drifted after files were split. The tests these controls target exist and pass; what is missing
  is the proof that they fail when the branch they guard is removed.
- *Exploit.* None directly. The risk is a test that passes whatever the code does. For the promotion control it is the
  case of key loss: a change that promotes the staging database before the key file is written, and a power loss in
  between, leaves a database nothing can open.
- *Why medium.* It is a missing proof on key custody and on the T1 factor, not a known defect, and these constructions
  are in the security scope of the mutation rules.
- *Fix and status.* Open. One card before Gate M1 gives every listed control a verdict: killed by a named test,
  equivalent with its reason, or a survivor that gets a killing test on the same card. Drifted patches are regenerated
  against the current code, not dropped. The final M1 review rechecks it.

**Finding M3, MEDIUM, closed: the one-hour fuzz runs of the Secret Service reply path were never run.**

- *What was read.* The design of the fuzzing asked for one hour of fuzzing per target of the reply path (`zbus_message`
  and `secret_service_reply`) and a canary run that must fail, and their result was a condition of the merge of the
  slice. When the review was first written no log of these runs existed, and the results in `docs/security/fuzzing.md`
  read "not run yet". The short check of the fuzz targets had passed, but it builds the targets and runs the property
  tests; it is not the one-hour run.
- *Exploit.* None known. The parser reads bytes from the session bus, whose peer the adapter checks to be this user, so
  the attacker is a process of the same user or a broken provider. The worst plausible result is a panic or a hang of
  an unlock, or a reply misread as key loss.
- *Why medium.* The runs are the evidence the design chose for a network-input parser on the path of the T1 factor.
  `zbus` is safe Rust, which is why it is not high.
- *Fix and status.* Closed on 2026-11-07. Both one-hour runs ran from fresh output folders and passed with no artifact
  and no panic line: `zbus_message` 3601 s, 186 748 718 executions at 51 860 a second; `secret_service_reply` 3601 s,
  10 956 452 executions at 3042 a second ([fuzzing results](fuzzing.md#results)). The canary control was broken (one
  wide compare gave the fuzzer no hint per byte); it now matches its prefix one byte at a time and fails on every run,
  on fresh and kept output volumes alike, naming its artifact. There was no finding to triage.

### What blocks what in slice M1.2

| Item | Blocks the demo | Blocks the merge of the slice | Blocks Gate M1 |
|---|---|---|---|
| Recovery residual L11 | No: throwaway seed, not gate evidence | No | Yes, through the card in slice M1.3 that hosts it |
| The two residual rows of ADR 0008 section 3 | No | No: signed and confirmed on 2026-11-07 | No: in force |
| Finding M1, password change | No | No | No: text fixed, construction in milestone M4 |
| Finding M2, deferred mutation controls | No | No | Yes |
| Finding M3, one-hour fuzz runs | No | No: closed | No: closed |
| L05, L06, L07 | No: closed | No | No |

## Slice M1.3: review before its demo

The demo of this slice is to send and receive on device-bound sessions and to verify a fingerprint (flow F09). This
review looks across the cards of the slice at its end, at the seams between them; it does not replace their card
reviews. It re-read the focus constructions on the final tree (the `AccountId` that commits to the ML-DSA-87 identity
key and `pq_key_hash`, device-bound sessions on the CLI path, write grants inline, the intro fallback, contact card v2,
the account safety number, the identity change of a pinned contact with its send gate, and the end-to-end canary
oracle) and re-checked the other constructions only where two cards meet.

**Verdict.** No critical or high finding is open. The demo may run, under the conditions below. Two medium findings, one
low finding (F4) and six notes are open; F3 is closed and F5 is signed. None blocks the demo. Findings F1 and F2 should
be closed before Gate M1. Residual R-FCR (the first-call race repeat of the Secret Service adapter) was closed on
2026-11-19 by the loaded FR-L2 run, which reproduced the race and saw the repeat heal it (table below).

**Conditions of the demo.**

- A throwaway seed and password, in the Docker end-to-end image, never against the host keychain. No demo counts as
  gate evidence.
- Run the F09 flow on the final tree only. The end-to-end oracle of the canary derived the ML-DSA seed under a withdrawn
  label for part of the slice; on the final tree it is right and a standalone F09 run passed with a live canary. A demo
  from an older tree has a dead canary row.
- The residuals in force that the demo crosses: first sight is trust on first use; a quantum attacker can still
  impersonate a listed device, and the safety number does not show it
  ([threat model section 2.12](threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals)); the stale-node
  residuals R9 and R10 of [ADR 0014](../adr/0014-identity-record-transport.md#6-residual-risks); the old-key-file copy residual of the
  password change (M4). None is a demo condition beyond the throwaway seed.

### Findings of the slice M1.3 review

- **F1, MEDIUM: the standalone end-to-end flow runners scan with a canary oracle that no self-test checks.** The full
  harness runs the oracle self-test and its planted-bug control first; the standalone runners of F01, F04, F05, F08a
  and F09 do not. A derivation change that the oracle does not follow would leave a dead canary row in a passing run.
  The fix is that each standalone runner runs the self-test and its control before the flow. Open; before Gate M1.
- **F2, MEDIUM: the generated mutants of six security cards have no verdict.** Sender authentication, publication exit,
  seed check letters, contact trust, stale list on the send path, and the receive and replay lines outside their
  scope. Each card has a hand table, all killed; the generated rows were not run. The fix is one run of those rows
  before Gate M1, survivors to a fix card and equivalents signed. It is proposed and needs a decision, because the user
  stopped the slice-end campaign. Open.
- **F3, LOW, closed: three residual rows of ADR 0021 section 4 read "pending" after they were signed.** "Put target and
  intro custody", "The type of an intro blob" and "Mailbox slots" are signed by the security lead under the user's
  delegation; the rows, the guide test that pins the "Mailbox slots" row and L14 above now say so.
- **F4, LOW: three reviews by someone other than the security lead changed gate files without a security-lead note.**
  Two were read and are sound, and the review gave the note. The third, a change of the dev scripts, had only a partial
  read; the security lead has since read it in full and signed it, with two low findings that a follow-up card of
  milestone T carries. No code change.
- **F5, LOW: one guard growth had no explicit line signature.** Signed in the review.

Notes: the log of the lint oracle holds no divergence (N3); the F06 flow scans no node disk or traffic for the provisioned seed (N1); a reconfirm is an acknowledgement, not
a verification, and the client text of M4 must say so (N2); the grant zeroize test binds the key field only (N4); a
contact card makes the client dial up to four addresses its author chooses, now stated in
[threat model section 2.1](threat-model.md#21-network-and-node-attackers) (N5); the Verified bit and the send block are
per device, to be decided with the linked-device send (N6).

### What blocks what in slice M1.3

| Item | Blocks the demo | Blocks the merge of the slice | Blocks Gate M1 |
|---|---|---|---|
| F1, standalone runner self-test | No | No | Yes |
| F2, generated mutants without a verdict | No | No | Yes, proposed; needs a decision |
| F3, ADR 0021 markers | No | No: closed | No: closed |
| F4, gate-file notes | No | No | No: all three signed |
| F5 | No | No | No: signed |
| Residual R-FCR, Secret Service first-call race repeat | No | No | No: closed on 2026-11-19. A loaded run on a reduced cpuset reproduced the race in its second stage (3 cpus, load factor 4) after the first stage at the shape of the machine where the race was seen (5 cpus) met none, and the repeat healed it 3 times. Stage 1: cpus 1-5, load factor 2, 1000 iterations passed, no race. Stage 2: cpus 1-3, load factor 4, 1539 iterations passed, stopped at 3 healed races (power 87.5 % against a half repair); no failure, abort, high or count line in either stage. Driver sha256 `51a6d265`, loop sha256 `525d3120`, both accepted by the security lead before the run; log `scratch/prod-ps1273-frl-r8.log` |
| Notes N1 to N6 | No | No | N1 is classified by the final M1 review |

## Slice M1.4: review before its demo

The demo of this slice is to revoke a device and rotate the keys (flow F07). This review looks across the cards of the
slice at its end, at the seams between them; it does not replace their card reviews. It read the tree of the branch
`feat/device-revocation` at `cef59941`, plus the tests of six counterexample-test cards (23 tests, test files and one
`mod` line each, no product line) that were reviewed and not yet committed. It re-read eight focus constructions on
that tree: the bounded hedged draw, the rotation schedule and its deadline, the rotation executor and its crash points,
the sibling grant over the intro queue and its fallback, the own-account receive and send path, the kept own records of
a linked device, the new-device fan-out, and the own-device revocation with its timing and kept state. It re-checked the
other constructions only where two cards meet. It ran no build, no test and no Docker command; it read the results of
the group runs of the cards. Two cards of the plan left the slice by user decision of 2026-11-15, and the sibling
fallback left it by another user decision of the same day; the fallback is a card of milestone PV.

**Verdict.** No critical or high finding is open. The demo may run, under the conditions below. One medium and four low
findings were open at the review, and none blocks the demo. Of the two carried info items, the first became the low
finding F5 and the second was closed with no finding. All five findings are now closed (below).

**Conditions of the demo.**

- A throwaway seed and password, in the Docker end-to-end image, never against the host keychain. No demo counts as
  gate evidence.
- Run F07 on the final tree, after the group run of the six counterexample-test cards is green. Their tests were not
  committed and had not run in a group run when the review was written.
- Show the rotation without moving its bounds. The rotation delay setting refuses a minimum below 1 h
  (`RotationDelay::new`), and only a `test-support` build has the manual clock. The demo shows the rotation either by
  the F07 test (`e2e/flows/f07_revoke_device/run.sh`: the manual clock is moved past the deadline the product drew and
  probed one second either side) or by a real CLI that waits past the drawn deadline. No product binary is built with
  `test-support` for the demo, and no value of
  [spec section 4.5.7](../architecture/v1-design.md#457-revocation-of-the-permission-blocking-own-device-revoke-the-rotation)
  is edited for it.
- The CLI rotates only inside `receive`, for its `--network` (`crates/cli/src/commands/recheck.rs`, `while_unlocked`).
  A demo that revokes and then only sends shows no rotation; that is finding F2 (iv), not a defect of the demo.
- The residuals in force that the demo crosses: the F07 window (a contact or a node that has not taken the revoking list
  still accepts the revoked device; [threat model section 2.6](threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed));
  a remaining device rotates 1 h to 48 h after it learned the list, and a closed one only when it opens; the revoked
  device keeps its mailbox reads and the grants it received; the grant-only messages leave with the registration under
  the clear sender header (ADR 0021 Q14, closer: the sealed sender of M4); everything a quantum attacker can do
  ([threat model section 2.12](threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals), and finding F1
  for the mailbox proofs). None is a demo condition beyond the throwaway seed.

### Custom constructions touched in slice M1.4

| Construction | Touched how | Matches the spec |
|---|---|---|
| Bounded hedged draw (spec section 4.5.7 "by rejection sampling"; [ADR 0013](../adr/0013-randomness.md) rows 32 to 34) | New public draw `uniform_below` with a closed `UniformUse`; three registered domains | Yes |
| Rotation schedule and its deadline (spec section 4.5.7 "Rules of the pending mark"; rows W1 to W3) | New stored mark: rounds, rotated-for set, clamp, link | Yes |
| Rotation executor and its crash points (rows W3, W5 to W8, W10, W11) | New run per network; register, seal, queue, sibling step, completion | Yes |
| Sibling grant over the intro queue and its fallback (CW1; spec section 4.5.7 Q13; row W9; G14) | New sibling step and `0x0D` one-entry batch; fallback not built | Yes for W9; G14 is deferred as the spec says, and two texts overclaimed (F2, F4) |
| Own-account receive and send path (spec section 3.8.11 "Kind"; [ADR 0011](../adr/0011-identity-signing-domains.md) section 2.6 point 6) | Own branch of the first-message open; `OwnAccount` token; adoption D17 | Yes |
| Kept own records of a linked device (spec section 3.8.10; [ADR 0025](../adr/0025-device-linking-bundle.md) section 2.8.5) | The activation keeps the list it observed and the `IdentityDoc` | Yes |
| New-device fan-out (spec section 4.5.5) | One-time grant-only `Put` per carried correspondent device | Yes |
| Own-device revocation and its kept state (spec section 3.2 "Revoking a device", "A revocation that no node confirmed"; rows D14, D15, D16) | Gated revoke, keep compare-and-swap, gated reconcile, CLI | Yes |
| Receive-side R3 of a session-starting grant, intro answer, contact-device notice, re-check, node nonce, decrypt helper, `canary_bytes`, fuzz targets, decoder and error tests | Seams only | Yes |

The checklist (cost before rejection, bypass paths, revocation and expiry timing, bootstrap and stale state, secrets in
the environment, on disk or in logs, canonical form) was walked on each focus construction. Its open items are the
findings below. Each classical-only path was tied to its row of threat model section 2.12 and to the closer of that row;
the mailbox and intro-queue proofs had no row, which is finding F1. Every other item holds on the final tree.

### Findings of the slice M1.4 review

- **F1, MEDIUM, closed: no residual row for the classical mailbox and intro-queue proofs that the rotation rests on.**
  Threat model section 2.12 listed six residuals; none covered the mailbox access control of spec section 4.5.1. An
  attacker with a quantum computer who reads `MK_public` and `WK_public` from the registration record, or the device
  authentication key from the `DeviceList`, derives the private keys. With `WK` it writes into the mailbox up to the
  per-mailbox byte cap, also after a rotation, because the new `WK_public` is in the new record: the F07 rotation
  excludes the revoked device, not this attacker. With `MK` it signs a `Register` that replaces the write key, so every
  grantee's `Put` is `DENIED`, and it confirms (deletes) undelivered blobs. A record at the highest `u64` version would
  leave the owner no version above it at that node (an inference from the version rule of spec section 4.5.3). With the
  device authentication key it reads and confirms the device's intro queue, so a sibling grant or a first message is
  lost. Content stays confidential, because every blob is a PQXDH or SPQR ciphertext. Medium, because the harm is
  availability and message loss, not content, and it needs a quantum computer, but a residual with no stated bound
  and closer is not allowed. Now stated as the seventh residual of threat model section 2.12, "Mailbox and intro-queue
  proofs", with its closer PQ-16 (Gate M5); section 2.6 marks the rotation claim as holding against a classical
  attacker. Before Gate M1 this finding was proposed to block it; it no longer does.
- **F2, LOW, closed: threat model section 2.6 and one SDK comment did not state what M1.4 built.** Four texts: (i) "No
  code implements the rotation yet" and (ii) "The production random draw that runs them is not wired yet" understated
  the slice and harmed no one; (iii) a sibling that stays closed or whose custodian node is gone "gets the key by asking
  through the owner's intro queue after a `DENIED`" is the G14 fallback, which is deferred (milestone PV) and has no v1
  effect, because no v1 device writes into a sibling's mailbox, and the SDK comment at the W9 call said the same; (iv)
  "after a random delay ... or at its next app open": in the CLI only `receive` drives the rotation, and only for its
  `--network`. For (iv), a CLI user who revokes a lost device and then only sends, or receives on another network, leaves
  the lost device with the write key of the own mailbox of every network not received on, and it can fill that mailbox
  up to the per-mailbox cap until the next `receive --network` of that network, which rotates before it reads. Section
  2.6 now states the rotation as built, the re-check draw as wired, the fallback as deferred with its v1 effect, and the
  CLI open as `receive --network <n>`; `send` is not made to rotate, because the mailbox is read only through
  `receive`, which rotates first. The SDK comment says that a sibling missed in a completed round is recovered only by
  the deferred fallback.
- **F3, LOW, closed: the identity-change mark and the Verified bit are per device, and the threat model did not say
  so.** A contact the existing device verified or marked changed is not carried to a device linked later, only counted
  in the receipt (spec section 3.8.7, bullet "The accepted correspondents"; ADR 0025 section 2.8.2). An attacker who
  holds the classical identity key of contact X (a leak, or a quantum computer) and opens a session to the new device as
  a listed device of X finds X shown as a new, unverified contact there; if the user accepts it, the new device sends
  with no block and no warning of the change the first device knows about. Low: it needs the broken classical key and
  the user accepting the account again on the new device, which shows it unverified, and the carry rule is a spec
  decision. Now stated in threat model section 2.12, "False identity conflict", with the count of the receipt
  (`ProvisioningReceipt`) named as what the linking screen of M4 must show ("verify these contacts again on this
  device").
- **F4, LOW, closed: the code map of the state tables called the W9 delivery missing and the G14 row read stale.**
  Spec section 3.2.2, row W9, said "the delivery into the intro queue is missing" although the delivery is
  `leave_in_intro_queue` in `crates/sdk/src/profile/sibling_grant_send.rs`; spec section 3.2.1, row G14, said that the
  deferral sentence was still to go into section 4.5.7, which already carries it. No exploit in code; a reviewer who
  trusts the map does not look for the W9 delivery, so a later change to it would be reviewed as new code with no row.
  Row W9 now names `send_sibling_grants` and `leave_in_intro_queue`, and row G14 points at the deferral sentence of
  section 4.5.7.
- **F5, LOW, closed: the doc of `MAX_PLAINTEXT_BYTES` cited a "producer decision" instead of its spec anchor.** The
  value is anchored: spec section 1, row "Mailbox padding buckets" ("the largest plaintext of one message is 256 KiB
  minus the ciphertext overhead"), and the padded size of 258 048 bytes of spec sections 3.8.7 and 3.11.2, which fixes
  the 4 KiB reserve of `CIPHERTEXT_OVERHEAD_BYTES`. Low, not info: it is a network-input limit (it bounds
  `Session::decrypt` through `MAX_CIPHERTEXT_BYTES`), and a reader who cannot find the anchor may change the constant
  without the spec. No value was wrong. Both docs now name the spec row and the 258 048 bytes; no value changed.

Carried info item, closed with no finding: the planted device-list test of the node does not check `device_floors`
(`a_device_list_refused_by_the_guard_trigger_at_the_write_is_unknown_and_nothing_is_stored` in
`crates/node/src/records/unknown_account_tests.rs`). A device-list publish never writes `device_floors`: `apply` writes
the list row, then purges the keys that stopped being active, and the purge never deletes a floor
([ADR 0014](../adr/0014-identity-record-transport.md) section 2.6); floors are written only by an accepted bundle or
prekey batch of an active holder. Under the planted trigger the first statement of `apply` fails, nothing after it runs
and the transaction rolls back. A floor check in the test would assert a table the path cannot reach.

Notes: a clock pushed forward brings a rotation earlier; the deadline is wall-clock time, so a device whose clock jumps
ahead (unauthenticated NTP) rotates at once, which can align the registration with the publish time of the list, the
linkage the delay hides; privacy only, and the rotation itself is the safe direction (N1). A draw that fails rolls the
observation back: only a clock before 1970 on the first hedged value of the process fails a draw, the join error then
rolls back the observation transaction with its notices and deletes until the next list, and the schedule itself
refuses such a clock (`CryptoError::ClockBeforeEpoch`), so the failure is loud and nothing is half written (N2).
`NodeRoles::choose` compares addresses by text, so two spellings of one node in `--node` count as two nodes and
`is_split` is true while class U and class N reach one node; user input only (N3). One low finding of the new-device
fan-out review (a store error of one account ends the run) is on the M5 hardening list; it is availability only and
bounded.

### What blocks what in slice M1.4

| Item | Blocks the demo | Blocks the merge of the slice | Blocks Gate M1 |
|---|---|---|---|
| F1, mailbox and intro-queue proofs with no post-quantum residual row | No | No | No: closed. It was proposed as blocking, as an unrecorded residual of the F07 claim |
| F2, section 2.6 and the W9 comment | No | No | No: closed |
| F3, per-device identity-change mark | No | No | No: closed |
| F4, code map rows W9 and G14 | No | No | No: closed |
| F5, `MAX_PLAINTEXT_BYTES` anchor | No | No | No: closed |
| Carried info item, `device_floors` | No | No | No: closed with no finding |
| The group run of the six counterexample-test cards | Yes, until green | No | No |
| Notes N1 to N3 | No | No | No |
| Low finding of the new-device fan-out review | No | No | No: M5 hardening list |
