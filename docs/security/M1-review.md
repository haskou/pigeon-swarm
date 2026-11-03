<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# M1 security review

This page holds the security review of milestone M1. Today it holds one part: the classification of the limit cards
planned for M2 against the surfaces M1 ships. The final M1 review extends this page with the review of seed derivation,
the password and factor combination, the `DeviceList` merge and every custom construction of M1.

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
| Listen addresses | TCP and QUIC on IPv4 | `address_arguments`, `crates/node/src/config/definition/serving.rs`; `e2e/compose.yml`, `PIGEON_LISTEN` |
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
| L05 | Node: decouple and index the parked request-bucket store | MEDIUM | 1, slice M1.2 |
| L06 | Node: global limit on concurrent record signature verifications | HIGH | 1, slice M1.2 |
| L07 | Directory handler: per-peer limit on concurrent publish verifications | MEDIUM | 1, slice M1.2 |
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

**L03, Register outside the lock, MEDIUM, slice M1.3.** `service.handle` runs inline on the swarm loop
(`crates/node/src/node/mailbox_v1_events.rs`) and Register has no rate limit of its own. A flood of bad-signature
Register requests at 5 120 per second costs 5 120 x 89 us (`t_xv`, measured in ADR 0021 section 2.14) = 0.46 seconds of
every second on the one loop and under the store lock, so every `Put` and `Get` of the node waits behind it. This is
also why the card moves the handlers off the loop.

**L04, read-and-confirm, HIGH and user-reachable, slice M1.3.** `NoConfirms` is wired in
`crates/node/src/mailbox_v1/wiring.rs`, so the node cannot delete a blob a client has received. Plain use is enough: a
mailbox only grows until it meets its 10 000 blobs or the node meets its 1 GiB, and then every `Put` answers
`QUOTA_EXCEEDED`.

**L05, parked buckets, MEDIUM and a known escape, slice M1.2.** The parked store holds 512 buckets in total and 16 per
prefix (`ParkingLimits`, `crates/node/src/node/request_policy.rs`). 33 prefixes hold 528, so the store evicts, and an
evicted prefix reconnects with a fresh burst of 20 past the bound the spec states. The spec text says the eviction
takes more prefixes than the incoming total; the real number is 33.

**L06, global verification limit, HIGH, slice M1.2.** The directory jobs are queued with no bound
(`crates/node/src/node/directory_jobs.rs`, whose module comment says so). Arrivals can reach 5 120 requests per second of
up to 64 KiB. A publish can need an ML-DSA-65 verification and can wait up to 5 s for the write lock, so when publishes
arrive faster than they finish the queue grows, with nothing to stop it before the node runs out of memory.

**L07, per-peer verification limit, MEDIUM, slice M1.2.** Without a share per peer, one source prefix (16 connections,
burst 20 each, 320 requests at once) can take every permit of the limit of L06, and the publishes of everyone else wait
or are dropped. Fetches stay served, because they take no permit.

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
- *Current bound:* 128 slots, 16 per prefix, 10 s per slot, 512 established. Connections that are already established
  and their requests are not affected. The attack lasts as long as the attacker keeps paying for it.
- *Why a residual:* a smaller share per prefix only changes how many addresses it takes, and addresses are cheap
  ([threat model section 2.9](threat-model.md#29-denial-of-service-against-a-node-open-residuals)).
- *Host:* "Node: limit inbound mailbox streams per connection; aggregate dropped-request logs", slice M1.3. The row also
  states the established case and the IPv6 case of L19.
- *Closing card:* the title card of L09, slice M2.1, Gate M2. Gate M2 depends on it: yes.

**L10, key custody, MEDIUM.**

- *Exploit:* the answer to `ReserveIntro` tells a custodian from any other node: a ticket or `DENIED`. A `DENIED` for a
  device the node does not hold is never charged to the limiter (`crates/node/src/intro/service/reserve.rs`), so an
  attacker with a list of accounts and device ids learns which ones this node does not hold at the request rate alone,
  160 per second per prefix, and pays only on a hit. The store lookup runs under the intro state lock for each probe.
- *Current bound:* a hit is charged, so one prefix gets a burst of 20 and then 100 tickets per hour over all targets, and
  a burst of 5 and then 10 per hour per target. Probes are bounded by the request rate only.
- *Why a residual:* the directory answers `NOT_FOUND` for a bundle the node does not hold
  (`crates/node/src/directory/service.rs`, `fetch_bundle`), so equalising `ReserveIntro` alone hides nothing. Whether
  custody must stay secret at all is the question for the user on this row, which also reconciles ADR 0021 section 2.7
  with ADR 0014 section 2.11.
- *Host:* "Node: verify the Register signature outside the store mutex and rate-limit Register", slice M1.3.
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
  [ADR 0003 section 3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic-r2-new)).
- *Today:* QUIC is on by default (`address_arguments`, `crates/node/src/config/definition/serving.rs`, and
  `PIGEON_LISTEN` for the `dht` and the nodes in `e2e/compose.yml`).
- *Fix on the M1 surface:* "Node: no QUIC listener by default", slice M1.5, turns the surface off. No M1 flow uses QUIC.
- *Current bound for an owner who turns it on:* none in the node. It is limited only by a host rule, if the owner has
  one, and by the CPU. The host blocks and asks the user if it finds no bound in numbers.
- *Host:* "Node: no QUIC listener by default", slice M1.5.
- *Closing cards:* the title card of L12, slice M2.3, Gate M2, Gate M2 depends on it: yes. The title card of L13, slice
  M2.3, Gate M2, Gate M2 depends on it: yes; this card restores the default listener.

**L14, mailbox slots, MEDIUM.**

- *Exploit:* on a node that opted in, a registration takes one slot of `--max-mailboxes`, costs one fresh key and is never
  released: `MailboxRegistry::remove` has no caller outside tests (`crates/node/src/registry.rs`). One connection fills
  the 1 024 slots a 1 GiB node holds at the floor of the byte share in about 100 s, at 10 per second after a burst of 20;
  a prefix does it in under 5 s, at 160 per second after a burst of 320. Every new mailbox is then refused
  (`RegisterRefusal::QuotaExceeded`, `admit_new`, same file) until the owner acts. Mailboxes that exist keep working.
- *Current bound:* the slots are the owner's `--max-mailboxes`; a node that did not opt in takes none. Register has no
  rate limit of its own until the card of L03 sets one.
- *Why a residual:* removing a registration is open point O3 of ADR 0021. A node cannot tell an abandoned mailbox from a
  quiet one, because a mailbox names no account and delivery mailboxes have no time-based expiry
  ([spec section 4.5](../architecture/v1-design.md#45-mailboxes-and-quotas)), so this needs a decision, not a limit.
- *Host:* "Node: per-mailbox byte cap so one writer cannot fill a node", slice M1.3.
- *Closing card:* none yet. No card holds O3, and the host must give it an owner or a stated reason. Without a closing
  card there is no slice, and Gate M2 depends on nothing here. This stays open on the host until one is named.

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
addresses reach, only cheaper, and L09 is the signed row that states it. No app user can reach it.

- *Reopens when:* the default listen, `e2e/compose.yml` or `docs/guide/node.md` gains an `/ip6` address before Gate M1, or
  the signed row of L09 does not state the IPv6 case.
- *Card:* stays in slice M2.1. Gate M2 depends on it: yes.

**L20, replayed CONFLICT list.** A list above the floor that the revival rule refuses is verified again each time it is
replayed: one `XEdDSA` and one ML-DSA-65 verification, up to 160 per second per prefix and 5 120 per second per node. This
adds no capability. An attacker with an account on the node pays the node the same by sending a list above the floor with
a valid `XEdDSA` signature and a bad ML-DSA-65 one
([ADR 0014 section 2.5](../adr/0014-identity-record-transport.md#25-order-of-checks), step 5), and a replay teaches
nothing the first copy did not. The limits of L06 and L07 bound both. No app user can reach it: the client sends only its
own lists.

- *Reopens when:* the cards of L06 or L07 are not Done at the final M1 review, or a `CONFLICT` list does not take a
  permit of their limit.
- *Card:* stays in slice M2.5. Gate M2 depends on it: yes.

**L21, account-key cache.** `KEY_CACHE_ENTRIES` is 4 096 and a full cache is emptied whole
(`crates/node/src/records/identity_doc/sqlite.rs`). An attacker cycles stale lists, which are public, over more accounts
than that, and each lookup then verifies the stored document again: one ML-DSA-65 verification per request, up to 5 120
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
