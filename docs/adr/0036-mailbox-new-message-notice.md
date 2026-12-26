<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0036 — The new-message notice: a held stream tells a connected client that its mailbox or intro queue has something to read

- Status: **Accepted; the node side, the client side, the SDK receiver, the command line and the desktop client are built** (2026-12-21). Built: the wire layouts and
  the frame order (`pigeon-proto`), the stream behaviour (`pigeon-net`), the two proofs (`pigeon-crypto`), the serving of the
  streams by the node (`pigeon-node`): the nonce, the subscribe check, the caps, the status bytes, the heartbeat and the
  dead-stream rule, the landings and the closes; and the client: the stream of a connection of `pigeon-libp2p-client` behind
  the `subscribe_mailbox`, `subscribe_intro` and `next_*_notice` methods of the node ports of `pigeon-sdk`, `CLIENT_STREAM_LIMIT`
  of 3, and the wait of `Receiver::receive` with the state table of section 2.4; the command line: `receive` and the wait of
  the existing device in `approve-link` (`Receiver::receive_linking`) read at a notice and poll at 1 s only as the fallback,
  and the wait of the new device keeps its interval by rule 8; the desktop client: its inbox loop reads through
  `Handle::receive`, which is the same wait, so it reads at a notice and polls at 1 s only as the fallback. Not made yet:
  the measurements of section 3.
- Custom construction: **yes, one.** The subscribe proof of rule 3: a signature by the mailbox key (or by the device
  authentication key for the intro queue) over a node-bound message that holds a nonce the node drew for this one stream,
  under two new domain strings, with the same equal-work rule as the read (rule 3 item 3). It extends the access control of
  ADR 0021 section 2.1.1, so it gets a security review before its code merges.
- Spec: ADR 0021 section 2.0, "Reading the own mailbox" (a device that polls waits at least 500 ms between two reads),
  which this ADR keeps as the fallback and no longer as the only way to learn that something arrived.
- Related: ADR 0021 sections 2.0 (limits), 2.4.1 (reading), 2.7 (the intro queue), 2.12.1 (wire) and 2.13.1 (the two
  connection classes), ADR 0018 sections 3.1 and 3.2 (the client `PeerId`; no limit keyed by it is a security bound),
  ADR 0015 section 2.1 (`Listen`, the held request of the signal path), ADR 0032 (the proof of the intro read), ADR 0012
  R17 (the mailbox proof under the hybrid key), ADR 0013 row 12 (the challenge nonce), ADR 0003
  section 5 item 5 and ADR 0005 (the browser transport); threat model sections 2.1 and 2.9.
- Date: 2026-12-11

## 1. Context

A client learns that a message arrived by asking. The receiver of the SDK (`crates/sdk/src/messenger/receiver.rs`) reads
its mailbox and its intro queue in rounds. A round is four requests: `Challenge` and `Get` on the class U connection to
the mailbox, `Challenge` and `ReadIntro` on the class N connection to the intro queue (ADR 0021 section 2.13.1). The
SDK refuses a wait between two rounds below `MIN_RECEIVE_POLL_INTERVAL` (500 ms, ADR 0021 section 2.0); the command line
and the desktop client wait 1 s. Three things follow.

1. **The wait is the latency.** A message that lands at a random moment waits on average half the interval for the next
   round and at most the whole interval. The first demo of the client showed about 1 s from send to display, which is
   the order of its 1 s interval.
2. **An idle client loads the node all day.** At 1 s it is at most 4 requests and 2 signature verifications per second
   per idle client (two sources), at the floor of 500 ms twice that. The floor of 500 ms exists because a shorter wait raises that load without
   limit.
3. **On a phone, every round wakes the radio.** A mobile client that polls cannot sleep.

The node already knows the moment a blob lands: it stores it. This ADR decides that the node says so to the client that
holds a stream open to it, and that the client then reads exactly as today. It adds no new way to read, no content, no
sender and no count to what travels.

## 2. Decision

### 2.1 What a notice is, and what it is not

A **notice** says: "something was stored in the mailbox (or intro queue) of this stream since you last asked". It is one
byte. It carries no blob, no digest, no sender, no size and no count; two blobs that land while the client is not
reading give one notice (coalescing, rule 6). A client that receives a notice reads with the unchanged requests of
ADR 0021 section 2.4.1 and section 2.7. Reading remains the only way to get a blob, and the only thing that proves the
right to read; the notice proves nothing to the client and removes nothing.

### 2.2 The rules

1. **Two protocols, one per connection class, on the connection of the reads.** `/pigeon/mailbox-notify/1` is for the own
   mailbox and is opened only on the class U connection. `/pigeon/intro-notify/1` is for the own intro queue and is opened only
   on the class N connection (the intro read names the account, which class U must never do). A change of meaning is a new
   protocol id (ADR 0021 section 2.12.1, V10). The **client opens the stream**, so a client behind a NAT needs no inbound
   port. A notify stream runs **only on the connection that carries the reads of that mailbox (class U) or queue (class N), over
   the same path**: when the reader's requests go through a relay hop (milestone M2.8), so does the stream, and a client never
   opens a separate direct connection for a notify stream, because the subscribe names the mailbox id and a direct connection
   would show the serving node the reader's address together with it. The caps of rule 5 key a relayed connection by the prefix
   key that the relay design gives it, as the connection limits do. A notice is one byte; no blob travels on the stream.
2. **Who opens and how many.** A client with a mailbox opens one `/pigeon/mailbox-notify/1` stream per node it reads
   that mailbox from, and one `/pigeon/intro-notify/1` stream to the node of its intro queue. Every network is its own
   libp2p instance with its own connections (ADR 0021 section 2.13.1), so a client of `n` networks holds `n` mailbox
   streams and, where it reads an intro queue, `n` intro streams. A connection holds at most one notify stream.
3. **The handshake, and the subscribe proof.** The node authorises a stream by the key that owns the mailbox, as it
   authorises a read; the `PeerId` of the connection is a fresh random key (ADR 0018) and proves nothing.
   1. **The nonce.** As soon as the node accepts the stream and has charged the connection's request bucket (item 3), it writes
      `nonce`: 32 bytes from the draw of its challenge nonces (ADR 0013, row 12, whose purpose list gains the notify nonce; no
      new row). The nonce lives only in the task of this stream; the node keeps no table of notify nonces and spends none
      from the challenge store.
   2. **The subscribe and its framing.** The client writes the subscribe within the challenge validity of ADR 0021 section 2.0
      (30 s by default). The subscribe is a **fixed layout whose length the protocol id fixes**, so it needs no end-of-stream
      mark and no parser: the node reads exactly that many bytes and no more. For `/pigeon/mailbox-notify/1` it is 96 bytes:
      `mailbox_id` (32) then `auth_proof` (64), the `XEdDSA` signature by the mailbox key over
      `pigeon.mailbox-notify.v1 || u8 len(node_peer_id) || node_peer_id || mailbox_id (32) || nonce (32)`. For
      `/pigeon/intro-notify/1` it is 97 bytes: `account_id` (32), `device_id` (1, 1 to 127 as in the intro read; 0 and 128 to 255 are answered with status `0x01`), then
      `auth_proof` (64) over
      `pigeon.intro-notify.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)`.
      A stream that ends or is reset before all bytes arrived, or does not deliver them within the wait, is closed with
      no status (an unauthenticated stream gets no answer to a late or short subscribe).
      **Post-quantum:** both proofs move with the proof they copy, in the same change. The intro subscribe moves with the intro
      read to the dual proof of ADR 0032 as `pigeon.intro-notify.v2` on `/pigeon/intro-notify/2`; the mailbox subscribe moves
      with the mailbox read to the hybrid mailbox key (ADR 0012 R17, milestone M2.5a) as `pigeon.mailbox-notify.v2` on
      `/pigeon/mailbox-notify/2`. Each `v2` id fixes its own exact length, the field lengths of that read proof, so neither
      stream is the one place left on the classical proof.
   3. **The order of the node, cheapest first, and equal work.** (a) The streams of the connection (rule 5): a second notify
      stream on a connection is dropped before anything is written. (b) The request bucket of the connection is charged one
      token **at accept, before the nonce is drawn**, as a `Challenge` is; a stream over the rate is dropped. (c) Draw and
      write the nonce. (d) Read the subscribe. (e) Look up the registration of the mailbox (or the intro queue key). An
      **unknown or removed id is verified against the stand-in key** of ADR 0021 section 2.4.1 (for the intro queue, the
      stand-in key and the stand-in join of section 2.7.1), so that it costs the node the same operations as a registered id
      with a bad proof, and the time of the subscribe tells a prober nothing about whether this node holds the id (the rule of
      ADR 0021 sections 2.4 and 2.5; `crates/node/tests/integration/constant_work.rs` gains the subscribe cases). (f) Verify the
      proof against the `nonce` of this stream. (g) The capacity of rule 5. The domain strings are named here and registered
      with the code (ADR 0001 section 2.3.1); each differs from every existing `pigeon.mailbox-*` and `pigeon.intro-*` string
      at the first byte after the common prefix (`pigeon.mailbox-notify.v1` from `pigeon.mailbox-read.v1` at byte 15,
      `pigeon.intro-notify.v1` from `pigeon.intro-read.v1` at byte 13), so no proof of one construction is a proof of
      another.
   4. **The status byte.** The node writes one byte: `0x00` accepted, `0x01` denied, `0x02` no capacity. Denied is the answer
      to an unknown id, a removed registration and a proof that does not verify alike (as `Register` answers `DENIED` for every
      refusal of the record, ADR 0021 section 2.12.1). `0x02` is written only after the proof verified, so only a holder of a
      registered key learns the node is full. After `0x01` or `0x02` the node closes the stream.
4. **After the status: one frame at a time, one byte each.** The status counts as the first frame. The node writes at most
   one frame that the client has not answered: after each frame the client writes one `0x00` (alive), and only then the node
   writes the next. A frame is `0x01` (notice), written when something was stored since the last notice, or `0x00` (heartbeat),
   written after **30 seconds** in which no frame was written. Every frame, in both directions, is exactly one byte. The node
   ends the stream on a byte from the client that answers no frame (before the status, or a second byte for one frame), on any
   client byte other than `0x00`, and on a frame the client does not answer within 60 seconds. The client ends the stream on a
   node byte other than `0x00` or `0x01` and treats it as a drop (section 2.4). The node reads the stream at all times, also while
   its own write is pending. A notice and a heartbeat have the same size on the wire and differ only in their time.
   - **Why 30 s:** half of the default idle timeout of a connection (60 s, `--idle-timeout-secs`), so one lost frame
     does not make the node close the connection, and under the 2 minutes that RFC 4787 (REQ-5) requires a UDP NAT mapping to
     keep, so the frames keep the mapping open on QUIC. It is a protocol value, like the 500 ms floor, not a setting.
   - **Dead stream:** the 60 s limit for the answer to a frame is two heartbeats. The node therefore finds a client that
     vanished (a laptop that slept, a path that dropped packets) without waiting for the TCP retransmission timeout, and
     frees its slot. The client treats a stream that delivered no frame for 60 s as dropped.
   - **Bound on the traffic:** with one unanswered frame at a time, a stream carries at most one node frame per round trip and
     one client byte per node frame, whatever lands or whatever the client writes; the client cannot make the node do work by
     bytes it did not earn.
   - A held accepted stream counts as use of its connection: a connection with an accepted notify stream is not idle,
     and one without it is closed after the idle timeout as today.
5. **Caps.** Every limit below is checked before the notify stream costs the node more than its stream slot.

   | Limit | Value | Basis |
   |---|---|---|
   | Notify streams per connection | 1 | A connection is class U or class N and carries one mailbox or one queue (rule 2); a second stream on a connection is dropped before its first byte is read |
   | Notify streams per mailbox, and per intro queue key | 1; a newer accepted stream replaces the older, which the node closes | A client that reconnects (a laptop that woke, a path that changed) holds the old stream until the dead-stream rule ends it |
   | Accepted notify streams per source prefix | `q` = `max(1, floor(s / 2))` for the prefix share `s` of connections (`--max-incoming-per-prefix`, 16 by default): 8 at the base prefix. A native IPv6 source also counts at its /48, where it holds at most `q` (8), and at its /32, where it holds at most `min(4 x q, floor(c / 2))` for the node cap `c` and never less than `q` (29 at the default of 59); an IPv4 source or one that embeds an IPv4 address has the one level of its base prefix | Half the share, so the same prefix keeps half its connections for request-only use; derived, so a change of the share moves it. The /48 value is the base value and the /32 value is four times it, at most half the node cap, so that no /32 holds more than half the notify slots of the node; no new flag |
   | Accepted notify streams per node | `--max-notify-streams`, unset means `floor(n / 2)` for `n` = `--max-incoming-connections` less the part of the private networks ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), "Private networks"): 59 at the default of 118 with none, 51, 43 or 35 with 1, 2 or 3 of them; validated 1 to `n` | Half of the established connections: the other half stays for clients that poll, for the first connection of a client and for configured peers |
   | Wait of an unauthenticated stream | the challenge validity (30 s by default) | The existing configured value; no new setting |
   | Stream limit of a node connection `V` | the formula of `transport_stream_limit` gains one: `2 x` the stream cap `+ 4 + 1`, 13 at the default | The notify stream is a stream of the connection like any other; `yamux` and QUIC refuse stream `V + 1` |
   | Stream limit of a client connection `Vc` | 4 falls to 3: `Oc` 2 + `Ic` 0 + `Nc` 1 | The client opens the notify stream beside its two request streams, and the node opens no stream to a client: the connection gate drops every outbound request on a client-class connection ([ADR 0034](0034-node-peerid-proof-of-work.md) section 2.4) and a client runs no `identify`. An instance whose node opens streams to a client restates `Ic` and `Vc`; a private instance is no such case, because no client is a member of a private network. The notify protocols are client protocols, so a connection whose first stream is a notify stream is a client-class one |
   | `--max-incoming-connections` default | 128 becomes **118** | So that the transport term does not grow: `118 x 13 = 1 534` streams, no more than `128 x 12 = 1 536` (section 3.4) |

   The node and the client count a stream per **connection**, never per `PeerId` (a client `PeerId` may hold 4 connections and
   costs a key generation, ADR 0018 section 3.2), so the stream layer is the one implementation of section 5, which knows the
   connection and its remote address. A request over a cap is refused by status `0x02` (accepted streams over the node or prefix
   cap) or dropped before its first byte (over the connection cap). Nothing is evicted to make room except by the replace rule.
   **A replacing subscribe** is counted as if the stream it replaces were already gone, and it replaces only when it is accepted:
   a reconnecting holder at the cap does not wait 60 s, and one whose new prefix is full gets `0x02` and keeps the old stream. A replacing subscribe frees one count at each level of the prefix (base, /48, /32) whose key the old and the new stream share, and none at any other level; every level is checked before any is charged, and a refused subscribe charges none.
   The caps count authenticated streams only: a stream that did not pass the proof holds a stream slot of its connection (bounded
   by `V`) for at most the wait above, and no notify slot. The notify slots of a node are therefore held only by holders of a
   mailbox registered on it, within the connection limits (4 per `PeerId`, 16 per prefix, 118 in all), which are the limits of any
   held connection.
6. **One flag per stream; coalescing and back-pressure.** The node keeps for each accepted stream one pending flag, no
   queue. A landing sets the flag of the stream of that mailbox; the stream task writes one `0x01` when the previous frame is
   answered and clears the flag, so any number of landings while a frame is unanswered give one notice. The memory of a
   stream is its task, its flag and the receive window that the transport stream limit already counts (section 3.4). A
   client that does not read cannot make the node buffer more than that window.
7. **What lands, and when the flag is set.** The flag is set after the store commit of a blob that a read would now return:
   a `Put` that stored a new blob, a replica `Put` that stored a new blob (a node notifies for what lands on it, whether
   the client wrote it there or a replica brought it), and a `PutIntro`. A `Put` of a blob the node already holds, a
   confirm and a refusal set nothing. The answer to the writer does not depend on whether a stream exists: the flag is set
   by a one-permit wake-up after the answer is formed, so the writer learns nothing about the presence of the reader
   (compare ADR 0015 section 2.1: the answer is the same whether or not a listener waits).
8. **Authorisation ends with the registration.** The node closes the notify stream of a mailbox when its registration is
   removed or replaced (the rotation of ADR 0021 section 2.6.1), and the stream of an intro queue when the queue is closed:
   the device it belongs to is revoked and the queue of that key is purged (ADR 0025 section 10). A temporary linking queue has no
   stream: its key signs only three proofs (ADR 0025 section 2.1), so a subscribe for it is answered with status `0x01` like any
   unknown queue, and `CloseLinking` has no stream to close. The proof is checked once at the subscribe; nothing else the stream carries
   needs it, because a notice names no mailbox and no blob.

### 2.3 The client

1. **Subscribe, then read once.** After the status `0x00` (which the client answers with its alive byte) the client reads once
   at once, whatever the stream said, because a blob may have landed between its last read and the subscribe (no lost
   wake-up). Then it waits for the next notice and reads on each notice, repeating the read while the answer is full (as a
   round does today).
2. **The 500 ms floor binds every read.** A read, whatever starts it (a poll, a notice, the read at the subscribe), starts at
   least 500 ms after the start of the last read of the same source. A notice that arrives inside the floor waits for its end and
   gives one read, however many notices came (they coalesce); the first notice after an idle period is read at once, so the
   latency of section 3.1 is unchanged. ADR 0021 section 2.0 ("at least 500 ms between two reads") therefore still holds: a node
   that writes `0x01` without pause, or a writer that lands blobs without pause, cannot make the client read faster than the poll
   would.
3. **None while idle.** A client with an up stream makes no request while nothing lands: heartbeats are frames of the stream, not
   reads. A blob that lands without a notice (a node that does not set the flag on some path) is a defect of the node, which the
   tests of the node side pin path by path, not a case the client covers with a timer.
4. **The wait of `Receiver::receive` and `Invitation::next_event`** (the callers that loop over reads for a caller-given
   interval, ADR 0021 section 2.0) is a wait for a notice while the stream is up, and the caller's interval while it is
   down. The floor of 500 ms stays and binds every poll, every re-subscribe and every read after a notice. `Invitation::next_event`
   reads a temporary linking queue, which has no stream (rule 8): its wait is always the caller's interval, on the timer that
   the linking handle gives it, and the floor binds it.
5. **The receiver reads in rounds.** The `Receiver` reads its two sources in one round, so a notice of either source starts a
   round of both, and the floor of 500 ms binds the round (stricter than per source, never faster). A source whose stream is up
   and whose answer was full is read again at the end of the floor with no notice, because the next page has none to wait for.
   A blob that was read and kept for a cause of this device, not of the node, is read again at the next notice or poll, not on
   a timer of its own. A round may span several calls of `receive`: a window that ends leaves the read that is out with its
   connection, the next call goes on with that read, and a source that has its outcome is not read again before the round is over
   ([ADR 0021 section 2.14](0021-mailbox-write-permission.md#214-cost-per-write-on-the-node), "A read that outlives its call"). After 8
   messages in a row of the mailbox, or 64 while the last read of the intro queue failed, the next round reads the intro queue first. A
   notice of the mailbox that arrives while a round waits for the intro queue ends that wait and the mailbox is read again, inside
   the floor of rule 2; the read of the queue stays out. With the stream of the mailbox not up the wait ends in the same way after
   10 s. After a read for such news that took over 15 s in a round in which the queue has not ended, or when a read of the
   queue got no end in its 60 s, the queue is read
   first and no news ends that wait. ADR 0021 section 2.14, "Which source is waited for", has every such state and its end.

### 2.4 When the stream is down: the fallback

The state of each source of the client is in the table; the rows are the whole behaviour.

| State | Meaning | Reads | Leaves when |
|---|---|---|---|
| Down | No stream, or the last one ended | Polling, as before: the caller's interval, never below 500 ms (1 s for the command line and the desktop client) | A subscribe is attempted; see Subscribing |
| Subscribing | Stream opened, nonce read, subscribe written, status not read yet | The SDK awaits the attempt on the one connection of the source, so no round of the receiver starts while it runs, at most the 30 s of this row (the bound of a slow read); polling resumes at once when the attempt ends in Down | Status `0x00`: Up. Status `0x01` or `0x02`, a stream error or no status in 30 s: Down |
| Up | Status `0x00` read and answered, frames arriving | Reads only after a notice, plus the one read at the subscribe | The stream ends, a frame is not `0x00` or `0x01`, no frame for 60 s, or the connection closes: Down |

- **Re-subscribe.** From Down the client attempts a subscribe after one poll interval, then waits twice as long after each
  attempt that ended in Down, at most 30 s (the longest pause of the desktop client today, and the heartbeat). A success
  resets the wait. An attempt costs one stream and, if the node cannot take it, one refusal; a client never attempts below the
  500 ms floor.
- **A node without the protocol.** If the negotiation says the protocol is not supported, the client does not attempt again
  on that connection: it polls until the connection is made again. An older node thus costs one failed negotiation per
  connection.
- **A refused or denied subscribe** leaves the poll running, which still reports an unknown mailbox the way it does today
  (the desktop client pauses and reads again, as after any other failed read).
- **Fallback interval.** It is today's interval, unchanged, so that nothing gets slower than it is now when the push is not
  there: a client of this ADR is never slower than a client of the poll. It is not lowered either: the floor protects the
  node.

### 2.5 What the node learns, beyond polling

| Fact | By polling | By the stream |
|---|---|---|
| The IP, the connection, the mailbox id (or the intro queue key) and the proof of the key | Every round, in `Challenge` and `Get` | Once, at the subscribe, and for as long as the stream stays; the same facts |
| That the client is online | Every round, to the granularity of the interval | By the life of the stream, and each heartbeat and alive byte every 30 s: the same fact, coarser while idle |
| When a blob landed | At the `Put` itself (the node stores it) | The same moment; nothing new |
| That the client received a notice and when | Not shown, the next read comes at the next round | Shown as the next alive byte or read after the notice. The node already sees every read, so this adds only the reaction time of one client to one notice |
| Which blob, how many, from whom | Not told | Not told: a notice is one byte |
| The account behind an intro stream | At the intro read, per round | At the subscribe, for the life of the stream: the class N connection names the account for as long as it stays, as it does under a poll that never lets the connection go idle |
| That a mailbox and an account belong to one reader | Shown within the interval: the round after a returned intro reads the mailbox, and the own mailbox node sees that read | A notice of either source starts a round of both (section 2.3 item 5), so the own mailbox node sees a read at the moment an intro lands. Anyone can send an intro and knows when it lands, so a node that hosts mailboxes and sends intros to candidate accounts sees which mailbox is read within the round trip; the class N node is not needed. Inside the exclusion below |
| Whether the node holds a given mailbox id | Not told (the stand-in key gives a read of an unknown id the work and the answer of a bad proof) | Not told: the same rule for the subscribe (rule 3 item 3) |

**Not protected: the exactness of the arrival time.** A network observer sees one small frame to the client at the moment a
blob lands, and small frames every 30 s. With the poll it saw a request and a padded answer in every round, and the size of
the answer showed an empty mailbox from a full one. The difference is the exactness of the time: with a notice the arrival time
is exact (within the path delay), with the poll it was known to within the interval. One vantage learns only a sharper time of a
fact it already had (the node: the landing; the reader's link: the answer within the interval); linking a sender to a reader by
time needs the sender's end and the reader's end together (the row above is that case: the own mailbox node and an intro sender, which can be one party). That is the global-observer exclusion that the threat model states
under "Not protected in v1" (section 2.1), the same one the held `Listen` has (ADR 0015 section 2.1); this ADR does not narrow it
and adds no other fact. The notice is not delayed or batched to hide it, because a delay is the latency this ADR removes and a
constant-rate stream is the polling load it removes.

## 3. Comparison with the poll

The counts are derived from the code and this ADR by counting messages; **nothing in this section was measured**. The
measurement is part of the work in section 5: the send-to-display time of a message and the requests per minute of an
idle client on real nodes in local containers, reported with the method.

### 3.1 Latency

| | Poll at 1 s (command line, desktop) | Poll at 500 ms (SDK floor) | Notice |
|---|---|---|---|
| Wait for the next look | 0 to 1 s, 0.5 s on average | 0 to 0.5 s, 0.25 s on average | none: the node writes the notice after the commit, half a round trip to the client (up to one more round trip if the previous frame is still unanswered) |
| Then | `Challenge` and `Get`: 2 round trips | the same | the same 2 round trips |

The saving is the wait of the first row less half a round trip, between 0.25 s and 1 s per message on a link where the
round trip is far smaller. The read after the notice is the same two round trips and the same answer; the floor of
section 2.3 item 2 only delays a second notice that follows a read within 500 ms.

### 3.2 Node load per idle source

A source is one mailbox or one intro queue (two per client where it reads both, on two connections).

| | Poll at 1 s | Poll at 500 ms | Notify stream |
|---|---|---|---|
| Requests per second | 2 | 4 | 0 |
| Signature verifications per second | 1 | 2 | 0 (1 at the subscribe) |
| Frames per hour, node to client | not applicable | not applicable | 120, and 120 alive bytes the other way |
| Held state | none | none | one stream: a task, a flag and its transport window |

At its connection cap of 118 a node whose clients all poll at 1 s serves 236 requests and 118 signature verifications per
second with nothing arriving. With 59 of them on notify streams (the cap) and 59 polling, it serves 118 requests and 59
verifications and writes about 2 frames per second. The held state is bounded by the caps of rule 5; the cost of the poll is
bounded by nothing but the number of clients.

### 3.3 Battery on a phone

Counting the radio wake-ups the client causes while nothing arrives, for a client that reads two sources: the poll at 1 s is
3 600 rounds an hour, 14 400 request and response pairs (28 800 at 500 ms); the two streams are 240 frames and 240 alive bytes
an hour, 240 exchanges. That is about 60 times fewer wake-ups at 1 s and 120 times at 500 ms. The count is not an energy
measurement; none can be made before a mobile client exists. **A suspended app** has no connection, so there is no stream
and no push while the operating system holds the app suspended: when it wakes, the state is Down, the subscribe is
attempted and the one read at the subscribe finds what arrived. Delivery while suspended is the job of the platform's
push service (APNs, FCM), which this ADR does not use: it would tell a third party the time of every message of every
user, so it needs its own decision before any mobile client.

### 3.4 Memory and connection use of the node: the transport term does not grow

Every connection may now hold one more stream, so `V` goes from `2 x cap + 4` to `2 x cap + 5` (12 to 13 at the default cap of
4), and a connection holds in receive windows up to one more stream's bound, 801 312 B on TCP and 917 632 B on QUIC (the `H`
and `H_q` of threat model section 2.9, "transport receive windows"). At the old default of 128 connections that is 97.8 MiB
(TCP) and 112.0 MiB (QUIC) more, which would leave a 2 GiB host about 88 MiB (about 32 MiB with QUIC on) for what the sum of
ADR 0021 section 2.14 leaves out, against about 186 MiB (144 MiB) today and the 144 MiB that the threat model already calls too
little. The defaults must keep fitting the host they are sized for, so the term is held where it was:

- **The mechanism.** The default of `--max-incoming-connections` falls from 128 to **118**. The streams a node holds in
  windows are `connections x V`: `118 x 13 = 1 534`, no more than `128 x 12 = 1 536`. In bytes (computed): TCP
  `1 534 x 801 312 B` = 1 229 212 608 B, against 1 230 815 232 B before; QUIC `1 534 x 917 632 B` = 1 407 647 488 B, against
  1 409 482 752 B. The term of one `yamux` data frame read before the window check, up to 1 MiB per connection, falls from 128
  MiB to 118 MiB. Every other term of ADR 0021 section 2.14 that grows with established connections falls with them, and the
  handshake pool (`--max-pending-incoming`, 128) is unchanged, so no term of the sum grows and the sum and the room of a 2 GiB
  host stay as the threat model states them.
- **The re-based caps.** The notify caps are halves of the new connection numbers (rule 5): 59 per node, 8 per base prefix and per /48, and 29 per /32.
- **The cost.** A node admits 10 fewer established connections (8 %). An operator who raises the default back to 128 pays the
  97.8 MiB (112.0 MiB on QUIC) and the node guide states the per-connection figure of 13 streams for the sum of "Memory a node
  needs".
- **The residuals that use 128.** The established slots take 8 source prefixes to fill at 16 each (7 x 16 = 112 < 118, 8 x 16 = 128 >=
  118), as before; the eight-prefix read-budget residual of section 2.9 falls to `118 x 4 x 262 312 B` = 123 811 264 B, below the
  read budget of 134 217 728 B. The node side restates every number of section 2.9 that names 128, with the pins of its tests.
- **The client.** `Vc` 3 changes the client connection bound of section 2.9 ("transport receive windows of the client connection") by the same formula: per TCP connection `3 x 801 312 B + 1 MiB` = 3 452 512 B (3.29 MiB), per QUIC connection `3 x 917 632 B` = 2 752 896 B (2.63 MiB); at the 260 connections of that residual (64 x 3 + 3 + 64 + 1, ADR 0021 section 2.14) 897 653 120 B (856.1 MiB) on TCP and 715 752 960 B (682.6 MiB) on QUIC, against 1 054.8 and 910.1 MiB for the same 260 connections at `Vc` 4 before the stream. It is reached only if the user's own nodes are hostile, as there.

The figures are computed here from those of the threat model; the tests of the node side re-derive them.

### 3.5 The browser

The notify stream is an ordinary libp2p stream, so it runs on every transport the client has. A browser reaches a node only
through WebRTC-direct (ADR 0005, W5 and G2; not built); the protocols of this ADR run on it unchanged, with the 30 s
heartbeat. If gate G2 ends in the node's own WebTransport endpoint, they run on that. A secure WebSocket to the node stays
rejected (ADR 0003 section 5, item 5), so there is no second push channel for the web. Two things are not decided here
because they cannot be before the transport exists: the cost of one more WebRTC data channel per connection, and the timers
that a browser slows in a hidden page (the dead-stream check may run late there, which delays the switch to polling and
never delivery). Until the web transport exists the web client has no push, and nothing in this ADR is needed of it.

## 4. Security

### 4.1 Checklist

- **Input limits.** The first read of a stream is the subscribe, a fixed layout whose length is known from the protocol id (96
  or 97 bytes for version 1), read exactly and within the wait of rule 5; nothing is parsed. Everything after the status is one
  byte, read one byte at a time, and any other value than the two defined ends the stream. The client's bytes are bounded by the
  node's frames (rule 4), so no client can make the node read or wake without limit.
- **Authorisation.** Only the holder of the key behind a registration gets a stream for it. The proof is bound to the node
  (its `PeerId`), to this stream (the nonce the node drew) and to the mailbox (its id), under a domain of its own. A proof
  made for a read cannot open a stream, a proof made for a stream cannot read, and a proof for one stream is useless on
  another because the nonce differs; the node keeps no state to check that.
- **No oracle.** An unknown, removed and badly signed subscribe do the same work, by the stand-in key, and get the same status;
  a landing answers the writer the same whether a stream exists.
- **Resources.** Rule 5. The slots are bounded per connection, per mailbox, per prefix and per node; no limit is keyed by
  the `PeerId`, which costs a key generation (ADR 0018 section 3.2). The traffic of a stream is bounded by rule 4 and the reads
  it causes by the floor of section 2.3 item 2.
- **Secrets.** The client signs with the mailbox key (or the device key) in the same places and the same typed holders as
  the read; the stream, the nonce and the proof carry no secret and are not logged. No key is derived and no randomness is
  drawn except the node's nonce.
- **The path.** The stream runs only where the reads of its source run (rule 1), so it never gives a node the reader's address
  together with a mailbox id that the request path hides from it.

### 4.2 Residuals and what is not protected

- **Not protected: the exactness of the arrival time.** Section 2.5. It is inside the global-observer exclusion of the threat
  model ("Not protected in v1"), not a residual of a bound.
- **Notify slots held by an attacker (availability of the push only).** An attacker with registered mailboxes in eight IPv6 /48s
  in at least three /32s (8 notify streams per /48, 29 per /32: 7 x 8 = 56 and 2 x 29 = 58 are below 59, computed), or in eight IPv4
  addresses (8 each), holds the 59 notify slots of a node, and clients refused with
  `0x02` poll as before. It holds connection slots that the connection limits already let it hold, no more, and it must
  answer every frame within 60 s. No message is lost or delayed beyond the poll. Closer: the distributed denial-of-service
  run work before Gate M5, which measures the held-connection cases of threat model section 2.9; the half share of rule 5
  is the narrowing today.
- **Receive windows.** Section 3.4: the node's transport term does not grow at the defaults; the client's ceiling falls with `Vc` (3 against 4 before the stream); the closer is the same run as the transport-window residual of section 2.9.

## 5. Consequences

- **Work.** The implementation is, in this order: the two signing constructions in `pigeon-crypto`; the fixed layouts, the
  frame codec and the stream behaviour in `pigeon-proto` and `pigeon-net` with their fuzz target; the node side; the client
  side and the SDK receiver; the command line; the desktop client. The node side and the SDK carry the two measurements of
  section 3.
- **The stream layer is our own `NetworkBehaviour`**, one implementation for the node and the client, in `pigeon-net`, with
  the two protocols. No third-party stream crate: the available one, `libp2p-stream` 0.5.0-alpha, hands the application a
  `PeerId` and a stream only, with no connection id and no remote address, so a per-connection and a per-prefix cap cannot be
  enforced exactly (a client `PeerId` may hold 4 connections), and its inbound channel drops a stream when it is full, so a burst
  of notify streams would drop honest subscribes before the node saw them. The own behaviour has a handler per connection that
  counts the connection's notify streams before reading a byte,
  knows the connection id and the remote address, and runs on every transport the client has. It needs no keep-alive of its own:
  the swarm keeps a connection open while a task holds one of its streams (`libp2p-swarm` counts live streams), so an accepted
  stream keeps its connection alive, and the node drops every other notify stream: a second one on the connection at once, one
  that did not pass the subscribe when the wait of rule 5 ends, and one it refused after its status. It adds no dependency.
- **Edits that the build makes with the node side:** ADR 0021 section 2.0 ("Reading the own mailbox": the 500 ms floor binds
  every read, the fallback and the notice reads alike; the default of `--max-incoming-connections` is 118; the notify caps),
  ADR 0013 row 12 (the purpose list gains the notify nonce), the node guide (`--max-notify-streams`, the 118, the memory
  sentence of section 3.4), the transport tests that pin `V`, `Vc` and the default, the tests that pin the caps of rule 5
  (per connection, per mailbox with the replace rule, per prefix, per node, the status bytes), `constant_work.rs` (the subscribe
  cases) and the threat model rows that this ADR adds (written with it) with the numbers of section 2.9 that name 128.
- The `ADR 0001` registry gains four rows with the code: `pigeon.mailbox-notify.v1`, `pigeon.intro-notify.v1` and their `v2`
  strings when the proofs they copy move.
- A message's latency to display falls by the wait of the poll (section 3.1); the idle load of the node and the wake-ups of a
  phone fall by one to two orders of magnitude (sections 3.2 and 3.3, derived). A client that cannot get a stream behaves as
  before.

## 6. Alternatives rejected

| Alternative | Why not |
|---|---|
| Keep polling, with a shorter interval | The floor exists because the node's load is linear in rounds per second per client; going below 500 ms trades the node for latency and never reaches zero wait |
| A long poll, a held request on `/pigeon/mailbox/1` as `Listen` of ADR 0015 is | It holds one of the 4 request streams of the connection, needs a signed `Challenge` and request at every end of the poll (two request tokens about every 25 s, a signature verified each time), and answers with the notice and the blob in one message, so a notice cannot be one fixed byte. The same load per idle client as the stream at 25 s, with a heavier unit and the request stream cap shared |
| A topic per mailbox on libp2p pub-sub (gossip) | The topic is the mailbox id, so every peer that relays the topic learns which mailbox gets traffic and when; a notice is meant for exactly one connection to one node |
| WebSocket, or Server-Sent Events, to the node | A second transport and a second port beside the libp2p stack; ADR 0003 section 5 item 5 rejects a WebSocket for the browser. A libp2p stream is already authenticated, encrypted and gated |
| The platform push services (APNs, FCM) | A third party learns the time of every message of every user; a central point. Not used; see section 3.3 |
| A notice that carries the digest, a count or the sender | A count tells the node and an observer how much arrived; the sender is in the clear envelope header until the sealed sender is built; the digest lets the client skip the read, which breaks the rule that reading is the only proof of the right to read. The read is two round trips either way |
| A notice per stream with no authentication (the mailbox id alone) | Whoever knows a mailbox id would learn its arrival times; the id is not secret from the sender it is given to |
| Quantised or cover notices to hide the arrival time | Quantising adds the latency this ADR removes; a constant-rate cover stream costs the polling load and battery that it removes. Neither stops a global observer (section 4.2) |
| A safety poll every heartbeat while the stream is up | It keeps the poll that this design removes, shows the observer a request on a fixed beat, and covers a defect that tests pin path by path (section 2.3 item 3) |
| Resuming the stream with a stored position (a sequence number in the notice) | A count in the notice; the read after the subscribe already finds whatever the stream missed |

## 7. Open points

- **The values of this page** (one stream per connection, mailbox and intro queue; half the prefix share per source prefix;
  half the connections per node; the default of 118 connections; the heartbeat of 30 s; the answer time of 60 s; the subscribe
  wait of the challenge validity; the re-subscribe pause from the poll interval to 30 s) are decided by this ADR when it is
  Accepted; each carries its basis in rule 4, rule 5, section 2.4 or section 3.4. No code fixes one differently.
- **The web.** Section 3.5: the cost of a data channel and the timers of a hidden page are measured when gate G2 is.
- **Mobile.** Section 3.3: background delivery needs its own decision before the first mobile client.
- **The `v2` lengths.** The exact lengths of the two `v2` subscribes are the field lengths of the read proofs that ADR 0032
  and ADR 0012 R17 fix; this ADR states the rule, and the build of those proofs writes the numbers.

## 8. Sources

- `crates/sdk/src/messenger/receiver.rs` and `receiver/notice.rs` (the round, the wait, `MIN_RECEIVE_POLL_INTERVAL`),
  `crates/libp2p-client/src/notify.rs` (the stream of a connection), `crates/net/src/transport.rs`
  (`transport_stream_limit`, `CLIENT_STREAM_LIMIT`), `crates/node/tests/integration/constant_work.rs`,
  `crates/proto/src/mailbox_v1/limits.rs` (the read requests whose proofs the subscribes copy).
- [ADR 0021](0021-mailbox-write-permission.md) sections 2.0, 2.4, 2.4.1, 2.5, 2.6.1, 2.7, 2.12.1, 2.13.1 and 2.14;
  [ADR 0018](0018-client-peer-id.md) sections 3.1 and 3.2; [ADR 0015](0015-call-signal-path.md) sections 2.1 and 2.5;
  ADR 0012 R17, ADR 0013 row 12, ADR 0025 section 10, ADR 0032, [ADR 0003](0003-private-network-transport.md) section 5,
  [ADR 0005](0005-web-client.md) W5 and G2.
- [Threat model](../security/threat-model.md) sections 2.1, 2.9 and 2.12.
- RFC 4787 (REQ-5), the idle life of a UDP NAT mapping.
- libp2p-stream 0.5.0-alpha, crates.io release (`control.rs`, `shared.rs`), read 2026-12-11: why it is not used (section 5).
