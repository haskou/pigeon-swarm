<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0038 — Client access to the networks of a node: one network per connection, stores of its own for each network, one answer for a network that is not there

- Status: **Accepted** (2026-12-23). Built. The proof of an account on a connection and the membership check are
  [ADR 0039](0039-account-proof-on-a-private-connection.md).
- Custom construction: **yes, three, not cryptographic, for external review.** The network scope of a connection, the
  empty set with the refusal floor, and the refusal from memory. No library does any of them.
- Spec: sections 4.2 (networks), 4.5 (limits of a node) and 3.6.4 (usernames).
- Related: ADR 0003 (private networks), ADR 0014 (directory), ADR 0021 sections 2.3 (mailbox admission), 2.7 (intro
  queues), 2.13 (connections) and 2.14 (cost and memory), ADR 0025 and ADR 0026 (linking), ADR 0030 (usernames),
  ADR 0031 (key files and instance names), ADR 0036 (notices).
- Date: 2026-12-23

## 1. Context

A node runs an instance for the public network and one for each private network of its owner. Its clients reach all of
them through one endpoint: one address and one `PeerId`. Two questions follow.

- **Which network is a request for?** There was no answer on the wire. All records and mailboxes of a node lay in the
  same three files, so a record of a private network would have been served to anybody who asked for it.
- **What does the node say about a network that it does not serve, or that the asker is not in?** The id of a private
  network is not a secret: the `IdentityDoc` of each member lists it in the clear and any public node serves that
  document to anybody. An outsider therefore knows the id and who claims to be in the network. Hiding the id protects
  nothing. Only an equal answer does.

## 2. Decision

### 2.1 One connection serves one network, for its whole life

A connection that says nothing is in the public network. `OpenNetwork` on `/pigeon/directory/0` names another one.

| Message | Field | Form | Cap of the whole message |
|---|---|---|---|
| `DirectoryRequest` 9 `OpenNetwork` | 1 `network_id` | bytes, 1 to 255, compared byte for byte | 261 = 1 + 2 + (1 + 2 + 255) |
| `DirectoryResponse` 9 `OpenNetwork` | none | always the same empty body, served or not | `MAX_SMALL_RESPONSE_BYTES` (128) |

- **First and once.** `OpenNetwork` is the first request of its connection. After any other request, after a notify
  stream, or a second time, the node closes the connection. The client waits for the answer before it sends anything
  else: a request that overtakes it is a request in the public network.
- **Some dropped requests decide nothing**: a request (not a notify stream) over the rate of its connection, a directory
  request over the read budget, and one whose stream fails before the node read it. `OpenNetwork` after it is taken. Every
  other request puts the connection in the public network, whether it is answered or not: also one that finds its job class
  full, a `Register` over the rate of its source, a notify stream that the node does not take, and a mailbox request over
  the read budget, which is answered `INTERNAL`. An `OpenNetwork` that is dropped leaves the connection in the public
  network, so a client that got no answer to it closes the connection and sends nothing more on it.
- **One network, one spelling.** The id of the public network is the six bytes `public` (`PUBLIC_NETWORK_ID` of
  `pigeon-proto`), and no connection opens it. The public id, an empty id, an id over 255 bytes and a message that is not
  canonical protobuf are answered `INVALID`, and then the node closes the connection. A node does not start with
  `--private-network 7075626c6963`.
- **The answer says nothing.** The node answers `OpenNetwork` without looking whether it serves the network.
- **The class of the connection does not change.** `OpenNetwork` names no account, so a class U connection of ADR 0021
  section 2.13.1 may send it and stays class U.
- **The username requests name no network.** `PublishHandle`, `LookupHandle` and `SearchHandles` are for the network of
  the connection. The signed `HandleEntry` keeps its own network id, and the node refuses an entry whose id is not that
  of the connection.

A field in each request was refused: there are 21 bodies, and one forgotten field would read the public store in
silence. A protocol name for each network was refused: the protocol list tells every dialer which networks a node has.

### 2.2 One set of stores for each network, and one empty set

A **set** is the directory records, the mailboxes and the intro queues of one network, with the services, the counters
and the intro limiter over them. The public network has one, each private network that runs has one, and the node has one
more, the **empty set** E: opened by the same function, with every admission closed, so that nothing is ever stored in
it. A connection is routed to a set. No code answers for a network that is not there.

| Set | First `IdentityDoc` from a client | New mailbox | Linking | Stored bytes |
|---|---|---|---|---|
| Public | by `--allow-new-identities`; it must list `public` | by `--mailbox-admission` | served | what the private networks leave, at least half |
| Private network N | never (`REGISTRATION_CLOSED`) | with an admission token, up to `--private-max-mailboxes`; none without the flag; never open to all | `DENIED` | 1/8 of each limit |
| Empty set E | never | never | `DENIED` | none |

The requests have three kinds. The match that sorts them has no catch-all arm, so a new request does not compile until
it has a kind.

- **K, held by a mailbox key:** `Register`, `Challenge` for a mailbox read, `Get`, `Put`, `ConfirmMailbox` and the
  mailbox notify stream. The key names no account.
- **G, for the members:** every other directory request, `ReserveIntro`, `PutIntro`, `Challenge` for an intro read,
  `ReadIntro`, `ConfirmIntro` and the intro notify stream.
- **Linking:** `PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking`, `ConfirmLinkingIntro` and `Challenge` for a
  linking close.

| Connection that named N | K | G | Linking |
|---|---|---|---|
| N is not served, is closed (2.5), or has no key file | E | E | E (`DENIED`) |
| N is served, and no member of N is proven on the connection | set of N | E | E (`DENIED`) |
| N is served, and a member of N is proven on the connection ([ADR 0039](0039-account-proof-on-a-private-connection.md)) | set of N | set of N | E (`DENIED`) |

A connection of a `--peer` that named a network has no replica treatment there: a `--peer` is a peer of the public network.
Its `Put` with the replica flag is `INVALID` for every id alike.

An outsider gets the same bytes in the first two rows because the same code gives them. Two conditions make the K column
true:

- The mailbox admission of a private network is never open: an open one would answer `Register` with a success and give
  the network away. The table in memory (below) refuses the same request before that rule is asked, so either one holds
  the refusal. A test of the configuration holds this rule by itself; the comparison of the answers turns red when both
  are gone.
- Every publish is in G: anybody can fetch the public records of an account and send them to N, and "stored" or "stale"
  would tell that N is there. The comparison of the answers turns red without this rule.

**A stranger is refused from memory.** Only a request whose proof verified under a key that N holds, that carries a
live admission token of N, or that comes from a proven member, reaches the files of N. The members are in a table of their
own (ADR 0039). Every other K request is answered from a table in the memory of the
node: it reads no file and waits for no write of a member. The set of each private network and E keep that table. The
public set does not: there is nothing to hide in it.

The table holds the registration of each mailbox and the hash of each admission token with the time it expires at. It
refuses or passes on, and never admits.

- `Get`, `Put`, `ConfirmMailbox` and the mailbox notify stream take the registration from the table and check the proof
  under it. An unknown mailbox and a bad proof end there.
- `Register` checks the signature first. A mailbox that the table does not hold, with no token or with one that the table
  does not hold unexpired, is `REGISTRATION_CLOSED` there. So an old record of a removed mailbox gets that answer, as in E,
  and not the `DENIED` of the public network.

The table is made from the file at each start and follows it: a change goes in under the lock of the store, after the
transaction committed and before the lock goes. It is never ahead of the file.

| Event | File | Table |
|---|---|---|
| the set opens | read | every registration and token, with room for the most mailboxes of the network; a row that does not decode closes the network |
| `Register` stores a new mailbox | the row in, the token out | the same |
| `Register` replaces the record | the new version | the same |
| `Register` repeats the record | no change | the held record is written again, which heals the next row |
| the commit answers an error | not known | no change; the retry repeats or stores |
| a mailbox is removed | a tombstone | the record out |
| a token expires | the row stays | judged by the time of the request |
| a token is revoked beside the node | the row out | it stays until its next use, which the store refuses |
| a token is issued | the node is stopped: the command takes the lock of the data directory | read at the next start |
| a crash | rules | made again from the file |

Its lock is held for one look-up or one change, never while a file is read, a signature checked or a hash made. ADR 0021
section 2.14 has the bound of its memory.

Only a request with a key, a token or a proven member account of N reaches its files, so a failure of a file is told to
that holder alone, as `INTERNAL`.

**Members and places.** A private network takes no first document from a client. The owner brings an account in. An
account that the owner added **holds a place** in the set of N, as an account that published its first document on an open
node does: the decision of the owner is its admission. So a member can publish new versions of its records and a username
in N within the limits of ADR 0030, while an account whose records are in the set for another reason holds no place and is
refused before any signature.

`pigeon-node network-member add`, `remove` and `list` with `--network` are the decision of the owner. They run beside the
node, on `directory.db` of N, and make no file. A file with other tables than this node writes is refused and stays as it
is, as at the start (section 2.5): the open of the stores would make a lost table new, and an empty one has forgotten the
version floors and the revoked keys.

- **The person makes the file** with `pigeon-cli join-network`. The command signs the next `IdentityDoc` of the account with N
  in it, publishes it at the node of the account in the public network and writes it with the newest `DeviceList`
  of the account that the device knows. N is public from then on, as every network of a document is. The device keeps the document before it sends it: a
  command that failed is run again and signs no second document for one version. The device signs nothing while the node
  serves a list that the device does not follow, while the list it keeps leaves out a revocation it knows, or when the
  account removed the device. The command asks for no second password: it only adds a network, and the owner still
  decides who enters. Two devices that use different public nodes can sign two documents for one version; each lists only
  its own network until one device sees both.
- **`add`** takes a file with the signed `IdentityDoc` and `DeviceList` of one account: for each, in this order, its length
  in 4 bytes (big-endian) and its wire bytes, 1 to 65 520, and nothing after them. Both go through the code of a publish.
  The document must list N. The count of the places, the place, both records and the row that tells the node (ADR 0039
  section 2.3) are one write transaction: two commands cannot both take the last of the 28 672 places, and a crash leaves
  no half member. An account that holds a place already gets the later records. A refusal stores nothing, but for the
  list of a member, as a publish does (ADR 0014 section 2.4.1): a refused list leaves its revocations, and a list beside a
  document that is older than the stored one is judged by the stored one and taken, or leaves its revocations. The answer is
  still the refusal, and its text says what was stored. With a document that is not valid, has an older format, does not
  list N or is of another account than the list, nothing is stored; an account leaves N by `remove`. The file does not say who made it,
  nor whether its list is the newest: an old list has a real signature too. So both commands print the account id, the version
  of the device list and the number of active devices, and the owner compares the three with those that the person gives
  over another way. A file with an old list that is added all the same lets a revoked device in until the own-list check of
  an active device of the account (ADR 0025 section 10) reaches the node and sends the newer list.
- **`remove`** deletes the place and every record of the account in `directory.db`, in one write transaction. The access
  ends at the next request, because a grant is read from the file; an open notice stream of an intro queue ends at the look
  of the node (ADR 0039 section 2.3). The node has then forgotten the versions and the revocations of the account: it is
  added again only with a file made now, else an old list brings a revoked device back until the own-list check of an active
  device of the account that uses the network sends the newer one. An account with no such device stays with the old list.
- **The intro queues** are in another file, whose bytes the running node counts in memory, so no command touches them. The
  look deletes the queue of each device that a command revoked or removed. What is left: a change made while the node is
  stopped, or of an account or a device that is not in memory (ADR 0039 section 2.3), leaves the queue until it expires, at
  most `--intro-expiry-days` (30 at most), inside the intro share of N; so does a delete that fails, which the log tells. No
  revoked or removed device can read it.
- **The mailboxes** stay after `remove`: a mailbox names no account, and the node cannot link one to it (ADR 0021 section
  2.0). Who holds the key of a mailbox goes on using it, its place in `--private-max-mailboxes` stays taken, and no command
  removes it. A token that is not spent is taken back with `admission-token revoke`.
- **`list`** shows each place: the account id, whether its document still lists N, and how many devices are active. An
  account that left by a document of its own keeps its place in the count until `remove`.

The admission tokens of N are rows of its own `mailboxes.db`. `admission-token issue`, `list` and `revoke` take `--network`
and open that file alone, so a token of N opens nothing in another network. `issue` counts against
`--private-max-mailboxes` and keeps the lock of the data directory: a running node reads the tokens at its start.

### 2.3 The refusal floor

A set with rows and an empty one differ by some microseconds in an index read. No measurement in the code could take
that away, so the node hides it behind a wait. On a connection that named a network these answers leave at the first whole
multiple of **50 ms** (`PRIVATE_REFUSAL_FLOOR`) after the request arrived that is not before the end of the work:

| Class of answer | Waits |
|---|---|
| any answer to a G or a linking request that was not granted | always |
| the answer to `ProveAccess` | always |
| an answer to a K request that is not a success, the status of a notify stream included | always |
| an answer to a K request that is a success | no |
| `INVALID` for a message that does not decode, `INTERNAL` for one that finds no room | always |
| the answer to `OpenNetwork` | no: it is the same bytes and the same work for every id |

- The scope of the connection decides, never whether the network is served.
- No member waits for a success. A connection in the public network never waits.
- A waiting answer holds its stream. It holds no job slot, no share of the verification gate, no byte of the response
  budget and no lock of a database.
- On a busy node work can take longer than 50 ms. The answer then shows only the step in which the work ended, never the
  moment.
- A request over the rate of its connection is dropped with no answer, as in the public network, before the scope is read.

**Why a stranger is refused from memory** (section 2.2). Before that rule a refusal read the registration in the file of
the network. The mailboxes of a set are one database connection behind one lock, so a refusal waited for the writes before
it, and the empty set has none. Measured with that code (2026-12-23, release, Linux on x86-64, a node with 3 private
networks, the 28 kinds of request of an account that is not in the network, asked of the services without the wait):

| Members that write into the network without a pause | Refusals | Slowest | At or over 50 ms |
|---|---|---|---|
| 0 | 5 600 | 14.9 ms | 0 |
| 1 | 1 120 | 1.35 s | 47 |
| 2 | 1 120 | 2.16 s | 55 |
| 4 | 1 120 | 0.53 s | 77 |
| 8 | 1 120 | 1.58 s | 98 |

Each of the late ones told that the node serves the network.

**Measured with the table in memory** (2026-12-23, release, Linux on x86-64, a node with 3 private networks, on
a machine that ran other builds at the same time: load 18 to 24 over the last minute).

The work of a refusal, the same 28 kinds of request, 200 rounds of each beside each number of writers
(`client_networks::refusal_time`):

| Members that write into the network without a pause | Refusals | 99 of 100 under | Slowest | At or over 50 ms |
|---|---|---|---|---|
| 0 | 5 600 | 0.21 ms | 0.54 ms | 0 |
| 1 | 5 600 | 0.17 ms | 0.22 ms | 0 |
| 2 | 5 600 | 0.16 ms | 0.25 ms | 0 |
| 4 | 5 600 | 0.21 ms | 1.32 ms | 0 |
| 8 | 5 600 | 0.21 ms | 0.77 ms | 0 |

What a client sees (`client_networks::refusal_time::through_the_node`). 30 members write blobs of 262 144 bytes into the
served network and confirm them one after the other, with at most 14 confirms at once, so about 14 to 30 requests are on
the way for the 32 write jobs of the node (how many jobs ran at each moment was not counted); it served all 3 165 of them.
A stranger sends each kind that a mailbox key holds 400 times to the served network and 400 times to one that is not
there, in drawn order. A refusal is late when the client has it after 75 ms or more:

| Kind | Late only in the served network | Late only in the absent one | Late in both |
|---|---|---|---|
| `Register`, `Challenge`, `Get`, `Put`, `ConfirmMailbox`, notify stream: each | 0 of 400 | 0 of 400 | 0 of 400 |

A try that got no answer was sent again and is not counted. 0 of 400 does not exclude a rate under about 1 in 130. An
earlier run of the same day (load 20 to 27) had its slowest refusal at 1.90 ms, and 2 late refusals in five kinds, both
only in the absent network; it did not reach the notify stream.

With the registration read from the file again, the same measurement with 40 pairs is red: `Get`, `Put` and the notify
stream were late only in the served network in 40 of 40 pairs, `ConfirmMailbox` in 38. `Register` and `Challenge` stay at 0
there, because they do not take the registration on that way: `Register` has its own look at the table, and a challenge
reads nothing. So this measurement has no red control for these two. For `Register`, the test with the three files locked is
red when the table is not asked.

A `Put` of a small blob in the public network, 400 of them, waits for the same disk:

| Private network | Half under | 99 of 100 under |
|---|---|---|
| nobody writes | 41 ms | 296 ms |
| the 30 members write | 81 ms | 684 ms |

The last column depends on what else the machine writes, and does not show the effect of the load: other runs gave 0.16 s,
0.57 s and 2.5 s with nobody writing, and 0.19 s and 0.85 s under the load.

### 2.4 Files and shares

- **Files.** The public set stays in the data directory. A private network has the folder `networks/<instance>/` with the
  same three files, `directory.db`, `mailboxes.db` and `intro.db`. `<instance>` is the SHA-256 of the network id in
  lowercase hexadecimal, the instance name of ADR 0031 section 5.2: an id of 255 bytes fits no file name. E lies in
  `networks/none/`. A key prefix or a column in shared tables was refused: one forgotten `WHERE` mixes two networks.
- **Shares.** Each private network gets 1/8 of each limit of stored bytes: `--max-total-bytes`, the intro budget and the
  share of the usernames. That part of the intro budget has the floor of every budget, 16 MiB (ADR 0021 section 2.7.1), so
  a node with a private network needs a budget of 128 MiB: without `--intro-budget-bytes` it takes the larger of that and
  1/16 of `--max-total-bytes`, and a given value under it refuses the start. At the defaults (1 GiB) the budget is 64 MiB
  without a private network and 128 MiB with one, of which the public network keeps 112, 96, 80 or 64 MiB beside 1, 2, 3 or
  4 of them. The public network keeps the rest. The node does not start when that is under half, so at most
  four private networks; at the defaults the share of the connections (ADR 0003) allows three. The shares are fixed: with a
  common limit, "quota exceeded" in N would tell that somebody else fills the node.
- **Mailboxes.** `--private-max-mailboxes <network id>=<n>` is the most mailboxes of a private network. It has no
  default. Without it the network takes no mailbox. A number that leaves a mailbox less than its floor of 1 MiB of the
  share refuses the start.
- **Node-wide.** The byte budgets in memory, the job slots, the verification gate, the caps of the notify streams and the
  limits of the connections stay one for the node: there is one client endpoint.
- **Memory.** What grows is the page cache of SQLite: ADR 0021 section 2.14 holds the sum.
- **Names.** The log names a private network by `<instance>`. It is for the owner.

### 2.5 The state of a private network at the start and while the node runs

| State | Outcome |
|---|---|
| the folder is absent | it is made new in `networks/.new-<instance>/`, synced to the disk and then renamed, with one line in the log |
| the folder is there and a file is missing, unreadable, of another schema or damaged | the network is **closed** for this run: its clients get E, its private instance does not start, and one error names the path. Nothing is written to the folder, not even the log of the database that a stop left behind, with one exception: when a stopped node left a write to `mailboxes.db` or `intro.db` half done, SQLite takes that write back before it reads the file |
| a new folder cannot be made whole | as the row above: the network is closed for this run |
| `networks/none/` holds a row, or cannot be made or opened | the node does not start |
| a file of the public set is damaged | the node does not start, as before |
| a store of a private network finds damage while the node runs | the network is closed for its clients until the next start |
| a store of a private network fails for another reason | `INTERNAL` to who holds a key or a token of the network and to a member who proved his account, which means "ask again"; nobody else reaches it |
| `directory.db` holds more than 28 672 places (ADR 0039 section 2.4) | the network is closed for this run, as for a damaged file |

A missing file is never made new. A new file would forget the version floors, the revoked keys and the confirmed
messages, and old signed records would be taken again.

A network with no running private instance is not served to clients either: without its sealed key file (ADR 0031) it
gets no folder and no set.

## 3. Consequences

- A record, a mailbox or a username of one network cannot answer a request of another: they are in other files, behind
  other services.
- A person who holds mailboxes in several networks opens a connection for each. ADR 0021 section 2.13 asked for that
  already.
- `--served-network` is gone. The public set takes a first document that lists `public`; a private network comes only from
  `--private-network`. On a node that takes no new identities, an account that holds a place can still publish a username
  in the public network.
- A refusal in a private network takes at least 50 ms. No honest client waits often: a member gets successes.

What stays open:

- **How busy the node is shows in every network.** A refusal that takes longer than 50 ms says that the node has much to
  do, for every id alike. A `Put` in the public network waits for the same disk as the writes of a private one, so who asks
  often sees that something is written on this node, not where. The bound is the job slots: at most 32 write jobs at once.
  Somebody who already knows when the members of N write could match the times. A network whose place must stay hidden
  gets a host of its own.
- **One endpoint for all networks.** The members of a private network see the same address and `PeerId` as the clients of
  the public one. The threat model says what that tells them (section 2.1, "Private networks on one node, client side").
- **A device that is not listed yet** cannot prove an account: a new device in linking and a recovery. The client names the
  public network for all of their connections of class N. ADR 0026 section 1.2 says what is open there.
- **A deleted folder comes back empty** and forgets its floors, as a deleted public file does. Only who can write the data
  directory can do it (ADR 0031, residual R3).

## 4. Proof

The client names the network at each connection it asks for, with no default. The tests of the client library list, for each
call that asks a node, the connections it opened with their network: in a private network all of them name it, also when its
nodes refuse. Against a node that a test scripts, `OpenNetwork` is the first request of a connection, and one that gets no
answer closes the connection with nothing more sent.

The node tests hold the routing table and the three equal answers for every request kind and both notify streams, the same
answers while another program locks the three files of the network and a member waits for them, each row of the table of
section 2.2, the moment of each class of answer under a paused clock for work that ends at, one below and one above a
multiple, each row of the table of section 2.5 with the files of the other
networks compared byte by byte, and the shares with one network full while the others store. `pigeon-proto` holds the
caps at, one below and one above, and the fuzz target of the directory protocol starts from the new messages.
