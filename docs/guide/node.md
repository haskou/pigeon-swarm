<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Running a node

`pigeon-node` is the node of the public network, and of the private networks its
owner lists. Today it keeps mailboxes:
clients store end-to-end encrypted blobs in them for their owners. Registering,
reading and writing a mailbox are served on `/pigeon/mailbox/1` (see
[Mailbox registrations](#mailbox-registrations-and-the-database-schema) and
[Writing to a mailbox](#writing-to-a-mailbox)); identity records are served on
`/pigeon/directory/0`. The node never sees plaintext. A private network has its
own connections and its own stores, which no released client opens yet
(see [Private networks](#private-networks)). Swarm storage and
governance are not part of the node yet.

Build and tooling details are in [the developer guide](../dev.md); the
companion client is described in [the command line client](cli.md).

## What a node needs

- A binary (`pigeon-node`), or the container image built from the `Dockerfile`
  at the repository root.
- A writable data directory that only the node's user can reach: mode `0700`,
  owned by that user, in a parent directory that exists and that no other user
  can write (see [The data directory](#the-data-directory); the `Dockerfile` image and its volumes already are). The
  node keeps its mailbox database
  (`mailboxes.db`), the database of the identity records it serves
  (`directory.db`, protocol `/pigeon/directory/0`), the first messages of
  strangers waiting for their recipients (`intro.db`, see [Intro
  queues](#intro-queues)), its sealed key files (see [The node key](#the-node-key)) and its health status file
  (`node-status.txt`) there. When you store large objects, they are there too (`objects.db` and the folder
  `objects`, see [Large objects](#large-objects)).
- An operator key file: 32 random bytes in an owner-only file outside the data directory, made once with
  `pigeon-node operator-key create` (see [The node key](#the-node-key)). The node refuses to serve without it.
- Inbound reachability on the addresses it listens on.
- At least 2 GiB of memory at the defaults with QUIC off and no private network; private networks, QUIC or less memory
  need more memory or lower limits (see [Memory a node needs](#memory-a-node-needs)).

There is **no configuration file**. Every setting is a command-line flag with an
environment variable fallback (`PIGEON_...`); a flag wins over its variable.
Values are validated at startup, and the node exits with code 1 and a message
naming the flag when a value cannot work.

## The data directory

**The data directory is private to the node's user.** The node creates a missing data directory with mode `0700` (its parent must exist; no parent is created) and refuses to start, with a message that names the path and the fix, when another local user could reach it. The rule, checked at start and again by `pigeon-node health` (a refused directory is unhealthy even with a fresh status file, and `health` creates nothing):

1. The directory itself is opened without following a link and judged on the open descriptor only: a directory, owned by the node's user (`geteuid`), with no group or other permission bit (`mode & 0o077 == 0`; the same owner-only mask as the key files). An existing directory is never changed with `chmod`; a created one is set to `0700` on the descriptor, whatever the `umask`.
2. Every ancestor of the resolved path, from `/` to the parent, is owned by root or by the node's user, and is not writable by group or others (`mode & 0o022 == 0`) unless it has the sticky bit (`0o1000`, as `/tmp`). Every store reopens its file by path, so an ancestor that another user can write would let that user swap the directory after the check. The parent is resolved once (its links are followed) and the node uses the resolved path from then on; the directory itself must not be a symbolic link.
3. Every entry directly in the directory (one level) is owned by root or by the node's user, so a file planted while the directory was loose, such as a write-ahead log, a hot journal or a status file, does not survive a later `chmod 700`. A file (not a directory) with more than one hard link is refused too, because another user could have linked it while the directory was loose (on a host without `fs.protected_hardlinks`) and keep reading it, or write a node-owned file through its own name.

**The node's own secrets in it.** The node keeps its identity across restarts (see [The node key](#the-node-key)); the files are sealed under the operator key, so a copy of the data directory alone does not hold the key. One process works on a data directory at a time: the node takes an exclusive lock on it before it reads a key file or opens a database, and so does every command that reads a key file or opens a node database. Such a command takes the lock with a try that never waits and refuses with an "in use" error while a node serves or another command runs; only `health` (it reads the status file), `operator-key create` (it writes a file outside the data directory), `network-member` and `object` (they read no key file) take no lock of the data directory and run beside a serving node.

The data-directory check runs on Linux and macOS (one unix body); on macOS it also refuses the directory, an ancestor or an entry whose access list (extended ACL) may give access to others, since macOS checks such a list before the mode bits, or whose access list cannot be read; deny entries, such as the `everyone deny delete` of a home folder, pass. The message names the refused object, which can be a folder above the directory, and which of the two it is: use a private folder of your own, or ask the administrator of the computer. The node ships as one Linux image and opens its key files on Linux only; every other target, macOS included, refuses (the DACLs of Windows are not in `st_mode`) instead of checking nothing. The macOS check above has been proven on a real Mac, but the node has not been built and run natively on a Mac, and no macOS build is supported. Out of scope, as in the threat model (sections 2.3, 2.4 and 2.8): root and `CAP_DAC_OVERRIDE`, code running as the node's own user, and file systems whose mode comes from mount options (`vfat`, CIFS), which are trusted as the kernel reports them.

## The node key

The node has one identity key per network, and its `PeerId` stays the same across restarts. Today it serves one network, the public one. These files hold what it needs:

- **The operator key file** (`--operator-key-file`): 32 random bytes that you make once with `pigeon-node operator-key create`, which prints one line that names the file it made. The file is owner-only (mode `0600`, owned by the node's user, one name, a regular file, not a symbolic link, parent directory not writable by others), outside the data directory (also after links are resolved), 32 bytes long and not all zero; the node refuses to start otherwise, with a message that names the path and the fix and holds no key byte. `operator-key create` never overwrites a file. The setting takes a path only; there is no flag or variable that carries the key.
- **`node-secret.public.v1`** and **`identity.public.v1`** in the data directory: the node secret and the identity seed, each sealed with AES-256-GCM under the operator key (63 bytes plus the length of the plain value). A start with no file makes both, secret first, and writes each with an exclusive create. A start with only the secret makes the identity; a start with the identity but not the secret is refused, and so is every file that does not open: another operator key, any changed byte, a wrong size or header, a file named for another network, or a read error (a read error is never taken for "absent"). A refused start changes nothing on disk.

- **`node-proof.public.v1`** in the data directory: the proof of work of the identity key (9 bytes, in the clear: it is public and holds no secret; [ADR 0034](../adr/0034-node-peerid-proof-of-work.md)). It raises the cost of making many identities on the public network. The node grinds it once per key, off the loop that serves requests and before it listens, and stores it with the key. At every start the node checks the stored proof against its key; a proof that is missing, of another length or version, for another key or below the difficulty the node grinds at (the larger of `--accepted-pow-difficulty` and the difficulty of the release) is ground again for the same key and replaces the file, so the `PeerId` never changes. A proof file that is a link, not a regular file, owned by another user, open to others or with a second name refuses the start and is left as it is.

The first start of a new key grinds 2^28 hashes at the floor of 28 bits: about 19 s on average on one core of the reference machine, and about a minute at the 95th percentile (ADR 0034 section 3). When the grind starts, after the key files are sealed and before anything else is served, the node logs the `info` line `grinding the proof of work of the node key; the node listens when it is stored` with the field `bits` (28 at the floor); it prints no `LISTEN` line until the proof is stored. Later starts only check the stored proof, in about 4 microseconds (at most 7 for a key it refuses).

Keep a copy of the operator key file apart from every backup of the data directory: a backup of the directory alone cannot open the files, and the operator key alone holds nothing. Losing the operator key file loses the identity of the node; making a new one starts a new identity only on a new data directory.

Keep the operator key file outside every directory and volume that holds `/data`. Inside a container the check sees only the container's paths, so a host file in the host directory or volume that backs `/data` passes the check and travels with every copy of the data. Whoever can read both the data directory and the operator key file, or the node's memory, holds the node key (threat model, [section 2.8](../security/threat-model.md#28-someone-who-can-write-to-the-nodes-own-disk)); a copy of the data directory alone does not.

### Connection classes

On a public node every connection has one class, decided per connection before any other stream. A **node** connection is one on which the peer sent a valid proof of work for its `PeerId` (the 9-byte exchange on `/pigeon/node-proof/1`, opened by the side that dialed): it may use every protocol of the node, and only on it does a `--peer` entry get replica treatment and the request-rate exemption. A **client** connection is an inbound connection without a proof whose first stream is a client protocol (mailbox, directory or a notice stream): the node never asks it for a proof, serves it those protocols only and opens no stream towards it. Any other connection is closed when `--proof-deadline-secs` passes, and a connection whose proof fails is closed at once. A second connection of the same peer has its own class. A `--peer` that does not answer with a valid proof when the node dials it is closed.

## Starting it

From a checkout, through `./dev` (there is no Rust on the host):

```sh
./dev cargo run -q -p pigeon-node -- --operator-key-file /tmp/pigeon-operator-key operator-key create
./dev cargo run -q -p pigeon-node -- --data-dir /tmp/pigeon-data --operator-key-file /tmp/pigeon-operator-key --mailbox-admission open --max-mailboxes 16
```

The first command makes the operator key file once; the second serves with it.

As a container (the image runs as user 65532 with a read-only root; only `/data`
is writable, and the data directory defaults to `/data` there):

```sh
docker build -t pigeon-node:dev .
# Once: the operator key, in a volume of its own that never holds /data (the volume starts empty, owned by the node's user).
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges --network none \
  -v pigeon-node-key:/data pigeon-node:dev \
  --data-dir /run/no-data-here --operator-key-file /data/operator-key operator-key create
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v pigeon-node-data:/data -p 4001:4001/tcp \
  --mount type=volume,src=pigeon-node-key,dst=/run/secrets/pigeon-operator-key,volume-subpath=operator-key,readonly \
  -e PIGEON_OPERATOR_KEY_FILE=/run/secrets/pigeon-operator-key \
  -e PIGEON_LISTEN=/ip4/0.0.0.0/tcp/4001 \
  -e PIGEON_MAILBOX_ADMISSION=open -e PIGEON_MAX_MAILBOXES=16 \
  pigeon-node:dev
```

A `./dev` container publishes no ports unless you ask for them with
`DEV_DOCKER_ARGS="-p 4001:4001/tcp"` (and then the node has to
listen on that port with `--listen`). `./dev` does not forward `PIGEON_*`
variables from the host either: pass flags, or use `./dev env PIGEON_...=... cargo ...`. The multi-node setup
used by the project tests (four nodes on one Docker network) is in `e2e/`; see
[the developer guide](../dev.md) for how to run it.

## Ports and addresses

- By default the node listens on every interface on TCP only
  (`/ip4/0.0.0.0/tcp/0`). A listen address with port 0 takes a free port from the
  port range (see [Port range](#port-range)), so there is no fixed default port. Choose one
  with `--listen` and publish it yourself.
- The node keeps a port registry. It never gives the same protocol and port to
  two listeners of the process: a second `--listen` on a port that another
  listener of the node holds, or that another process holds, stops the node at
  start with an error that names the protocol and the port. The libp2p TCP
  transport would accept such a listen without a word, and the operating system
  would then share the incoming connections out between the two listeners. An
  explicit `--listen` port is registered as given, inside the range or outside
  it. A listener that closes returns its port.
- On each active listen address the node prints one line on **standard output**:
  `LISTEN <multiaddr>`, where the address ends in `/p2p/<peer-id>`. Clients use
  that address as their `--node`.
- The peer id is the same at every start: the node keeps its identity in a sealed file of its data directory (see
  [The node key](#the-node-key)), so a client keeps the address it was given. A node with another operator key, or with
  a data directory that was lost, has another peer id; the one-time prekey pools survive a restart, but a device's next
  batch must be signed for the current peer id ([ADR 0014 section 2.6.1](../adr/0014-identity-record-transport.md#261-values-and-rules)).
- No address of the project is built in: peers come only from `--peer` and from the invitation that you give with `--invitation-file` (see [Invitations](#invitations)).

### Finding the ID of another node

`--peer` keeps requiring the ID: an address without `/p2p/<peer-id>` is refused at
start. The ID is not a check on top of the name. A name proves nothing (whoever
answers the lookup, on a hotel network or through a hijacked domain, is reached as
that node), and a node listed with `--peer` gets privileges at yours: it skips the
request rate, gets reserved connection slots and is treated as a replica of
mailboxes. A bare name would hand those privileges to whoever fakes the name. The
node also dials IP addresses only, so a `--peer` made of a name would never connect.

To learn the ID of a node you know only by name and port, run `pigeon-cli node-id
<name>:<port>` on a machine you trust (see [`node-id`](cli.md#node-id)). It
connects, and prints `address <multiaddr>`, the IP address and port that answered
(for a name, the address the name resolved to at that moment) followed by
`/p2p/<peer-id>` with the ID that the authenticated handshake proved, in the form
`--peer` takes, and `short-id <characters>`, the last 16 characters of the ID.
Compare the short ID with the owner of the other node over a channel you trust, such
as a call, before you paste the address into `--peer`: the first connection is the
one that a network in the middle can hijack. If the node moves to another IP address,
run the command again and replace the entry. The command never writes the ID into a
file and never adds a peer; it uses the connection time limit of the client, accepts
only a plain name (letters, digits, hyphens and dots) or an IPv4 address with a port,
and refuses a name that resolves to an address no node can be at.

### Port range

A listen address with port 0 takes the first free port of the range that the
registry and the operating system both report free for TCP and for UDP, so a
network keeps one number whichever transport it turns on. The range is
`--port-range-start` to `--port-range-end`, both inside 1024 to 65535 (the node
image runs as a user that cannot bind a port below 1024) with the start not above
the end; the node refuses to start otherwise.

The default is 29169 to 29998: 830 ports, the same numbers for TCP and UDP. It is
the largest block below 32768 that the IANA port registry leaves unassigned, so it
lies outside the default ephemeral range of Linux (32768 to 60999) and outside the
IANA dynamic range (49152 to 65535) that Windows and macOS use. It is large enough
for the 64 private networks of one identity, the public instance and the client
endpoint.

A range that overlaps an operating-system ephemeral range is accepted, but avoid
it: an outgoing connection of the host can hold a port of the range. The registry
then refuses that port with its error, naming the protocol and the port, and the
instance takes another port at its next allocation, so its address changes and
the addresses that peers cached and the invitations that carry it go stale.

### Private networks

`--private-network <network id>` makes the node take part in a private network: it
runs a second libp2p instance with an identity, a port and connection limits of its
own. Only a node that holds the key of the network can connect to it. Today such an
instance keeps connections between the nodes of the network and nothing more. Clients
do not connect to it: they use the `--listen` addresses of the node for every network
(see [The stores of a private network](#the-stores-of-a-private-network)).

- **The key.** The node reads it from `pnet.<instance>.v1` in the data directory, a
  file sealed under the operator key like the other node keys, where `<instance>` is
  the SHA-256 of the network id in hexadecimal. No setting takes a key, and no
  command of this release makes that file yet. Without the file the node warns once
  with the path and serves everything else. A file that does not open (another
  operator key sealed it, or it belongs to another network) refuses the start.
- **The address.** One TCP address for each network, `0.0.0.0` with a port of the
  [port range](#port-range) unless `--private-listen` gives another. The log line
  `private network listening` shows the full address with the `PeerId`, for the
  `--private-peer` of the other nodes. There is no QUIC.
- **The peers.** The node dials the `--private-peer` addresses of each network again
  while they are down, every `--redial-secs`. It learns no other address.
  It also keeps two handshake slots for the IP address of each peer in the list, so a
  listed node can connect while someone floods the listener (see [Handshake slots and
  the reserve for your peers](#handshake-slots-and-the-reserve-for-your-peers)). List
  every node that must be able to connect, with the address it connects from.
- **The connections.** Each network takes `--private-max-incoming-connections` out of
  `--max-incoming-connections`, one for each of its `--private-peer` addresses among
  them. The public network keeps the rest, and the node refuses to start when that is
  less than half: at the defaults, with more than 3 private networks. With 1, 2 or 3
  networks the public network has 102, 86 or 70 connections, and
  `--max-incoming-per-ipv6-32` falls with them, from 64 to 55, 46 or 37. Each private
  network has `--max-pending-incoming` handshake slots of its own.

### The stores of a private network

A client names the network of a connection in its first request; a connection that
names none is in the public network. Each private network has records and mailboxes of
its own, in the folder `networks/<instance>/` of the data directory, with the same
three files as the public ones: `directory.db`, `mailboxes.db` and `intro.db`. For a
network that this node does not serve it gives the same answer as for one that the
client is not in, 50 ms after the request, or a whole multiple of that on a busy node.
What an outsider can still see is how busy the node is: a write in the public network
waits for the same disk as the writes of a private one. A network whose place must stay
hidden gets a host of its own.

- **What the node serves today.** A client that names the network can register, read and
  write a mailbox there. The command line names it with `--network`; the desktop client
  names only the public one. The records and the intro queues of a private network
  answer to a connection that proved a device of a member, and the command line makes
  that proof.
- **The members.** You decide who is in the network, with the commands of
  [The members of a private network](#the-members-of-a-private-network).
- **The mailboxes.** `--private-max-mailboxes <network id>=<n>` lets a private network
  take mailboxes, each with an [admission token](#admission-tokens) of that network. It
  has no default: without it the network takes none.
- **The disk.** Each private network gets 1/8 of `--max-total-bytes`, of the intro
  budget and of the share of the usernames. The public network keeps the rest. The
  node refuses to start with more than 4 private networks, and with an
  `--intro-budget-bytes` under 128 MiB when it has one: 1/8 of it must be a budget of
  at least 16 MiB. The default budget is 128 MiB with a private network, 64 MiB
  without: a node with private networks starts with the defaults. This budget comes on
  top of `--max-total-bytes`, and the log names it at the start when it was raised.
- **The files.** The node makes the folder at the first start of a network and logs one
  line. From then on it never makes a file of it new. When one is missing, unreadable
  or damaged, that network is closed until the next start: the node logs one error with
  the path, writes nothing to the folder and serves everything else. Put the file back
  from a backup of the whole folder and start again.
- **The empty folder.** `networks/none/` holds no row, ever. The node refuses to start
  when it does.
- **The start.** The node checks every file of its private networks before it listens, so
  full networks make a start longer (see [How long a start takes](#how-long-a-start-takes)).

### The members of a private network

A private network takes no new account from a client. You bring each one in, on the data
directory of the node and with the same `--private-network`:

```sh
pigeon-node --data-dir /data --private-network 0a1b network-member add --network 0a1b <file>
pigeon-node --data-dir /data --private-network 0a1b network-member list --network 0a1b
pigeon-node --data-dir /data --private-network 0a1b network-member remove --network 0a1b <account id>
```

- `add` takes a file with the signed identity document and the signed device list of one
  account. Both are public. The file holds, for each of the two in that order, its length
  in 4 bytes (big-endian) and its bytes, 65 520 at most, and nothing else. The person makes
  it with [`pigeon-cli join-network`](cli.md#join-network). The node checks both records as it checks a publish,
  and the document must list the network. It prints three lines: `added <account id>`,
  `device-list-version <number>` and `active-devices <number>`. The file does not say who
  made it, nor whether its device list is the newest: compare the three with those that the person
  gives you over another way. A lower version, or more active devices, means an older list,
  in which a device that the person revoked can still be active: ask for a new file and
  add that one too. With later records of a member it stores them, and he keeps his place.
  When it refuses the device list of a member as older or because a revoked device is in
  it, it still stores what the list revokes. When only the identity document is older, it
  still stores the list. The refusal says what was stored.
- A network holds at most 28 672 accounts. `add` refuses one more, says the number and
  stores nothing.
- `list` prints one line for each account: `<account id> lists_network yes active_devices 2`.
  An account with `no` left the network by a newer document of its own. It has no access,
  and it keeps its place until you remove it.
- `remove` deletes the records of the account in this network and frees its place. Its
  access ends at its next request, also on a connection that is open; a notice stream
  that is open ends within seconds.
- After `remove` the node has forgotten which devices of the account were revoked. Add it
  again only with a file made now: an old one brings a revoked device back until another
  device of the account, one that uses the network, checks its list at your node. That
  device sends the newer list by itself, normally within 45 minutes while it is open.
- `remove` leaves the mailboxes, because a mailbox names no account and the node cannot
  tell whose it is. Who holds the key of a mailbox goes on using it, and it stays in the
  count of `--private-max-mailboxes`; no command removes it. Take back a token that was
  not used with `admission-token revoke`.
- The running node deletes the first messages that wait for a device that you revoked or
  removed. When the node was stopped, or did not have the account or the device in
  memory, they stay until they expire, at most `--intro-expiry-days`. No revoked or
  removed device can read them.

The commands take no lock and run beside a serving node, which takes a new account within
2 seconds. When it could not read a change, or more than 1 024 came at once, it reads
every account again, which took up to 6.5 seconds for a full network. The commands make no file: start
the node once with the network first. They refuse a file with other tables than this
version writes and leave it as it is, as the start does. An account that you added is not
in the log.

### QUIC listener

The node does not listen on QUIC unless you ask for it. The default `--listen`
is TCP only, and it stays so until a distributed DoS run in milestone M5 shows
that the node holds up under a flood of QUIC Initials ([ADR 0003 section
6.1](../adr/0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)).
The node asks a new source to show first that it receives at its address, with a
small answer (a Retry packet), so a flood with forged addresses costs it little.
A source with a real address still makes it pay for every handshake, and only a
firewall rule on the host limits that. Load the one below before you turn QUIC on.
Dialling out over QUIC (`--peer` with a `quic-v1` address) is not affected: a
node with no QUIC listener answers no QUIC handshake. When another node answers
at the address of a peer, the dial fails before your node has shown its ID.

To turn it on, pass a QUIC address to `--listen`, for example
`--listen /ip4/0.0.0.0/tcp/4001 --listen /ip4/0.0.0.0/udp/4001/quic-v1` (in the
variable: `PIGEON_LISTEN=/ip4/0.0.0.0/tcp/4001,/ip4/0.0.0.0/udp/4001/quic-v1`),
and publish the UDP port yourself (`-p 4001:4001/udp` in Docker). The node
prints one warning at start for each address that is not plain TCP.

The cost you accept, as the threat model states this residual risk (section 2.9, "Residual, QUIC listener turned on by its owner"):
"QUIC listens only on an address its owner passes to --listen; with a QUIC listener on, the node answers each Initial of a source that has not shown that it receives at its address with one Retry packet and does nothing more, so a spoofed Initial costs the node one short answer, no key exchange, no signature and no handshake slot: at 10 000 a second 0.4 processor cores, a running transfer at 944 Mbit/s and 0 of 36 QUIC connects failed; the answers take at most 15 bytes of upload for each 100 bytes of the flood, about 12 Mbit/s at 10 000 a second over IPv4, and while the upload is full at most 160 of them wait and the oldest gives way to a new one, so on an upload below about 50 Mbit/s that a transfer fills, such a flood makes some new QUIC connects fail; a source with a real address still makes the node pay an X25519 key agreement, an ML-KEM-768 encapsulation and a P-256 signature for each handshake, and only the firewall rule of the node guide limits that, at 50 Initials a second (burst 100) from one IPv4 address or IPv6 /56, but not for a sender on the same machine, whose packets can pass the rule as one; QUIC handshakes have 256 slots of their own, 8 for each source, each held for up to 5 s, so 32 real addresses that open about 52 connections a second refuse nearly every new QUIC connection; they take no TCP slot, so new TCP connections are still accepted; up to 256 Initials wait to be answered and the ones above that are dropped, so a member may have to send its first packet again; to a source it has not checked the node sends less than it received; open connections keep working; limit numbers are the defaults, the 15 bytes, the 12 and 50 Mbit/s, the 52 a second, the 32 addresses and the 5 s are computed, the 10 000 a second numbers are measured"

Measured on one machine with 8 processor cores, between containers on a link shaped to 1 Gbit/s, with a test server that has the transport and the connection gate of the node, the hybrid key exchange and the firewall rule loaded: it used 0.4 cores under the flood, so a host with fewer cores loses more of the transfer than these figures show, and 0 of the 36 TCP connects failed.

**The firewall rule.** It limits QUIC Initials, the packets that open a connection,
and nothing else: the packets of an open connection never match it. Save it as
`pigeon-quic.nft`, set `quic_port` to the UDP port that the outside world uses, and
load it on the host with `nft -f pigeon-quic.nft` (as root, at every start of the host).

```
define quic_port = 4001

table inet pigeon_quic {
  set sources_v4 { type ipv4_addr; size 65536; flags dynamic,timeout; timeout 5s; }
  set sources_v6 { type ipv6_addr; size 65536; flags dynamic,timeout; timeout 5s; }

  counter fragments { }
  counter initials { }
  counter over_source_rate { }

  chain initials_in {
    counter name initials
    update @sources_v4 { ip saddr limit rate over 50/second burst 100 packets } counter name over_source_rate drop
    update @sources_v6 { ip6 saddr & ffff:ffff:ffff:ff00:: limit rate over 50/second burst 100 packets } counter name over_source_rate drop
  }

  chain prerouting {
    type filter hook prerouting priority raw; policy accept;
    udp dport $quic_port ip frag-off & 0x2000 != 0 counter name fragments drop
    udp dport $quic_port frag more-fragments 1 counter name fragments drop
    udp dport $quic_port @th,64,8 & 0xb0 == 0x80 goto initials_in
  }
}
```

- **Load it on the host, not in the container**, with the published port. The rule runs
  before the port mapping of Docker.
- **What it lets through:** 50 Initials a second with a burst of 100 from one IPv4 address or
  one IPv6 `/56`. A connect takes about 5 of them, so one source can open about 20 connections
  at once and 10 a second, more than the node gives one source. Fragments to the port are
  dropped, because QUIC never sends any. A host that tracks connections (one that runs Docker
  does) puts fragments together before the rule sees them; the whole packet then counts as the
  Initial it is.
- **Packets that arrive as one.** The kernel can merge packets of one sender before the rule
  sees them; the rule then counts one and reads the first only. The node does not ask for that,
  so each packet from another machine is counted, in a container or on the network of the host.
  Two cases are left. A sender on the same machine, in a container too, can hand over many
  packets as one, and the rule does not limit it: run nothing there that you do not trust with
  the processor. And a network device with `rx-gro-list` or `rx-udp-gro-forwarding` on merges
  packets that nobody asked for: the kernel leaves both off, but the system of the host can turn them on;
  `ethtool -k <device>` shows them.
- **More than about 13 000 new sources a second** fill the list of sources (65 536 entries
  of 5 s). A source that is not on the list then passes with no limit.
- **Connection tracking.** On a host that tracks connections (one that runs Docker does) each
  new source that passes adds an entry for 30 s, so a flood of 10 000 forged addresses a second
  adds about 300 000 entries (computed, not measured). A full table drops new TCP connections
  too: raise `net.netfilter.nf_conntrack_max` to well above that, or run the node on the host
  network and exempt the port from tracking.
- **To load it again**, for example with another port, first run
  `nft delete table inet pigeon_quic`. A second load without that adds the rules a second
  time: each Initial counts twice, and an old port stays limited.
- **To see it work:** `nft list counters table inet pigeon_quic`.

There is no pf rule: pf cannot match a byte of a UDP payload, and a limit on all packets would
stop your own members. On a host that has only pf, leave QUIC off.

## Nodes behind a router, and the circuit relay

A node behind a home router usually cannot be reached from outside. It then asks up to 3 nodes that it dialed itself, also one that it dialed to [fetch an object](#fetching-an-object-from-another-node), for a place as their guest. Such a node is called a relay. Other nodes reach yours through the relay for a moment, to agree on a direct connection. No files, messages or directory requests go through a relay.

Your node decides by itself whether it needs a relay. It does not when it listens on a public IPv4 address, when you name an address with `--public-address`, or when it is a relay itself. If you forwarded a port on your router, name the outer address, for example `--public-address /ip4/<your public address>/tcp/4001`. A firewall that blocks a public address is not noticed: open the port, or the node stays unreachable. An IPv6 address alone does not count as reachable, because a router often blocks it; name it if others can reach it.

The node asks the peers of your `--peer` list first, never two relays in one address group (an IPv4 `/16` or an IPv6 `/32`), and a relay that refused only after 5 minutes. `--relays` sets how many it asks, and 0 asks none. A relay that you list at an address of your home network is asked too. Others cannot use that place, and your node tells them the address, so list a relay at its public address. With `--max-streams-per-connection` below 3 it uses no relay, and the log says so once at the start.

The settings are `--public-address`, `--relays`, `--relay-server`, `--max-relay-reservations` and `--max-relay-circuits` (see [Settings](#settings)). Only the public network has a relay, never a private one.

**Being a relay.** Your node is a relay for others with `--relay-server true`. Each guest holds one incoming connection of your node for as long as it stays, so 32 guests leave 86 of the 118 for everybody else. A circuit, which is one signalling connection through the relay, lasts at most 30 seconds and 64 KiB. The memory it needs is below 20 MiB in the worst case (computed, not measured). You learn which nodes talk to your guests and when, never what they say. It is off by default because nobody has measured yet what a distributed attack costs a node that offers it.

The relay needs an address that others can reach: one that you name with `--public-address`, or else a listen address of the node that is not a loopback or an internal one. With `--allow-internal-addresses` an internal one counts too, a loopback one never. Without one it stays off, the node runs on, and the log says so once. It needs `--max-streams-per-connection` of 3 or more, and the node refuses to start below that.

Only a node that connected directly and proved its proof of work gets a place or a circuit. One node gets one place. One source prefix gets an eighth of the places and an eighth of the circuits, at the defaults 4 places and 2 circuits; one guest takes 2 circuits at a time, and one source prefix 1 circuit to one guest.

**A connection through a relay.** When another node reaches yours through a relay, the two prove their keys and their proofs of work to each other, exchange their addresses and agree on a direct connection, and nothing else. Your node ends such a connection after 30 seconds or 128 KiB, or at the deadline of the proof, 5 seconds by default, when the other side has not proved itself by then. It refuses every other request. It holds at most 2 of them for each relay and 6 in all, beside the 118 connections of the node, and opens at most 4 of its own.

**A peer behind a relay.** `--peer /ip4/<address of the relay>/tcp/4001/p2p/<relay>/p2p-circuit/p2p/<peer>` dials a node through a relay. Such a connection carries only signalling, so list a direct address as well if there is one. Your node dials the relay first and then the peer. After a connection that led to nothing it waits 10 minutes before the next one.

**The direct connection.** Through the relay the two nodes then try to connect to each other directly, over TCP. That works with many home routers and not with all; when it fails, the data goes through another node. The node that asks through the relay learns the public address of yours. With `--relays 0` and no peer behind a relay your node takes no part.

The status file has `relay_bytes`, the bytes that went through a relay at this node since it started, as the relay or as one of the two ends, both directions together.

## Passing data on between two nodes

Two nodes of one network that cannot reach each other can move bulk data through a third node of that network. Your node is such a third node, a forwarder, with `--member-forwarding true`. It copies encrypted bytes between the two and cannot read them. The settings are `--member-forwarding`, `--max-forwarded-paths` and `--forwarded-gib-per-day` (see [Settings](#settings)). It is off by default, and a node with it off answers each request with a refusal.

Your node uses such nodes for itself, whatever this option says. When it [fetches](#fetching-an-object-from-another-node) an object from a node that it cannot reach directly, it goes through a forwarder: on the public network a relay that the `--peer` address of the command names, on a private one a member that it is connected to. And when it has objects, it gives them to nodes that reach it only through a forwarder: on the public network one of its relays, on a private one a node of its `--private-peer` list.

**Where it forwards.** In every private network of the node, between members that hold a connection to it. On the public network it needs `--relay-server true` too, because there it forwards only to the guests of its relay. Two members of different networks never reach each other through your node. It opens no connection for anybody: it uses the connection that the other node made to it, and without one the answer is that the other node is unavailable. In a private network the node keeps up to 8 of these connections open while nothing runs on them, those of your `--private-peer` list first. It also keeps the connections that it opened to that list, with the option on or off, so that a forwarder on that list can reach it.

**What it costs you.** At the defaults, on the public network at most 16 transfers at once, 2 from one source prefix; in a private network 4, and 1 from one source prefix. A transfer ends after 64 MiB, after 10 minutes, or after 30 seconds without a byte. In 24 hours each network passes on 10 GiB on average, which your line carries twice, in and out. After an idle day it can be up to 20 GiB. Each network has these bytes for itself: a node that forwards on the public network and on 3 private ones passes on up to 40 GiB a day on average, and up to 80 GiB after an idle day. One source prefix has an eighth of the bytes. At the defaults the buffers take at most 2 MiB on the public network and 512 KiB in each private one; with `--max-forwarded-paths 128` they take 16 MiB on the public network (computed, not measured).

**What you learn.** Which two nodes exchange data, from which addresses, when and how much, never what it is. Above the level `debug` the log does not say which two nodes exchange data; that a node connected is in the log, as for every node.

The status file has two numbers for it, both since the node started and over all its networks: `forwarded_bytes`, the bytes that the node passed on, each counted once, and `forwarding_refused`, the requests that it refused because the option is off, or because on the public network the node is no relay.

## Invitations

A public invitation tells a new node where a first node is, with no list of addresses built in. It holds 1 to 8 addresses of one node, each ending in `/p2p/<peer-id>` so that the handshake checks the node behind it, an expiry and, when you ask for one, an admission token of that node. It carries no signature: an address is safe because its ID is checked when the node connects, not because someone signed it. When it holds a token it is a secret: hand it over only on a channel you trust.

### Making an invitation

`invitation create` runs on the host of the node, with the node stopped. It takes the lock of the data directory with a try, so it refuses while a node serves (see [The data directory](#the-data-directory)), and it reads the operator key and the sealed identity that the first start made; it never makes a key.

```sh
pigeon-node --data-dir /data --operator-key-file /keys/operator-key invitation create --address /ip4/203.0.113.7/tcp/4001 --address /ip4/203.0.113.7/udp/4001/quic-v1 --out /keys/invitation
```

- `--address <multiaddr>` is repeated for 1 to 8 addresses at which you say the node is reachable (the node cannot know its public address behind a NAT). Give each as `/ip4/<a>` or `/ip6/<a>` with `/tcp/<port>` or `/udp/<port>/quic-v1`, without `/p2p`: the command adds the ID of this node. It refuses an address that already has `/p2p`, a name, port 0, an address twice, and an address of a class that no node dials (unspecified, loopback, multicast, broadcast, link-local, IPv4-mapped IPv6). A private address is accepted; whether a node dials it is that node's own rule.
- `--ttl` is a whole number with the unit `s`, `m`, `h` or `d`, from 1 hour to 30 days, 7 days when it is not given. The invitation expires after it.
- `--token` also issues one admission token of this node, by the same rule as `admission-token issue` (it needs `--mailbox-admission token` and `--max-mailboxes`, and refuses at the bound of unspent tokens), and puts it in the invitation. The invitation then expires when that token does. The command prints `token id <id>` on the standard error, the id that `admission-token revoke` takes. Make the invitation without `--token` for a node that you do not run: a node that reads an invitation never uses its token.
- `--out <path>` writes the invitation to a new file with mode `0600` and never replaces a file. Without it the invitation is the one line of the standard output. The command prints `expires_at_ms <number>` on the standard error and logs nothing of the invitation. A token that was stored and could not be handed over is taken out of the registry again.

### Starting a node from an invitation

`--invitation-file <path>` (or `-` for the standard input) makes the node read one invitation, once, at start. The setting is a path, never the invitation: an invitation in an argument, in `PIGEON_INVITATION_FILE` or in a compose value would sit in the process table and in the logs of the host, and the node refuses to start, with a message that shows no value, when any argument or any `PIGEON_` variable holds `PIGEON://INVITE/` anywhere, in any letter case. The file must be owner-only (your user, no group or other permission bit, one name), no longer than the text of one invitation can be, and is read into memory that is wiped after use.

The node parses the whole invitation, keeps only its addresses and drops the rest at once: it never stores, logs or uses the token. An invitation that is expired, that expires more than 30 days and an hour from now, or is not a valid invitation in any other way stops the node at start with `not a valid invitation` and makes no file. The setting is for the first start: a node that is restarted with it after the invitation expired refuses to start, and a restart policy of a container runtime would loop on it, so remove the setting once the node has started. The node dials those addresses to join the network (see [How a node finds its first peers](#how-a-node-finds-its-first-peers)).

### How a node finds its first peers

A node that has no connection to a node of its network takes its first peers from these sources, in this order, and moves to the next only when one has not given it a peer it could authenticate:

1. **The peer cache.** The file `peer-cache.bin` of the data directory holds the peers that this node proved before. The node dials a bounded batch of its entries each round, every address of one peer as one dial, and skips a peer it is connected to.
2. **The invitation.** The addresses of the invitation given with `--invitation-file`, each of which names the node it expects.

`--peer` addresses are dialled as the operator lists them and are not one of these sources. A node never has an address of the project built in. Every address of the cache and of the invitation goes through the dial filter first: an address that is not reachable from the public Internet is refused, unless `--allow-internal-addresses` admits it for a network that is private by construction. A round that gives no authenticated peer ends after the handshake and proof time of a dial, and the next source is tried at the next redial interval (`--redial-secs`), so a node with nothing to reach does not dial in a tight loop. A node is done with bootstrapping when it holds one authenticated peer that it dialled; a peer that connected in does not end it, so the node still dials its cache and its invitation.

The node writes a cache entry only after a dial that this node made: the handshake proved the peer id the address named, the node proof of the peer verified, and its Identify record, signed by the same key, verified. The entry is a hint to dial: the next start still checks everything again. A connection the peer opened, a `--peer` dial and an invitation token never write the file, and no byte of a token reaches it. The file is written at the first success and then at most every 10 seconds, and again when the node stops.

The status file counts the peers that meet the same test in `authenticated_peers`: the number of distinct peers with at least one connection that proved a node and sent a verified Identify record.

## Large objects

A node can keep large files for its owner. Such a file is called an object. Its name is its root, 64 hexadecimal
digits that follow from its bytes and its block size. The node stores objects only after you give it a cap, in bytes,
for all its networks together:

```sh
export PIGEON_DATA_PLANE_STORE_CAP=107374182400   # 100 GiB
pigeon-node --data-dir /data object import <file>
pigeon-node --data-dir /data object pull <root> --peer <address of a node>
pigeon-node --data-dir /data object list
pigeon-node --data-dir /data object remove <root>
```

**Encrypt the file first.** The node stores the bytes as they are, and the root is all that somebody needs to ask for
them.

**Who gets them.** While the cap is set, the node gives a stored object to every other node that asks for its root, on a
direct connection or [through a third node](#passing-data-on-between-two-nodes) that cannot read it. An object of a private network goes only to nodes that connect with the key of that network, so also to
a member that you removed and that still has the key. A client
gets none, and no part of an object goes through a circuit relay. The commands of the clients cannot fetch an object yet. An object
that you import while the node runs is served at once; one that you remove, or with a file that is missing or has another
length, looks like one that the node never had. The node does not see other damage to a file; the node that asks refuses
such a block.

**How much it gives.** `--data-plane-serve-gib-per-day` is the most that each network of the node gives in 24 hours, 64
GiB by default. One node, one source prefix and all forwarded paths together may use an eighth of it each. An eighth is
kept for the nodes that you list in `--peer`, or in `--private-peer` for a private network, and a listed node has no
share of its own to run out of. Every request uses up at least 64 KiB of the shares. All of it is full when the node starts
and comes back evenly, so in the worst 24 hours a network gives twice the number. One node gets at most 8 answers at a time,
and the node reads at most 16 pieces of 64 KiB from the disk at once. Who is over a limit is told that the node is busy
and asks another one. Each network of the node writes at most one line a minute with the count of these refusals
(`over_limit`), without a name, an address or a root.

- `import` copies the file and prints `uploaded object=<root> bytes=<length>`. It takes a regular file: no link, no
  pipe and no device. Nothing may write to the file meanwhile; when its length changes, the import is refused and
  nothing stays. One import runs at a time.
- `pull` tells the running node to fetch an object from other nodes, and waits for the end. It prints
  `pulled object=<root> bytes=<length>`. See [Fetching an object from another node](#fetching-an-object-from-another-node).
- `list` prints one line for each object: `object=<root> bytes=<length> stored=<bytes on the disk>`.
- `remove` deletes an object and frees its bytes. It unlinks the files and does not overwrite them. It also ends a pull of
  the object, within a second, and clears a failed one.
- `list` and `remove` need no cap, so you can free the disk after you took the cap away.

With `--network <network id>` a command works on that private network, which must be in `--private-network`. Without it,
it works on the public one. The objects of a private network that you took out of `--private-network` still count under
the cap; name the network there again to list or remove them. `pull` needs a running node; the other commands run beside
one or without one.

### Fetching an object from another node

```sh
pigeon-node --data-dir /data object pull <root> --peer /ip4/203.0.113.7/tcp/29169/p2p/<peer id>
```

`--peer` gives a node that has the object, with its peer id. Repeat it for up to 8 nodes: the blocks come from all of them
at once, and a node that is slow or away does not hold the others back. Each node that you name learns the root. For a
private network (`--network`) each one must be in `--private-peer`. Give the command the same settings as the node.

A node that nobody can reach directly has an address behind a relay:
`/ip4/<address of the relay>/tcp/4001/p2p/<relay>/p2p-circuit/p2p/<peer>`. On the public network the command takes that
address too. The relay has to be named by its IP address; a relay at an address of your own network needs
`--allow-internal-addresses`, and one at a loopback address is never used. Your node first dials the direct addresses that
you gave for that peer, 5 seconds, then tries a [direct connection through the relay](#nodes-behind-a-router-and-the-circuit-relay),
10 seconds, and then asks the relay to [pass the data on](#passing-data-on-between-two-nodes). That works when the relay
runs with `--member-forwarding true`. Repeat `--peer` with the same peer behind other relays, up to 3 are tried, in a random
order and never two in one address group (an IPv4 `/16` or an IPv6 `/32`). For the next 10 minutes your node starts with
the relay. No part of the object goes through the relay as a relay.

In a private network your node asks up to 8 members that it is connected to, in a random order. Each forwarder that it
asks learns which peer you want data from, and not which object.

The node checks every block, so a wrong one never reaches the disk as part of the object. It makes one pull at a time, and up to
16 more orders wait. You can stop the command: the order stays, and `remove` takes it back. A node that stops goes on with
its pull when it starts again.

| What the command prints | What it means |
| --- | --- |
| `pulled object=<root> bytes=<length>` | The object is whole on the disk, and this node serves it too. |
| `error=ObjectUnavailable`, and on the standard error the number of nodes asked | No node gave the object, or not all of it. Another node may still have it. |
| only an error on the standard error | It does not fit under the cap, a disk failed, no node runs here, or an option is refused. |

After a failure the same command goes on from the blocks that are there. They count under the cap until you give the order
again or `remove` the object, also when a node gave only the description of the object and no block. When no node gave
even that, or when the object does not fit, nothing is kept.

**One holder gives a limited part a day.** A node that does not list yours gives it at most an eighth of its
`--data-plane-serve-gib-per-day`: 8 GiB at the default. Then it is busy, and the pull of a larger object fails. Name more
nodes, give the same order again later, or let the owner of the other node list yours.

The object stays encrypted. Its bytes are the file `<root>.blocks` in `objects/public`, or in the folder of the private
network, in the data directory. Copy that file to use it, and do not change it.

### What an object uses

**What counts under the cap** is the length of the file and a proof for each block: 1.5 MiB for a file of 1 GiB with the
default block size. An import that does not fit is refused before the file is read, and the refusal says what is needed
and what is free. A cap below what is stored deletes nothing, and nothing new fits until you remove enough. The cap does
not look at the free space of the disk: a disk that fills up ends the import, and nothing of it stays. On a disk
that is full for another reason `remove` can fail, because the database needs a few KB to delete the row: free a little
space first.

**Memory.** An import needs 64 bytes for each block, in its own process and not in the node: 268 MB for a file of 1 TiB
with the default block size (computed). `--data-plane-block-kib 1024` needs a quarter of it.

**An import that was killed** leaves its part of the file, and its bytes count until the next import, which clears them
first. When the node starts, it deletes the files in `objects` that are named like an object and are not in
`objects.db`. Do not delete `objects.db`: every object in the folder is lost with it.

## Settings

Every row is a flag with its environment variable. The last column gives the
meaning and what validation refuses.

| Flag | Variable | Default | Meaning and check |
| --- | --- | --- | --- |
| `--listen <multiaddr>` | `PIGEON_LISTEN` | `/ip4/0.0.0.0/tcp/0` (TCP on any interface, port 0) | Address to listen on. Repeat the flag, or comma-separate in the variable. At least one is required. Port 0 takes a free port of the port range; any other port is registered as given and refused when another listener holds it (see [Ports and addresses](#ports-and-addresses)). An address that is not plain TCP is accepted and warned about once at start (the cost is stated at the end of "Ports and addresses"). |
| `--port-range-start <port>` | `PIGEON_PORT_RANGE_START` | 29169 | First port that automatic allocation hands out. 1024 to 65535, not above `--port-range-end` (see [Port range](#port-range)). |
| `--port-range-end <port>` | `PIGEON_PORT_RANGE_END` | 29998 | Last port that automatic allocation hands out. 1024 to 65535, not below `--port-range-start`. |
| `--private-network <network id>` | `PIGEON_PRIVATE_NETWORKS` | none | A private network this node runs, as the lowercase hexadecimal of its id (1 to 255 bytes; repeatable, or comma-separated in the variable; a network twice is refused, and so is `7075626c6963`, the public network). At most 4. It runs only when its sealed key file is in the data directory (see [Private networks](#private-networks)). |
| `--private-listen <network id>=<address>` | `PIGEON_PRIVATE_LISTEN` | none | The one listen address of a private network: `/ip4/<address>/tcp/<port>` or `/ip6/<address>/tcp/<port>`. A network without one listens on `/ip4/0.0.0.0/tcp/0`. Port 0 takes a port of the [port range](#port-range). |
| `--private-peer <network id>=<address>` | `PIGEON_PRIVATE_PEERS` | none | A peer that a private network dials: `/ip4/<address>/tcp/<port>/p2p/<peer-id>`, or with `/ip6`. Two handshake slots are kept for its IP address. At most 8 for each network, each peer once. |
| `--private-max-mailboxes <network id>=<n>` | `PIGEON_PRIVATE_MAX_MAILBOXES` | none | Most mailboxes of a private network; each new one needs an admission token. Without it the network takes no mailbox. The share of the network, 1/8 of `--max-total-bytes`, divided by this value must be at least 1 MiB (see [The stores of a private network](#the-stores-of-a-private-network)). |
| `--private-max-incoming-connections <n>` | `PIGEON_PRIVATE_MAX_INCOMING_CONNECTIONS` | 16 | Connections of each private network, taken from `--max-incoming-connections`, one for each of its peers among them. More than the number of `--private-peer` of any network, and low enough that the public network keeps at least half of the total. |
| `--accepted-pow-difficulty <bits>` | `PIGEON_ACCEPTED_POW_DIFFICULTY` | 28 | Bits of proof of work the node will require in the `PeerId` of every peer (see [The node key](#the-node-key)); every peer that opens node protocols is checked against it (see [Connection classes](#connection-classes)), and it is validated at start. The protocol floor, 28, to the ceiling, 40: zero, a value below the floor and a value above the ceiling are refused at start. A value above the floor will only isolate this node from peers that hold less, and the node grinds its own proof at the larger of this value and the difficulty of its release. |
| `--proof-deadline-secs <n>` | `PIGEON_PROOF_DEADLINE_SECS` | 5 | Seconds a new connection has, from the moment it is established, to prove itself (a verified proof of work) or to open its first client request; a connection that has neither by then is closed, whatever it has sent. 1 to 30. |
| `--peer-cache-entries <n>` | `PIGEON_PEER_CACHE_ENTRIES` | 256 | Most entries of the peer cache: the peers this node proved on connections it opened, kept in one file of the data directory so that a restart has somewhere to dial. 256 to 4096: zero, a value below 256 and a value above 4096 are refused at start. One group of source networks (an IPv4 `/16` or an IPv6 `/32`) holds at most a 32nd of the cap, so a cap of 256 needs 32 networks to fill. The cache holds no signature and no secret, and a file that is too large or not canonical is not loaded: the node starts with an empty cache and logs one line. The node reads the file at start and writes it as it proves peers (see [How a node finds its first peers](#how-a-node-finds-its-first-peers)). |
| `--allow-internal-addresses` | `PIGEON_ALLOW_INTERNAL_ADDRESSES` | off | Dial and cache RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), unique local (`fc00::/7`) and CGNAT (`100.64.0.0/10`) addresses that the node learns from the network, for a network that is private by construction. Off, the node refuses every address that is not reachable from the public Internet: also the documentation, 6to4, Teredo and other special-purpose ranges. On, those stay refused, and so do loopback, link-local, multicast, the unspecified address, port 0 and IPv4-mapped addresses. It never changes `--peer`, which the operator lists. |
| `--peer <multiaddr>` | `PIGEON_PEERS` | none | A peer to join. Must end in `/p2p/<peer-id>` so the node authenticates whom it dials. Repeatable. A peer is exempt from the request rate and gets replica treatment on `/pigeon/mailbox/1` (see [Writing to a mailbox](#writing-to-a-mailbox)). |
| `--invitation-file <path>` | `PIGEON_INVITATION_FILE` | none | A public invitation to start from: the path of an owner-only file, or `-` for the standard input, read once at start (see [Invitations](#invitations)). The node keeps its addresses and drops the rest. A path, never the invitation itself. |
| `--data-dir <path>` | `PIGEON_DATA_DIR` | `data` | Directory for the database and the status file. Created with mode `0700` when missing (its parent must exist); refused at start when another user could reach it (see [The data directory](#the-data-directory)). |
| `--operator-key-file <path>` | `PIGEON_OPERATOR_KEY_FILE` | none | Path of the operator key file (a path only, never the key). Required to serve; the node refuses to start without it and names this setting and the command that makes the file. Checked at start (see [The node key](#the-node-key)). |
| `--put-replay-window-secs <n>` | `PIGEON_PUT_REPLAY_WINDOW_SECS` | 300 | Seconds a `Put` timestamp may differ from the node's clock (see [Writing to a mailbox](#writing-to-a-mailbox)). 1 to 300. |
| `--mailbox-admission <mode>` | `PIGEON_MAILBOX_ADMISSION` | closed | How a mailbox the node does not hold comes in: `closed` (none; the node only serves the mailboxes it already has), `token` (each new mailbox needs one single-use admission token that you issue, see [Admission tokens](#admission-tokens)) or `open` (anyone, one source prefix at most its share, see [The share of one source prefix](#the-share-of-one-source-prefix)). `token` and `open` need `--max-mailboxes`. |
| `--mailbox-prefix-divisor <n>` | `PIGEON_MAILBOX_PREFIX_DIVISOR` | 64 | On an `open` node, one source prefix may hold at most `--max-mailboxes` divided by this number of mailboxes, and never fewer than 8 (see [The share of one source prefix](#the-share-of-one-source-prefix)). 2 to 1024. Unused by `closed` and `token`. |
| `--max-mailboxes <n>` | `PIGEON_MAX_MAILBOXES` | none | Most mailboxes kept; over it, a registration of a mailbox the node does not hold gets a quota error (`QUOTA_EXCEEDED`) and nothing is removed. The same error also answers a new version of one mailbox that has used its commits (16 at once, then one a minute): both mean wait and retry later, never rotate to a new key. Greater than zero, and only valid with `--mailbox-admission token` or `open`. There is no default: the owner chooses. `--max-total-bytes` divided by this value must be at least 1 MiB (see [The share of one mailbox](#the-share-of-one-mailbox)). |
| `--allow-new-identities` | `PIGEON_ALLOW_NEW_IDENTITIES` | off | Let a client bring a new identity into the public network through this node. The identity document must list that network. Needs `--max-identities`. A private network never takes a new identity from a client. With the switch off, the accounts that already entered through this node can still publish a new username. Identities that reach the node by replication or from a bridge are not affected. |
| `--max-identities <n>` | `PIGEON_MAX_IDENTITIES` | none | Most identities that entered through this node; over it, a new identity gets a quota error and nothing is removed. Greater than zero, and only valid with `--allow-new-identities`. There is no default: the owner chooses. |
| `--max-clock-skew-secs <n>` | `PIGEON_MAX_CLOCK_SKEW_SECS` | 300 | Seconds that the publication time of a username record may be ahead of the node's clock. 60 to 3600: the node refuses to start with 59 or 3601. The boundary window of the rendezvous epochs is not a setting yet; the top of the range equals its recommended value of one hour. |
| `--max-handle-accounts-per-full-handle-key <n>` | `PIGEON_MAX_HANDLE_ACCOUNTS_PER_FULL_HANDLE_KEY` | 8 | Most accounts under one full-handle key (a name with its suffix). An account over it is answered `KeyFull` and none is evicted. 2 to 8. |
| `--max-handle-accounts-per-name-key <n>` | `PIGEON_MAX_HANDLE_ACCOUNTS_PER_NAME_KEY` | 32 | Most accounts under one name key (a search by bare name), withdrawals included. An account over it is answered `KeyFull` and none is evicted. 2 to 32. |
| `--max-handle-records-per-account <n>` | `PIGEON_MAX_HANDLE_RECORDS_PER_ACCOUNT` | 192 | Most username records, entries and withdrawals, that one account holds in one network on this node. A record under a new key over it is answered `AccountCapReached`; a replacement under a key the account already holds is always taken. An account that holds records counts against `--max-identities`. 184 to 1024. |
| `--max-handle-share-percent <n>` | `PIGEON_MAX_HANDLE_SHARE_PERCENT` | 25 | Whole percent of `--max-total-bytes` that all the username records of one network may take together, withdrawals included (encoded bytes, until each record expires). A record under a new key over it is answered `ShareFull` and none is evicted; a replacement under a key the account already holds is always taken. 1 to 50. The share must hold at least `--max-handle-records-per-account` records of 7646 bytes, so a node needs a total of at least about 5.9 MB at the default. |
| `--reserved-handle-name <name>` | `PIGEON_RESERVED_HANDLE_NAMES` | the 7 names pigeon, admin, administrator, support, system, security and root | A username that no account can publish or renew on this node. An entry published before you reserve the name stays visible until it expires, 90 days after its publication time; its account can withdraw it at any time. Repeat the flag, or comma-separate in the variable; giving any replaces the whole default list. Every entry must be a canonical username and none may repeat. |
| `--max-total-bytes <n>` | `PIGEON_MAX_TOTAL_BYTES` | 1073741824 (1 GiB) | Most blob bytes stored in total in the mailboxes (the intro queues have a budget of their own). Greater than zero. It is also divided between the mailboxes: each may hold at most this value over the larger of the mailboxes the node holds at start and `--max-mailboxes`, and the node refuses to start when that share is under 1 MiB (see [The share of one mailbox](#the-share-of-one-mailbox)). |
| `--max-blobs-per-mailbox <n>` | `PIGEON_MAX_BLOBS_PER_MAILBOX` | 10000 | Most blobs in one mailbox. Greater than zero, and at least `--intro-prefix-queue-divisor` (4 by default), because an intro queue holds the same number of blobs. |
| `--redial-secs <n>` | `PIGEON_REDIAL_SECS` | 5 | Seconds between attempts to reconnect to peers that are down. Greater than zero. |
| `--request-timeout-secs <n>` | `PIGEON_REQUEST_TIMEOUT_SECS` | 30 | Seconds one mailbox request (up to a 256 KiB blob) may take. 1 to 120: the node refuses to start with 0 or with 121 or more, naming the flag, because every hold of a stream and of a read budget lasts as long as this timeout. |
| `--idle-timeout-secs <n>` | `PIGEON_IDLE_TIMEOUT_SECS` | 60 | Seconds an idle connection is kept. Greater than zero. |
| `--challenge-ttl-secs <n>` | `PIGEON_CHALLENGE_TTL_SECS` | 30 | Seconds a read challenge stays valid. 1 to 300. |
| `--max-challenges <n>` | `PIGEON_MAX_CHALLENGES` | 65536 | Most read challenges open at once over all peers. 1 to 262144. |
| `--max-challenges-per-peer <n>` | `PIGEON_MAX_CHALLENGES_PER_PEER` | 16 | Most read challenges open for one peer: a backstop next to the per-prefix limit. At least 1, at most `--max-challenges`. |
| `--max-challenges-per-prefix <n>` | `PIGEON_MAX_CHALLENGES_PER_PREFIX` | 16 | Most read challenges open for one source prefix; beyond it the oldest challenge of that prefix is dropped, whatever peer ids hold them. At least 1, at most `--max-challenges`. |
| `--max-incoming-connections <n>` | `PIGEON_MAX_INCOMING_CONNECTIONS` | 118 | Most established incoming connections of the node over all sources (see [Memory a node needs](#memory-a-node-needs)). The private networks take their share of it. Greater than zero, and at most 16374 with 4 or more streams per connection (`--max-streams-per-connection`), 21835 with 3, 32758 with 2 and 65526 with 1; above that the node refuses to start, also with forwarding off. |
| `--max-notify-streams <n>` | `PIGEON_MAX_NOTIFY_STREAMS` | none | Most accepted new-message notice streams the node holds over all connections (see [New-message notice streams](#new-message-notice-streams)). 1 to `--max-incoming-connections` less the share of the private networks; unset, half of it (59 at the default). A client that gets no place polls as before. |
| `--max-parked-request-buckets <n>` | `PIGEON_MAX_PARKED_REQUEST_BUCKETS` | 65536 | Most request buckets of closed connections kept over all source prefixes (see the paragraph after this table). At least `--max-incoming-connections`, at most 262144. |
| `--max-pending-incoming <n>` | `PIGEON_MAX_PENDING_INCOMING` | 128 | Most incoming TCP connections still in their handshake. Greater than zero, and above 8 (see `--max-pending-per-prefix`). With `--private-peer`, also above 8 times `--max-pending-per-ipv6-48` plus 2 for each address in the longest list. |
| `--max-pending-quic-incoming <n>` | `PIGEON_MAX_PENDING_QUIC_INCOMING` | 256 | Most incoming QUIC connections still in their handshake: slots of their own, so a flood of QUIC Initials takes none of the TCP slots. Above 8 times `--max-pending-per-ipv6-48` (which is never below `--max-pending-per-prefix`), not below `--max-pending-per-ipv6-32`, and at most 4096. Checked with no QUIC address too. |
| `--max-waiting-quic-incoming <n>` | `PIGEON_MAX_WAITING_QUIC_INCOMING` | 256 | Most QUIC connection attempts that wait for the node to take them up; it drops the ones above that with no answer, before any key exchange. 1 to 4096. |
| `--max-pending-per-prefix <n>` | `PIGEON_MAX_PENDING_PER_PREFIX` | 8 | Most incoming connections still in their handshake from one source prefix, for TCP and for QUIC each, so that no fewer than 8 prefixes can fill `--max-pending-incoming`. 1 to the largest value that is at most `--max-incoming-per-prefix` and has 8 times it below `--max-pending-incoming` (15 at the defaults); the node refuses to start with any other value. |
| `--max-pending-per-ipv6-48 <n>` | `PIGEON_MAX_PENDING_PER_IPV6_48` | 8 | Most incoming connections still in their handshake from one IPv6 /48 (see [IPv6 sources](#ipv6-sources)). From `--max-pending-per-prefix` to the least of `--max-pending-per-ipv6-32`, `--max-incoming-per-ipv6-48` and the largest value that has 8 times it below `--max-pending-incoming` (15 at the defaults). |
| `--max-incoming-per-ipv6-48 <n>` | `PIGEON_MAX_INCOMING_PER_IPV6_48` | 16 | Most incoming connections, in their handshake or established, from one IPv6 /48. From `--max-incoming-per-prefix` to `--max-incoming-per-ipv6-32`. |
| `--max-pending-per-ipv6-32 <n>` | `PIGEON_MAX_PENDING_PER_IPV6_32` | 32 | Most incoming connections still in their handshake from one IPv6 /32. From `--max-pending-per-prefix` to the least of `--max-pending-incoming` and `--max-incoming-per-ipv6-32`. |
| `--max-incoming-per-ipv6-32 <n>` | `PIGEON_MAX_INCOMING_PER_IPV6_32` | 64 | Most incoming connections, in their handshake or established, from one IPv6 /32. From `--max-incoming-per-prefix` to `--max-incoming-connections`. |
| `--handshake-timeout-secs <n>` | `PIGEON_HANDSHAKE_TIMEOUT_SECS` | 5 | Seconds a connection may stay in its handshake, one value for TCP and QUIC (it also bounds the node's own dials). 2 to 10: the node refuses to start with 1 or with 11. |
| `--peer-reserved-slots <n>` | `PIGEON_PEER_RESERVED_SLOTS` | 15 | Established incoming slots held back for the nodes of the `--peer` list (see [Handshake slots and the reserve for your peers](#handshake-slots-and-the-reserve-for-your-peers)). 0 to `--max-incoming-per-prefix` less 1. |
| `--max-connections-per-peer <n>` | `PIGEON_MAX_CONNECTIONS_PER_PEER` | 4 | Most established connections to one peer, both directions. At least 1, at most `--max-incoming-connections`. |
| `--max-incoming-per-prefix <n>` | `PIGEON_MAX_INCOMING_PER_PREFIX` | 16 | Most incoming connections from one source prefix. At least 1, at most `--max-incoming-connections`. Lowering it needs a lower `--max-pending-per-prefix` and `--peer-reserved-slots` too, which must stay within it. |
| `--max-streams-per-connection <n>` | `PIGEON_MAX_STREAMS_PER_CONNECTION` | 4 | Most request streams one connection may hold open at once, for each of the two protocols (mailbox and directory) separately, so 8 in all (see the paragraph after this table and [Memory a node needs](#memory-a-node-needs)). 1 to 99: the node refuses to start with 0 or 100 or more, because 100 is the default of its networking library. |
| `--relay-server <bool>` | `PIGEON_RELAY_SERVER` | false | Be a relay for nodes of the public network that nobody can reach: `true` or `false` (see [Nodes behind a router, and the circuit relay](#nodes-behind-a-router-and-the-circuit-relay)). |
| `--max-relay-reservations <n>` | `PIGEON_MAX_RELAY_RESERVATIONS` | 32 | Guests of the relay at once. 1 to 64, and with the relay on at most half of the incoming connections of the public network. |
| `--max-relay-circuits <n>` | `PIGEON_MAX_RELAY_CIRCUITS` | 16 | Circuits of the relay at once, over all guests. 1 to 64. |
| `--public-address <address>` | `PIGEON_PUBLIC_ADDRESS` | none | An address at which others reach this node, like `/ip4/<ip>/tcp/<port>` or `/ip4/<ip>/udp/<port>/quic-v1`. Repeatable, up to 8. The node tells it to other nodes and asks no relay. |
| `--relays <n>` | `PIGEON_RELAYS` | 3 | Relays to ask for a place when nobody can reach this node. 0 to 8, and 0 asks none. |
| `--data-plane-store-cap <bytes>` | `PIGEON_DATA_PLANE_STORE_CAP` | none | The most bytes that the objects of all networks take on the disk, with the proofs of their blocks. Without it the node stores no objects. With it the node also gives its objects to other nodes. 1048576 (1 MiB) to 1152921504606846976 (2^60) (see [Large objects](#large-objects)). |
| `--data-plane-block-kib <KiB>` | `PIGEON_DATA_PLANE_BLOCK_KIB` | 256 | The size of the blocks of an object that this node makes. 64, 128, 256, 512 or 1024. |
| `--data-plane-serve-gib-per-day <GiB>` | `PIGEON_DATA_PLANE_SERVE_GIB_PER_DAY` | 64 | The most GiB of blocks that each network of this node gives to other nodes in 24 hours (see [Large objects](#large-objects)). It has an effect only with `--data-plane-store-cap`. 1 to 131072. |
| `--member-forwarding <bool>` | `PIGEON_MEMBER_FORWARDING` | false | Pass encrypted data on between two nodes of one network that cannot reach each other: `true` or `false` (see [Passing data on between two nodes](#passing-data-on-between-two-nodes)). On the public network it needs `--relay-server true` too. |
| `--max-forwarded-paths <n>` | `PIGEON_MAX_FORWARDED_PATHS` | 16 | Transfers that the node passes on at once on the public network, over all sources. 1 to 128. A private network has 4 of its own, or this number when it is lower. |
| `--forwarded-gib-per-day <n>` | `PIGEON_FORWARDED_GIB_PER_DAY` | 10 | GiB that the node passes on in 24 hours, for each of its networks. 1 to 1024. |
| `--ipv4-prefix-bits <n>` | `PIGEON_IPV4_PREFIX_BITS` | 32 | Bits of an IPv4 address that form its source prefix. 1 to 32. |
| `--ipv6-prefix-bits <n>` | `PIGEON_IPV6_PREFIX_BITS` | 56 | Bits of an IPv6 address that form its source prefix. 1 to 128. |
| `--requests-per-second <n>` | `PIGEON_REQUESTS_PER_SECOND` | 10 | Requests per second, mailbox and directory together, that one connection may sustain (one bucket for both protocols, [ADR 0014 section 2.1.1](../adr/0014-identity-record-transport.md#211-values-and-rules)); over it, a request is dropped unanswered. Greater than zero. |
| `--request-burst <n>` | `PIGEON_REQUEST_BURST` | 20 | Requests one connection may send at once after being idle. Greater than zero. |
| `--prekey-requester-per-hour <n>` | `PIGEON_PREKEY_REQUESTER_PER_HOUR` | 10 | One-time prekeys one requester (a source prefix, not a peer id) may take per hour from one device. At the limit the bundle is served without a one-time prekey. 1 to 60. |
| `--prekey-requester-burst <n>` | `PIGEON_PREKEY_REQUESTER_BURST` | 5 | One-time prekeys one requester may take from one device at once after being idle. 1 to 20, and not above `--prekey-requester-per-hour`. |
| `--prekey-target-per-hour <n>` | `PIGEON_PREKEY_TARGET_PER_HOUR` | 200 | One-time prekeys handed out per hour for one device, over all requesters. 1 to 1000, and not below `--prekey-requester-per-hour`. |
| `--max-one-time-prekeys-per-device <n>` | `PIGEON_MAX_ONE_TIME_PREKEYS_PER_DEVICE` | 100 | Most one-time prekeys kept for one device; keys that do not fit are rejected and none is deleted. 1 to 100. |
| `--intro-budget-bytes <n>` | `PIGEON_INTRO_BUDGET_BYTES` | none | Bytes of the intro storage budget (first messages from strangers), separate from `--max-total-bytes`. When not set it is 1/16 of `--max-total-bytes`, raised to 134217728 (128 MiB) with a private network. At least 16777216 (16 MiB), and 134217728 with a private network: with a quota under 256 MiB the node refuses to start until this is set. One queue may hold at most `max(budget / 64, 1 MiB)`, and one source prefix over all queues at most `max(budget / 64, 256 KiB)`. |
| `--intro-linking-reserve-bytes <n>` | `PIGEON_INTRO_LINKING_RESERVE_BYTES` | none | Bytes of the intro budget kept for temporary linking queues; strangers' queues cannot use them and linking cannot use the rest. When not set it is 1/16 of the intro budget. At least 1048576 (1 MiB), and it must leave at least 256 KiB of the budget. |
| `--intro-prefix-queue-divisor <n>` | `PIGEON_INTRO_PREFIX_QUEUE_DIVISOR` | 4 | One source prefix may hold at most `1 / n` of a queue's byte cap and of its blob cap (`--max-blobs-per-mailbox`, rounded down) in that one queue, so one prefix cannot fill a queue. At least 2. The node refuses to start when the queue's byte cap divided by `n` is under 256 KiB (one largest first message; 1 MiB / 4 at the default) or when `--max-blobs-per-mailbox` is below `n`. |
| `--intro-expiry-days <n>` | `PIGEON_INTRO_EXPIRY_DAYS` | 30 | Days after which an unread intro blob is deleted. 1 to 30. |
| `--intro-expiry-sweep-secs <n>` | `PIGEON_INTRO_EXPIRY_SWEEP_SECS` | 3600 | Seconds between two sweeps that delete the expired intro blobs and give their budget back. 60 to 86400. A blob that expired is never served, whether or not a sweep has run; the sweep only frees the space of queues nobody writes to or reads. |
| `--intro-requester-per-hour <n>` | `PIGEON_INTRO_REQUESTER_PER_HOUR` | 10 | Intro tickets one requester (a source prefix, not a peer id) may take per hour for one device. 1 to 60. |
| `--intro-requester-burst <n>` | `PIGEON_INTRO_REQUESTER_BURST` | 5 | Intro tickets one requester may take for one device at once after being idle. 1 to 20, and not above `--intro-requester-per-hour`. |
| `--intro-target-per-hour <n>` | `PIGEON_INTRO_TARGET_PER_HOUR` | 200 | Intro tickets issued per hour for one device, over all requesters. 1 to 1000, and not below `--intro-requester-per-hour`. |
| `--intro-prefix-per-hour <n>` | `PIGEON_INTRO_PREFIX_PER_HOUR` | 100 | Intro tickets one source prefix may take per hour over all devices. 1 to 1000. |
| `--intro-prefix-burst <n>` | `PIGEON_INTRO_PREFIX_BURST` | 20 | Intro tickets one source prefix may take over all devices at once after being idle. 1 to 100, and not above `--intro-prefix-per-hour`. |
| `--linking-publish-per-hour <n>` | `PIGEON_LINKING_PUBLISH_PER_HOUR` | 10 | Temporary device-linking bundles one source prefix may publish per hour ([ADR 0025 section 9.5](../adr/0025-device-linking-bundle.md#95-the-node), limits). One token is spent for every publish that gets past the checks of its size, structure, time and source prefix, whatever the answer. 1 to 60. |
| `--linking-publish-burst <n>` | `PIGEON_LINKING_PUBLISH_BURST` | 5 | Linking publishes one source prefix may make at once after being idle. 1 to 20, and not above `--linking-publish-per-hour`. |
| `--max-concurrent-record-verifications <n>` | `PIGEON_MAX_CONCURRENT_RECORD_VERIFICATIONS` | half of the cores the machine reports, rounded up, at most 64; 1 when the node cannot tell | Most record signature checks that run at once for the directory (see [Limits on record verification](#limits-on-record-verification)). 1 to 256. |
| `--max-queued-record-verifications <n>` | `PIGEON_MAX_QUEUED_RECORD_VERIFICATIONS` | 64 | Requests that wait, in arrival order, for a verification place when every one is taken; a request that finds the queue full is dropped without an answer. 1 to 1024; zero is refused. |
| `--max-directory-jobs <n>` | `PIGEON_MAX_DIRECTORY_JOBS` | 256 | Directory requests in flight for each of two classes, publishes and fetches; a request over its class bound is dropped without an answer. 1 to 2048, and greater than `--max-concurrent-record-verifications` plus `--max-queued-record-verifications`. |
| `--max-concurrent-publishes-per-prefix <n>` | `PIGEON_MAX_CONCURRENT_PUBLISHES_PER_PREFIX` | 2, or the verification limit when that is smaller | Publish requests one source prefix may have in flight, from the moment the node takes the request until the answer is taken; a publish over the share is dropped without an answer. At least 1 and at most `--max-concurrent-record-verifications`. See [Limits on record verification](#limits-on-record-verification). |
| `--max-mailbox-register-jobs <n>` | `PIGEON_MAX_MAILBOX_REGISTER_JOBS` | 16 | `Register` requests in flight on the blocking pool; a request over the bound is dropped without an answer (see [Mailbox jobs and the Register rate](#mailbox-jobs-and-the-register-rate)). 1 to 256. |
| `--max-mailbox-write-jobs <n>` | `PIGEON_MAX_MAILBOX_WRITE_JOBS` | 32 | Requests that can change a stored row (`Put`, `PutIntro`, `ReadIntro`, `ConfirmMailbox`, `ConfirmIntro`, and the linking publish, close and confirm) in flight; the two confirms take at most half of them (at least 1); a request over the bound is dropped without an answer. 1 to 512. |
| `--max-mailbox-read-jobs <n>` | `PIGEON_MAX_MAILBOX_READ_JOBS` | 32 | Requests that read (`Get`, `ReserveIntro`, `FetchLinkingBundle` and every challenge; `ReserveIntro` and `FetchLinkingBundle` first delete the intro queues that expired) in flight; a request over the bound is dropped without an answer. 1 to 512. |
| `--register-burst-per-prefix <n>` | `PIGEON_REGISTER_BURST_PER_PREFIX` | 64 | `Register` requests one source prefix may send at once after being idle: one linking device in every network. 1 to 1024. |
| `--registers-per-hour-per-prefix <n>` | `PIGEON_REGISTERS_PER_HOUR_PER_PREFIX` | 60 | `Register` requests one source prefix gets per hour; a request over the rate is dropped without an answer, before any signature check. 1 to 3600. |
| `--mailbox-read-budget-mib <n>` | `PIGEON_MAILBOX_READ_BUDGET_MIB` | 128 | MiB of `/pigeon/mailbox/1` requests in flight, from the first byte of a request to the end of its job (see [Mailbox byte budgets](#mailbox-byte-budgets)). A request that does not fit is answered `INTERNAL` before its body is read. 1 to 1024. |
| `--mailbox-response-budget-mib <n>` | `PIGEON_MAILBOX_RESPONSE_BUDGET_MIB` | 128 | MiB of `/pigeon/mailbox/1` answers in flight, from before a request is run to the end of the write; one source prefix holds at most an eighth of it, and never less than one largest answer; an IPv6 source holds the same share at its /48 and at most four times it (and at most half the budget, never below the share) at its /32. A request that does not fit is answered `INTERNAL` and is not run. 2 to 1024. |
| `--directory-read-budget-mib <n>` | `PIGEON_DIRECTORY_READ_BUDGET_MIB` | 32 | MiB of `/pigeon/directory/0` requests in flight, from the first byte of a request to the end of its job (see [Directory byte budgets and the stream limit](#directory-byte-budgets-and-the-stream-limit)). A request that does not fit is dropped without an answer. 1 to 1024. |
| `--directory-response-budget-mib <n>` | `PIGEON_DIRECTORY_RESPONSE_BUDGET_MIB` | 32 | MiB of `/pigeon/directory/0` answers in flight, from before a request is run to the end of the write; one source prefix holds at most an eighth of it, and never less than one largest answer; an IPv6 source holds the same share at its /48 and at most four times it (and at most half the budget, never below the share) at its /32. A request that does not fit is dropped without an answer and is not run. 1 to 1024. |
| `--status-interval-secs <n>` | `PIGEON_STATUS_INTERVAL_SECS` | 5 | Seconds between refreshes of the status file. Greater than zero. |
| `--status-max-age-secs <n>` | `PIGEON_STATUS_MAX_AGE_SECS` | 15 | Age after which `health` treats the status as stale. Must be greater than `--status-interval-secs`. |

**Read challenges.** The node counts an open challenge under the source prefix of the connection that carried the request (the cut that the connection limits use, IPv4 /32 and IPv6 /56 by default, and one shared key for a connection with no IP address, which is never exempt), and also under the peer. Issuing a challenge neither scans the open ones nor depends on how many others hold. At `--max-challenges-per-prefix` the node drops the oldest challenge of that prefix; at the total limit it drops the oldest challenge of the prefix that holds the most (fair share; among prefixes with the same count, the one whose oldest challenge is oldest), not the oldest overall. `--max-challenges-per-peer` stays as a backstop, and a challenge can be used only by the peer it was issued to, never by another peer of the same prefix. **The real bound** (`C` = open-challenge limit, `T` = time to live): a reader with one open challenge is displaced before `T` only when all `C` open challenges belong to different source prefixes and its own is the oldest. That takes `C - 1` challenges from `C - 1` distinct source prefixes, all arriving inside the reader's own window between getting its challenge and using it (using it removes it); the window is at most `T` and normally one round trip, so the flood needs at least `(C - 1) / window` distinct source prefixes per second (about 2184 per second even for a whole `T` of 30 s, with the defaults), however many peer ids each prefix uses. The request rate per source prefix (see "Request buckets of closed connections" below, which states the bound of `k x (burst + rate x t)` requests that a prefix with `k` slots is served over `t`) bounds each prefix as well. **The cost for a shared prefix:** the 16 open challenges of a prefix are shared by everyone behind it (one NAT, one VPN exit), so a co-tenant that asks often evicts the others' oldest challenges, who ask again; and a prefix is scarcer than a peer id but not unforgeable (an IPv6 attacker holds many /56 prefixes), so the count raises the price of a flood and does not forbid it.

**The connection gate** is the first behaviour of the swarm, so a refused connection costs no stream, buffer or task; it acts after the transport accepted the connection, so it does not bound what a flood of QUIC handshakes from real addresses costs the processor; the firewall rule does (see [QUIC listener](#quic-listener)).

**Configured peers.** The exemption works only on the node that lists the sender: if A replicates to B, B must list A, otherwise B limits A's replicas like any other connection. A configured peer stays bound by the connection limits (4 connections per peer by default).

**Source prefix grouping:** the prefix is cut from the remote IP address the transport saw. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is counted as the IPv4 address `a.b.c.d`, so the mapped form cannot dodge the IPv4 limit. An address with no IP component is refused (fail closed).

**Streams per connection.** A client sends its requests one after the other, so
one stream at a time is all a connection needs, and the default of 4 per protocol
leaves room. `--max-streams-per-connection`
caps the streams a connection holds open for the mailbox protocol and, separately,
for the directory protocol; a stream over the cap is dropped before the node
reads its request. The cap bounds concurrent streams, not memory: a node still
reads and decodes each request on an admitted stream, up to the size cap of its
protocol, before the request rate is checked, and an answer of about 1 MiB can be
held for a slow reader until the request timeout. The byte budgets bound that
memory (see [Mailbox byte budgets](#mailbox-byte-budgets) and
[Directory byte budgets and the stream limit](#directory-byte-budgets-and-the-stream-limit)).
A client sends one request at a time on each of its connections (the SDK transport is serial), so 4 refuses no real client.

**What the log says about dropped requests.** A request dropped for its rate and
an answer that could not be sent because the requester closed its stream are not
logged one by one. The node counts them and writes one `WARN` line per protocol
every 60 seconds, and once more when it stops, with the two counts
(`dropped_over_rate`, `responses_not_sent`) and no peer or address. A stream
dropped over `--max-streams-per-connection` is dropped by the networking library,
whose own warning for it is hidden by the log filter whatever `RUST_LOG` says
(`docs/security/logging.md`).

**Request buckets of closed connections.** A connection that closes keeps its
request bucket, under its source prefix, until the bucket would be full again,
so reconnecting does not bring back the burst. `--max-parked-request-buckets`
bounds those kept buckets over all prefixes (the prefix share is
`--max-incoming-per-prefix`); the node keeps them in memory only, and a restart
clears them. When an attacker holds the store at its total, a source prefix that
has no kept bucket starts with an empty bucket and earns requests at
`--requests-per-second`, with no burst, until its bucket would have been full
(`--request-burst` divided by `--requests-per-second` seconds). At the defaults,
4097 distinct source prefixes are the first that make the store drop a bucket
(4096 fill it), and holding it full takes 32768 handshakes a second (computed
from the defaults, not measured on a node). Each kept bucket costs about 0.55 KiB
of memory in the worst case, so the store takes about 35 MiB at the default
65536 and about 140 MiB at the ceiling 262144 (computed from the standard
library layouts, not measured). Connections you dial yourself always start with a full bucket. The next connection from that prefix takes the fullest kept bucket instead of a fresh one. A prefix with `k` slots is therefore served at most `k x (burst + rate x t)` requests over `t`. A request on a connection the node never saw open is refused.

`--help` prints the same list from the program itself, and `--version` prints
the version.

## Limits on record verification

Publishing an identity record (an identity document, a profile, a device list, a
device bundle or a batch of one-time prekeys) makes the node check signatures, and
an ML-DSA signature check is the most expensive thing the directory does. Three
settings bound that work so a flood of publishes cannot starve the node.

**The limit and its queue.** At most `--max-concurrent-record-verifications`
requests hold a verification place at once. A request that finds every place
taken waits in a queue of `--max-queued-record-verifications` places, served in
arrival order, and a request that finds the queue full is **dropped without an
answer**: the stream ends with no bytes, like a request over the request rate, and
the node logs no error for it. Nothing about the record was decided or stored, so
the sender can send it again. The node does not tell the sender why, because an
answer would say something about the record that was never checked.

**What takes a place and what does not.** A fetch never takes a place and is
never queued, even when every place is taken and the queue is full, and neither
does an answer that needs no signature check: a record that does not decode, a
version at or below the stored one for an identity document or a profile, a
byte-identical retry of those, an unknown account, a writer that is not the
active holder of a device, a first identity document that a closed or full node
refuses. A device bundle and a batch of one-time prekeys take a place even when
they turn out to be stale or identical, because the node checks their signature
before it compares the version (checking the version first would tell a stranger
the stored version of every device). A device list below the stored version takes
a place only when it carries a revocation the node has not learned yet, and a
device list that is refused as a `CONFLICT` takes one. A publish for an account
whose key is not in the node's memory (after a start, after a removal of the
account, or when the memory of keys is full) takes one too, whatever the
answer. One request holds at most one place, kept from its first signature until
it is stored, and a place is given back as soon as the record is stored or refused;
a device bundle or a batch of one-time prekeys gives its place back before it asks
for the database write lock.

**A revocation can be dropped.** A device list that revokes a key is a publish
like any other: when the queue is full it is dropped, and the revoked key stays
active on this node until the list is sent again. A client that sees no answer
should send it again.

**The job bound.** `--max-directory-jobs` bounds the requests being worked on, for
each of the two classes (publishes and fetches) on its own, so a flood of
publishes never takes a place a fetch needs. A request over the bound of its class
is dropped without an answer before any work starts. The bound must exceed the
limit plus the queue, and the node refuses to start otherwise. A publish can be
dropped at this bound even while the queue has room: a publish that is waiting for
the database write lock holds its job until it is stored, and a flood of valid,
public device bundles can fill the bound that way. At the defaults the requests
held by the two classes are at most 32 MiB (512 requests of up to 64 KiB). The
node allows one blocking thread for each job of both classes and one more for the
intro sweep of each network, and one for the look for changed members of each private
network, so no job ever waits in an unbounded queue of the runtime.

**Choosing values.** The default limit leaves half of the cores to the event loop
and the fetches, since the checks run on threads that compete with it. A node
that serves many accounts may raise it up to 256; raise
`--max-directory-jobs` with it, or the node refuses to start. The limit is per
node, not per sender: how many publishes one source prefix may have in flight is
the next setting.

**The share of one source prefix.** `--max-concurrent-publishes-per-prefix` is how
many publish requests (an identity document, a profile, a device list, a device
bundle or a batch of one-time prekeys) one source prefix may have in flight at once,
counted from the moment the node takes the request until the answer is taken.
The default is 2, or `--max-concurrent-record-verifications` when that is smaller
(a node with one verification place gets a share of one and starts); a value above
that limit is refused at start, because it would limit nothing, and so is zero. A
source prefix is the IPv4 address or the IPv6 /56 the connection came from, the same
unit as `--max-incoming-per-prefix`. An IPv6 source also counts at its /48, where it
may have the same share in flight, and at its /32, where it may have at most four
times the share and at most half of `--max-concurrent-record-verifications` (and never
less than the share): 2 per /48 and `min(8, floor(L / 2))` per /32 (never fewer than the share) at the default, so
opening connections from the other /56s of one /48 gives no more places. An IPv4
address, or an IPv6 address that embeds one, counts at its one prefix. The share is by prefix and not by peer, because
a client picks a new peer identity for every connection. A publish over its share is
**dropped without an answer** like one over the queue, before it takes a job or a
place in the verification queue, so one prefix can never fill the queue that every
other prefix waits in. A fetch takes no share and is served while a prefix holds its
whole share. Every publish counts against its own prefix until its answer is
taken: one that is answered without a verification place (a version at or below the
stored one of an identity document or a profile, a retry of those, an invalid record
refused before its signature) never waits for a place, and one that takes a place (a
stale or identical device bundle or batch of prekeys, a record whose signature is
invalid) queues like any other publish. A connection that closes while its request is still being worked on does not free the
place. A connection the node dialed itself, and a request that outlived its
connection, share one bucket, and a configured `--peer` has no exemption: that
exemption is from the request rate only.

**What the share does not bound.** An attacker with many prefixes (a single IPv6
customer holds at least a /56 of its own) has one share for each, so against many
prefixes the global limit and the job bound are the protection, not this share:
to hold every verification place and queue place an attacker needs
(limit + queue) / share prefixes, 34 at the defaults on 8 cores and 640 at the top
values, and 128 prefixes fill the publish jobs; one IPv6 /48 holds 256 /56 prefixes.
Clients that reach the node through one address (a reverse proxy, a NAT or a
co-tenant) also share one share: behind a proxy that presents every client as one
address, 2 in flight is the limit for all of them together, and an operator in
that position should raise the flag, up to `--max-concurrent-record-verifications`.
The prefix is the address the transport saw, cut as the connection gate cuts it.

## Mailbox jobs and the Register rate

A request of `/pigeon/mailbox/1` is never worked on by the thread that keeps the
connections of the node running. It runs on a pool of blocking threads, in one of
three classes with a bound of its own, so a flood of one class cannot take a place
that another needs:

- **Register**: `Register` (`--max-mailbox-register-jobs`, default 16).
- **Write**: every request that may change a stored row: `Put`, `PutIntro`,
  `ReadIntro` (it deletes the rows of expired blobs), `ConfirmMailbox` and
  `ConfirmIntro` (they delete blobs), and the linking publish, close and confirm
  (`--max-mailbox-write-jobs`, default 32). `ConfirmMailbox` and `ConfirmIntro`
  together hold at most half of these places, and at least one: 16 at the
  default. A confirm takes its part of that half first and then a write place, so
  a flood of confirms always leaves the other half to `Put` and the other writes.
  With `--max-mailbox-write-jobs 1` the one place is shared by all of them.
- **Read**: `Get`, `ReserveIntro`, `FetchLinkingBundle` and every challenge
  (`--max-mailbox-read-jobs`, default 32). `ReserveIntro` and `FetchLinkingBundle`
  first delete the intro queues that have expired, as the periodic sweep does:
  each expired queue is deleted once, whatever the request rate, on the intro
  store's own connection and not the mailbox store's.

A request that finds its class full is **dropped without an answer**, like one
over the request rate of its connection: the stream ends with no bytes, so a
flood cannot make the node queue requests without limit. A client that gets no
answer sends the request again later. The place returns when the node has taken
the answer. At the defaults the requests held by the three classes are at most
64 MiB (a write or a read can hold up to 1 MiB of blobs and a `Register` a few
hundred bytes), at the ceilings about 1 GiB. The node allows one blocking thread
for each job of every class, the two directory classes included, and one more for
the intro sweep of each network: 593 at the defaults, and two more for each private
network (its sweep and the look for changed members), so no job ever waits in an unbounded queue of the runtime. A node
with a store cap for large objects has 18 more, however many networks it has: 611 at the defaults.

**The Register rate.** Before a `Register` takes a place, the node counts it
against its source prefix (the same unit as `--max-incoming-per-prefix`):
`--register-burst-per-prefix` at once after being idle, then
`--registers-per-hour-per-prefix`. The defaults, 64 and 60 an hour, let one
linking device register a mailbox in each of up to 64 networks at once, and then
a prefix sends one `Register` a minute. A `Register` over the rate is dropped
without an answer, with no place, no thread and no signature check. Every
`Register` that passes the request rate of its connection is counted, a bad
signature included, and so is every `--peer`: a node never replicates a
registration. A connection the node dialed has no source prefix, and all of them
share one count. The count is in memory: a restart clears it. The node keeps at
most `--max-parked-request-buckets` of these counts; when an attacker holds them
all, a prefix that has none starts empty and its first `Register` waits up to a
minute. A rotation (a new version of a mailbox the node holds) counts like any
other `Register`, so a client that rotates many mailboxes from one address, or a
node behind a shared address, may see the answers stop for a while: send the
newest version again after a minute, and do not rotate again because of silence.

The drops are counted, not logged one by one: once a minute the node writes one
line with the number of `Register` requests dropped over the rate and the number
of requests dropped for a full class.

With the default 1 GiB total and the 1 MiB least share of a mailbox, an open node has 1 024 mailbox slots and one source prefix holds at most 16 of them ([the share of one source prefix](#the-share-of-one-source-prefix)); 64 source prefixes take them all with the burst alone.

## Mailbox byte budgets

Two budgets bound the memory that the requests of `/pigeon/mailbox/1` and their
answers hold at once, whatever the number of connections. The node reserves the
bytes of a request after its first byte and before it reads the rest
(`--mailbox-read-budget-mib`, default 128 MiB), and the bytes of an answer before
it runs the request (`--mailbox-response-budget-mib`, default 128 MiB). A reserve
is of the largest message of the kind of request, not of what it turns out to be,
and it returns when the request ends, whichever way: the answer is written, the
request is refused, the stream is reset or the request times out. A request that
does not fit a budget is answered `INTERNAL`, which the SDK returns to its caller
as a transport error (`Rejected(INTERNAL)`); the SDK does not send the request
again on its own, so the caller decides when to retry. A node at its connection limit
with every client sending a full-size `Put` at the same instant can refuse the
last of them; raise the read budget for that. Over-budget requests are counted
in the one summary line a minute, as `over_budget`, with no peer or address.
At the default read budget of 128 MiB, 512 x `MAX_REQUEST_BYTES` is 128.08 MiB, so 511 full-size requests fit, more than the 472 mailbox streams of the 118 connections x 4 of the defaults.
The memory bound with its terms is in ADR 0021 section 2.14.

## Directory byte budgets and the stream limit

The directory protocol has two
byte budgets like the mailbox protocol: `--directory-read-budget-mib` for the
requests in flight and `--directory-response-budget-mib` for the answers in
flight. A request that does not fit is dropped without an answer, right after its
first byte, because the directory has no code for "busy"; the client sees its
stream end and retries when it chooses. The node counts these in the one summary
line it writes every 60 seconds (`over_budget`) and writes no line per request.

A connection also holds at most `V = 2 x --max-streams-per-connection + 5`
streams (13 at the default): the two protocols at their cap, the four streams
of the node's own identify exchange and the one notify stream (see [New-message notice streams](#new-message-notice-streams)). A peer that opens more than that loses its
connection. The node does not answer `ping`: the streams that carry it would stay
open for the whole connection. When you turn QUIC on, the same stream limit and
receive windows apply to it.

What the node can hold in receive windows is `connections x V x about 0.76 MiB`
(801 312 bytes a stream): 9.93 MiB per connection and 1.14 GiB at the 118
connections the node admits, at the defaults (computed: 118 x 13 x 801 312 =
1 229 212 608 bytes; at 512 connections and 16 streams it would be 13.8 GiB, which
fits no real host). It holds them only while its own write on a stream is blocked because
the peer does not read, and that can last for three reasons:

- the stream is still negotiating its protocol: at most 10 seconds;
- the stream is an inbound `identify` exchange (at most 10 per connection): up to
  60 seconds, a limit of the libp2p library;
- the node answered a request before the request ended (a directory request that
  starts no request, a mailbox request over the read budget): up to the request
  timeout, 30 seconds by default and at most 120 (`--request-timeout-secs` is
  validated to 1 to 120).

A peer that keeps these streams open needs about 8.2 MB/s (66 Mbit/s) to hold
the 1.14 GiB (computed, ADR 0021 section 2.14). That is a stated residual (ADR
0021 section 2.14, and the threat model section 2.9), and it is inside the memory
budget below: the defaults are sized for a host of 2 GiB with QUIC off and no private network. If you turn QUIC on, its streams hold at most about 15 percent more
than this (1.31 GiB, derived from the library source, not measured), and QUIC
stays off by default until the M5 distributed DoS run ([ADR 0003 section 6.1](../adr/0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run)).

The directory read budget has no share per source prefix, like the mailbox one:
with the connection limit raised to 128, eight source prefixes at the connection and stream limits can fill it, and while they
do other directory requests are dropped without an answer (the client sees its
stream end and retries when it chooses). Nothing is stored in part.

### IPv6 sources

The node counts an IPv6 source by its `/56` (`--ipv6-prefix-bits`) and, on top of that,
by its `/48` (one end site) and its `/32` (the smallest allocation to a provider), each
with a cap for connections in their handshake (for TCP and for QUIC each) and a cap for all
incoming connections:
the four IPv6 cap flags of the table above. A wider prefix holds the narrower ones, so each
cap is at least the one below it and at most the one above it, and the node refuses to
start with caps out of that order. At the defaults, 16 `/48`s in at least 4 `/32`s fill the
TCP handshake slots, and 8 `/48`s in at least 2 `/32`s hold the established slots that the
reserve leaves to other nodes.

An IPv6 source that embeds an IPv4 address counts as that IPv4 address and gets no `/48`
or `/32` count: an IPv4-mapped address (`::ffff:a.b.c.d`), a 6to4 address (`2002::/16`),
a Teredo address (`2001:0::/32`, its client address) and an address of the well-known
NAT64 prefix (`64:ff9b::/96`). The local-use NAT64 prefix `64:ff9b:1::/48` and
network-specific NAT64 prefixes are counted as native IPv6; if you translate IPv4 clients
to an IPv6-only node, use the well-known prefix.

### Handshake slots and the reserve for your peers

A connection that has not finished its handshake holds a slot until it does or until
`--handshake-timeout-secs` passes. TCP and QUIC have slots of their own:

| | Slots | Share of one source prefix | Prefixes that fill them | New connections a second that keep them full |
| --- | --- | --- | --- | --- |
| TCP | 128 (`--max-pending-incoming`) | 8 (`--max-pending-per-prefix`) | 16 | 128 / 5 = 25.6 |
| QUIC | 256 (`--max-pending-quic-incoming`) | 8, counted apart from TCP | 32 | 256 / 5 = 51.2 |

A QUIC packet with a forged address takes no slot: the node first asks the source to show that
it receives at its address. A QUIC handshake takes no TCP slot and nothing of the TCP share of
its address either, and it counts against `--max-incoming-per-prefix` only when it is done. A
TCP connection counts against it from its first packet.

The established slots (`--max-incoming-connections`) are shared by everyone, so
`--peer-reserved-slots` holds some back for the nodes you list with `--peer`. The
reserve that acts is the setting or the number of distinct peer ids in `--peer`,
whichever is fewer: with no `--peer` it is 0 and every slot is open to anyone. A node
that is not on your list is admitted only while the connections of unlisted nodes
are below `--max-incoming-connections` less the reserve; a node on your list is admitted
while all established connections are below `--max-incoming-connections`, and
`--max-connections-per-peer` still applies. The reserve goes by the peer id that
the handshake authenticated, not by the address, so another key from a listed node's
address gets no reserved slot. At the defaults and with 15 or more peers listed,
strangers still need 7 source prefixes to hold their 103 slots; beside 3 private
networks they need 4 to hold 55.

The reserve acts when the handshake is done: a listed node that dials in still needs
a free handshake slot of its transport, so it cannot come in while those are full. The
node's own connections to its `--peer` list are not counted by the pending slots, which
keeps a link between two nodes that list each other.

A private network keeps handshake slots for its own list. For each distinct IP address
in its `--private-peer` list, two of its `--max-pending-incoming` slots take handshakes
from that address only, from any port. Everyone else shares the rest: 126 slots with one
address in the list, 112 with eight. Without the network key, 16 addresses can hold
those for as long as they like, and then a node that is not on the list cannot connect:
254 of 258 attempts were refused in a test, and none of 204 from a listed address.

So list every node that must be able to connect to this one. Three things to know:

- The address must be the one the node connects from. If it changes, or if the node uses
  temporary IPv6 addresses, the node is treated like any other host: give it a fixed
  address and update the list, then restart this node.
- Two nodes behind one address share the two slots of that address, and so does everyone
  else behind it. A stranger behind the same router or the same carrier can hold both.
  Give an important node an address of its own.
- Behind a proxy that hides the address of the caller, no address matches, and no slot
  is kept for anyone.

`--max-pending-incoming` must stay above 8 times `--max-pending-per-ipv6-48` plus 2 for
each address in the longest list, or the node refuses to start. The defaults allow every
list. The slots are for the handshake only: they keep no place among the established
connections of the network.

### Memory a node needs

At the defaults the limits of the node bound 1.74 GiB, 1.81 GiB with about 64 MiB for the runtime, the database and the
code (computed from the terms of ADR 0021 section 2.14: the four byte budgets
480 MiB, the decode copies 16 MiB, the receive windows 1.14 GiB, the frame bodies 118 MiB, one of up to 1 MiB per connection), 1.86 GiB with a
QUIC listener on. The 480 MiB counts each read budget twice, because its read buffer grows by doubling: 2 x 128 + 128 MiB for the mailbox pair and 2 x 32 + 32 MiB for the directory pair. The bound leaves out the system itself, the connections still in their handshake, the connections the node dials to its
`--peer` nodes, the node's bounded tables (read challenges, kept request buckets, caches), the buffers of forwarding when it is on ([Passing data on between two nodes](#passing-data-on-between-two-nodes)) and, with QUIC on, up to 100 MiB of packets of attempts that wait, which the QUIC library holds: a host with **2 GiB of memory** and QUIC
off leaves about 198 MiB for them and is what the defaults are sized for; with QUIC on, 2 GiB leaves about 145 MiB, which is too
little. Each private network adds 25 MiB, and the first one 25 MiB more, for the page caches of its stores, and up to
11.66 MiB for its members, which the node keeps in memory: with 3 private
networks the bound is 1.87 GiB, 1.94 GiB with the runtime, and a 2 GiB host with QUIC off leaves about 64 MiB, which is too
little. A private network holds at most 28 672 accounts. Connections through a relay add at most 5 MiB (computed).

**A node that stores large objects** (`--data-plane-store-cap`) needs up to 33.75 MiB more to serve them: 32.75 MiB for the
512 streams that it answers at once, a piece of 64 KiB and a proof of 1.5 KiB for each, and 1 MiB for the 16 reads of
the disk. Each private network adds 2.56 MiB for 40 more streams. The bound is then 1.78 GiB, 1.84 GiB with the runtime, and
a 2 GiB host with QUIC off leaves about 164 MiB, about 112 MiB with QUIC on. With 3 private networks it is 1.92 GiB,
1.98 GiB with the runtime, and leaves about 23 MiB. To get the 198 MiB back, lower `--max-incoming-connections` by 4 more
than the next paragraph says (computed, for up to 3 private networks).

These numbers are for serving. While the node [fetches an object](#fetching-an-object-from-another-node) it needs up to 12 MiB
more: 12 blocks of at most 1 MiB (computed). The connections that it opens for that, at most 8, are left out like those to
`--peer` nodes. A node on a host of 2 GiB that does so lowers `--max-incoming-connections` by one
more.

**With private networks 2 GiB is not enough at the defaults.** Give the node 2.25 GiB for up to 3 networks and 37 MiB more
for each further one (40 MiB on a node that stores large objects), or lower `--max-incoming-connections` by 6 for the first network and by 4 for each further one (118 to
104 with 3), and by 17 in all with QUIC on and 3 networks (118 to 101): that keeps about 198 MiB for what the bound leaves
out (computed). Fewer connections leave fewer slots for strangers: 41 and not 55 with 3 networks at 104.

On a smaller host, or with QUIC on, lower
`--max-incoming-connections` (the receive windows are 9.93 MiB and the frame
body 1 MiB for each connection at the default stream cap) and `--max-streams-per-connection`, since
the figure grows with both, and the four byte budgets (`--mailbox-read-budget-mib`,
`--mailbox-response-budget-mib`, `--directory-read-budget-mib`,
`--directory-response-budget-mib`): lowering a read budget by X saves 2X of the bound, a response budget by X saves X. The two read budgets of the
mailbox and the directory protocol are not reached by the 118 established slots at the defaults (all of them hold 123 811 264 B of the mailbox read budget and 30 932 992 B of the directory one); the established slots need 8 IPv4 addresses and the TCP handshake slots 16.

**Why these defaults.** At 512 connections and 16 streams per protocol the receive windows alone would be 13.8 GiB, and a memory kill is a restart that gives every source prefix 256 KiB more intro allowance. At 118 connections and 4 streams (13 streams a connection with the notify stream) the node fits a 2 GiB host with QUIC off and no private network, and the SDK sends one request at a time per connection, so the extra streams bought nothing for the current client. The terms are in [ADR 0021 section 2.14.2](../adr/0021-mailbox-write-permission.md#2142-decision-row-defaults-sized-so-the-admitted-worst-case-fits-a-2-gib-host).

## New-message notice streams

A client that is connected to a node may hold one stream open to be told that
something new landed in its mailbox or its intro queue, instead of reading again
and again (ADR 0036). The node serves `/pigeon/mailbox-notify/1` and
`/pigeon/intro-notify/1` and needs no setting to do it; the caps are these:

- one notify stream per connection (a second one is dropped before a byte of it is
  read), one per mailbox or intro queue (a newer accepted stream replaces the
  older one, which the node closes);
- per source prefix, half of `--max-incoming-per-prefix` (8 at the default of 16),
  never less than 1;
- per node, `--max-notify-streams`, which is half of `--max-incoming-connections`
  when you do not set it (59 at the default of 118). The node refuses to start
  with a value of 0 or above `--max-incoming-connections`. Private networks lower
  both figures: what they take of the connections does not count here.

A stream that holds a place has proved, with the key of a mailbox registered on
this node or the key of a device of an account the node is the custodian of, that
it may hear about that mailbox. A stream that is refused is answered with one
status byte (`0x01` for an unknown or removed id or a proof that does not verify,
`0x02` when the node is full, which keeps the stream it already has) and closed. A
stream that has not sent its proof within `--challenge-ttl-secs` is dropped with no
answer. The node writes one byte at a time and waits for the answer to it: a
heartbeat after 30 seconds with nothing written, a notice when a blob landed, and
it closes a stream that does not answer within 60 seconds. A notice names no
mailbox and no blob. Landings that come while a notice is unanswered give one more
notice after the answer, never a queue. The node closes the stream of a mailbox when
its registration is replaced or removed, and the stream of an intro queue when its
device is revoked. A held stream keeps its connection open, so `--idle-timeout-secs`
does not close it. Each notify stream counts in the stream limit `V` of its
connection, and the default of `--max-incoming-connections` is 118 so that the
memory the receive windows can hold stays where it was (see
[Memory a node needs](#memory-a-node-needs)).

## Mailbox registrations and the database schema

A mailbox is registered with a record signed by the mailbox's own key
(ADR 0021 section 2.3.1). The node keeps the record with its version; a new
version replaces the old one, an older or equal one with different bytes is
refused, and when a registration is removed the node keeps the highest version
it had, so an old record cannot bring the mailbox back.
`--mailbox-admission` and `--max-mailboxes` limit only mailboxes the node
does not hold yet; a valid new version of a mailbox it holds is not
counted against them, needs no admission token and spends none.

`/pigeon/mailbox/1` serves these requests today:

- `Register` takes the record, and a token on a `token` node (see
  [Admission tokens](#admission-tokens)). A node with `--mailbox-admission closed`
  answers `REGISTRATION_CLOSED` for a mailbox it does not hold, and so does a
  `token` node for a request without a token that admits; a node that holds
  `--max-mailboxes` answers
  `QUOTA_EXCEEDED` and removes nothing (the node keeps the count of its
  mailboxes, so a node that sits at its limit scans nothing to refuse a new
  mailbox, even when it is asked again and again). A mailbox may cause at most 16
  accepted registrations at once and then one a minute, however many addresses
  the owner sends them from: past that the node answers `QUOTA_EXCEEDED` too,
  which means the same, wait and retry later with the newest version.
  Replaying older signed versions of the mailbox does not delay the newest one.
  Registering the exact record again answers success and uses none of that
  allowance.
- `Get` reads a mailbox. The reader first asks for a challenge, then signs it
  with the mailbox key, bound to this node's peer id. A challenge is good for
  one try, for the peer it was issued to and for `--challenge-ttl-secs`;
  `--max-challenges`, `--max-challenges-per-prefix` and `--max-challenges-per-peer` bound how many
  are open.
  Reading does not delete the blobs.
- `ConfirmMailbox` deletes blobs the reader has processed: see
  [Confirming read blobs](#confirming-read-blobs).

- `Put` writes a blob: see [Writing to a mailbox](#writing-to-a-mailbox).

- `ReserveIntro`, `PutIntro`, `ReadIntro`, `ConfirmIntro` and the challenge for
  reading an intro queue: see [Intro queues](#intro-queues).

A request that is not a request of the protocol (too large, not protobuf, not in
its one canonical form, or a challenge for the intro ticket purpose, which only
`ReserveIntro` issues) is answered `INVALID`, whatever the reason, and touches
nothing.

**One answer for every refusal.** A record refused for any reason (a version at
or below the floor, a removed registration, the held version with other bytes,
a signature that does not verify) is answered `DENIED`, and so is a `Get` for a
mailbox the node does not hold, with a bad proof, or with a challenge that is
unknown, spent, expired or issued to another peer. The node does not say which
of the reasons it was, because the answer would tell anyone who knows a
mailbox public key which mailbox keys the node holds or once held. An owner that gets
`DENIED` for its current record rotates by signing the next version (the highest
version it ever used plus one) and sending that; it never has to learn the
node's floor. The mailbox quota and the closed switch have codes of their own, but the node
answers them only to a request that carries a record with a valid signature
under the mailbox key, so only the holder of a validly signed record sees them.

The mailbox database has a schema number, 5. A new data directory gets that
schema directly. The node never migrates a database: a node that opens a
`mailboxes.db` of any other schema number stops at start with `unsupported mailbox database
schema <number>: this node reads schema 5` and leaves the file exactly as it
is, with nothing dropped and nothing created. To start over, stop the node and
remove `mailboxes.db` with its `-wal` and `-shm` files; the mailboxes and blobs
it held are lost.

**How `mailboxes.db` is stored.** The file holds blobs that other people sealed
for the mailbox owners. It is written with the same four settings as `intro.db`,
and the node reads each one back at start: `secure_delete` on (deleted pages are
overwritten with zeros), a rollback journal and no write-ahead log,
`synchronous = FULL`, and temporary tables in memory, never in a temporary file.
If any setting does not take hold, the node refuses to start; it never runs with
a weaker setting. A database found in write-ahead-log mode
is switched to the rollback journal at the first start, which needs that no other
process has the file open (one that does makes the start fail after five seconds,
and you stop that process and start again). The rollback journal is not zeroed:
SQLite unlinks it after a commit, so its pre-images can keep old ciphertext in
freed filesystem blocks until those blocks are reused. Protection of data at rest
is the host's disk encryption. Another process can still open the file to look at
it while the node runs; writes are serialized by SQLite's file lock.

Blobs reach a mailbox only through the signed write of `/pigeon/mailbox/1` (ADR 0021
section 2.12); the node serves no other mailbox protocol.

### Admission tokens

With `--mailbox-admission token` the node registers a mailbox it does not hold
only when the `Register` carries an admission token that you issued: 32 random
bytes, good for one new mailbox. A request with no token, with a token the node
does not know, one that was already spent, one that expired and one you revoked
all get `REGISTRATION_CLOSED`, the same answer for every one of them, so nobody
learns which it was. The token is looked at after the signature and the version
floor and before `--max-mailboxes`: a node that holds `--max-mailboxes` answers
`QUOTA_EXCEEDED` and keeps the token. A new version of a mailbox the node holds
needs no token and spends none. A token is not a setting: there is no flag or
variable for it, and it is never logged.

You make, list and revoke tokens with the node's own command, on the same data
directory and with the same `--mailbox-admission token` and `--max-mailboxes`:

```sh
pigeon-node --data-dir /data --operator-key-file /keys/operator-key --mailbox-admission token --max-mailboxes 16 admission-token issue --ttl 7d
pigeon-node --data-dir /data admission-token list
pigeon-node --data-dir /data admission-token revoke <id>
```

`--network <network id>` makes each of the three work on a private network of the node,
which `--private-network` must list, and not on the public one. The tokens of a network
are its own: one opens nothing in another network. There the most tokens are the
`--private-max-mailboxes` of the network, and `--mailbox-admission` and `--max-mailboxes`
do not count:

```sh
pigeon-node --data-dir /data --operator-key-file /keys/operator-key --private-network 0a1b --private-max-mailboxes 0a1b=16 admission-token issue --network 0a1b
```

- `issue` prints three lines, `token <64 hexadecimal digits>`, `id <16 digits>`
  and `expires_at_ms <number>`, and stores only the SHA-256 of the token with
  its expiry. The token is shown once and cannot be shown again: if it is lost,
  issue another and revoke the first. `--ttl` is a whole number with the unit
  `s`, `m`, `h` or `d`, from 1 hour to 30 days, 7 days when it is not given.
  `issue` refuses when the node already holds as many unspent, unexpired tokens
  as `--max-mailboxes`: more tokens than mailboxes could never all be spent.
- `list` prints one line per token that is still good: its id and when it
  expires, never the token.
- `revoke <id>` removes the one token with that id. An id that no token has, or
  that starts two tokens, is refused and nothing is removed.

Each command opens the registry the node made and never creates one: on a data
directory where no node has run, or whose mailbox database has another schema,
it refuses. `issue` reads `--operator-key-file`: it opens the node secret that
the first start sealed and hedges the token with a key derived from it, so the
token stays unpredictable if either the system generator or the node secret is
good. It reads a key file, so it takes the lock of the data directory that the
start of this page describes and refuses while a node serves: stop the node
first. On a data directory with no sealed node secret, or with another operator
key, `issue` refuses and makes no key file; it never draws a token from the
system generator alone. `list` and `revoke` open no key file and take no lock, so
they run beside a serving node. They share the registry file with the node: a
write of the node that they meet is waited for for 2 seconds at most, and then
the command answers that the registry failed.

The node keeps no link between a token and the mailbox that spent it: when a
`Register` spends a token in its transaction, the row of the token is deleted
and nothing in the file names the mailbox. You, who issued the token, can still
see that it was spent, and whoever holds an unspent token can take that slot
first, so hand a token only to the person it is for. The node checks the expiry
against its own clock; a clock set back makes unexpired tokens last longer.

### The share of one source prefix

On an `open` node one source prefix may register at most `S` mailboxes, where
`S` is the smaller of `--max-mailboxes` and the larger of 8 and
`--max-mailboxes` divided by `--mailbox-prefix-divisor`. With the default divisor
64 and 1024 mailboxes `S` is 16. The source prefix is the one the `Register`
rate uses (`--ipv4-prefix-bits` and `--ipv6-prefix-bits`); requests that come
with no address all count under one key. A prefix that holds its share gets
`QUOTA_EXCEEDED` and another prefix still registers. When a mailbox is removed
its place returns to the prefix that took it.

The node keeps the share in memory only. After a restart it does not know which
prefix took which mailbox, so a prefix may take `S` less what the node already
holds, down to 8 more: over `R` restarts one prefix holds at most `S + 8 R`
mailboxes. The share narrows the filling of the slots and does not close it: a
filling needs `--max-mailboxes` divided by `S` different prefixes, 64 at the
default (ADR 0021 section 4). A `token` node applies no share: you decide who
gets a token.

## Writing to a mailbox

A `Put` on `/pigeon/mailbox/1` carries a blob, a timestamp in milliseconds and a
signature by the mailbox's current write key over the mailbox id, the timestamp
and the SHA-256 of the blob (ADR 0021 section 2.5.1). The node checks, in this
order, and stores nothing until the signature verified:

1. A request with the `replica` flag from a connection without replica treatment
   is `INVALID`. Nothing else is looked at first.
2. A timestamp more than `--put-replay-window-secs` ahead of the node's clock is
   refused, and so is one more than that behind it. The answer carries the
   node's time, so a client can correct its clock; it says nothing about any
   mailbox.
3. The mailbox must be registered, and the signature must verify under the write
   key of its current registration. A mailbox the node does not hold, a
   removed one, a signature by another key, a key that a rotation replaced, a
   proof made for another mailbox, another blob or another timestamp are all
   answered `DENIED`, the same answer, so it does not tell a prober which
   mailboxes exist.
4. A blob the mailbox already holds (the sender's own retry), and a blob its
   reader already confirmed (see [Confirming read blobs](#confirming-read-blobs)),
   are answered as stored, and nothing is stored, from a client or a replica.
   The answer is the same, so a relay that sends a write again cannot learn
   whether the reader confirmed it.
5. Without replica treatment, a timestamp below the mailbox's confirm floor is
   `DENIED`.
6. The limits come last, after the proof: the blob count of the mailbox
   (`--max-blobs-per-mailbox`), the bytes of the mailbox (its share, below) and
   the node total (`--max-total-bytes`). A mailbox that is over one of them
   answers `QUOTA_EXCEEDED` only to its writer, and nothing is deleted. Step 4
   is checked before them, so a confirmed blob is answered as stored even when
   the mailbox is full.

The node keeps the timestamp and the signature (72 bytes) with each blob, so a
replica can verify the write later. A `Put` for an unknown mailbox costs the
same hash and signature check as a bad proof for a registered one (the node
verifies against a key nobody holds), so the time of the answer does not tell
a prober whether the node holds a mailbox; the lookup of the registration costs
the same when it finds a record (and decodes it) as when it finds nothing. A `Register` is checked for its
signature first, before the node takes the lock of its store, so a record with a
bad signature costs one signature check and never waits for the store; a record
refused for the version floor, a removed registration or the held version with
other bytes gets the same signature check as an accepted one. A refusal opens no
write transaction: only a record the node stores does.

**Replica treatment.** A write that a node replicates from another node is not
bound by the lower timestamp limit or the confirm floor, since it may arrive
late. It is given only to a connection whose authenticated peer id is one of the
`--peer`s, and only to a request that sets the `replica` flag; a client never
has it, whatever it sends. Private-network member nodes and the holders of a
swarm will join this list when they exist; the node has neither yet.

**What a refused write costs the node.** A refusal before the registration
costs a bounded read and a decode. A refusal at the signature costs one SHA-256
over the blob and one signature verification, at most the size of the largest
blob. The measured figures on the project's reference machine are in ADR 0021
section 2.14.

### The share of one mailbox

One writer must not be able to fill the node, so a mailbox may hold at most a
share of `--max-total-bytes`: the total divided by the larger of the number of
mailboxes the node holds when it starts and `--max-mailboxes` (and at least 1;
on a node with `--mailbox-admission closed` the node never adds a mailbox, so only
the held number counts). The node works the share out once, when it starts, and logs it
as `mailbox_byte_cap`. The shares of all mailboxes never add up to more than the
total, so a full mailbox cannot take what another one is owed. With the default
total of 1 GiB and `--max-mailboxes 100`, each mailbox may hold 10737418 bytes.
If you lower `--max-mailboxes` below the number of mailboxes the node already
holds, the held number is used.

A mailbox can hold more than its new share when you start the node with a
smaller one than before: more `--max-mailboxes`, less `--max-total-bytes`, or
admission switched on. Its blobs stay, and the node does not delete them, so
the node adds up what every mailbox holds above its share and refuses to start
when that sum is more than the remainder of the total after the shares (the
total minus the shares times their number, always less than that number of
bytes). Without that check, the mailbox that is over its share and the new
mailboxes that fill theirs would together pass the total, and a mailbox below
its share would be refused. The message gives a `--max-total-bytes` that starts
the node on the same database, and a `--max-mailboxes` that does when lowering
it helps; the old setting starts too.

The node refuses to start when the share would be under 1 MiB (1048576 bytes)
per mailbox, so a 1 GiB node holds at most 1024 mailboxes. The message names
the fix. When the mailboxes already held leave too little, raise
`--max-total-bytes` to the value the message gives; you cannot hold fewer
mailboxes. When `--max-mailboxes` leaves too little, raise
`--max-total-bytes` to the value the message gives or lower `--max-mailboxes` to
the most it gives.

The node deletes a mailbox blob only when its reader confirms it, so a mailbox
that reached its share stays full until then. The digests the reader confirmed
count in the share too (below). The intro queues are not counted: their blobs live in `intro.db`,
with the budget of `--intro-budget-bytes`, which draws neither on the share of a
mailbox nor on `--max-total-bytes`. The most blob data on disk is therefore
`--max-total-bytes` plus the intro budget (17/16 of `--max-total-bytes` at the
defaults), without the overhead of the database file.

### Confirming read blobs

After it has read and processed blobs, the reader sends `ConfirmMailbox`: the
mailbox id, its own time in milliseconds, the digests of 1 to 64 blobs and a
signature by the mailbox key over all of them. Any connection may send it, a
replica too: the signature, not the connection, proves it. The node checks, in
this order:

1. A time more than `--put-replay-window-secs` ahead of the node's clock is
   answered `TIMESTAMP_REFUSED` with the node's time, for any mailbox. There is no lower
   limit, so a late confirm from a replica still applies.
2. One signature check, against the mailbox key of the registration, or against
   a key nobody holds when the node has no registration for that mailbox. A
   mailbox the node does not hold, a removed one and a signature by another key
   are all `DENIED`, the same answer at the same cost, and change nothing.
3. The node deletes the named blobs of that mailbox (only that one), raises its
   confirm floor to the confirm's time minus twice `--put-replay-window-secs`
   (it never moves down), and
   remembers the digests (its confirmed set), all in one write to the database.
   The answer is the same empty `ConfirmMailbox` whether or not a named blob was
   held. A confirm the node already applied changes nothing and writes nothing.

The confirmed set keeps each digest for 7 days from the confirm's time (or
three times `--put-replay-window-secs` if that is longer), so a
replica that sends a confirmed blob late does not store it again. Each digest
takes 40 bytes of the mailbox's share; when the set holds
`--max-blobs-per-mailbox` digests, or the share is full, the oldest are dropped.
When digests are dropped for room, the node also remembers the newest time it
dropped, and a confirm at or before that time stores no new digest (it still
deletes its blobs), so sending an old confirm again cannot push newer digests
out. A confirm that changes nothing (no higher floor, no blob to delete, no new
digest) also drops nothing, even when the set is over its limits. An expired
digest is removed only by that mailbox's next confirm that changes
something; until then it counts in the mailbox's share and in the node total, so
an idle mailbox keeps its expired digests. A confirm is never refused for room. The floor and the set are in
`mailboxes.db` and survive a restart.

## Intro queues

A stranger who knows an account and a device can leave one first message for
it, through a node that holds that device's one-time prekeys (the device's
*custodian*; ADR 0021 section 2.7.1). The node serves this on `/pigeon/mailbox/1`:

- `ReserveIntro` gives a single-use ticket when the intro limiter allows it
  (`--intro-requester-per-hour`, `--intro-target-per-hour`,
  `--intro-prefix-per-hour` and their bursts) and this node is the custodian of
  the device. A connection with no IP source address gets no ticket.
- `PutIntro` spends the ticket and stores one blob, at least one byte over
  4 KiB, in the intro storage budget. The answer is `QUOTA_EXCEEDED` when the
  blob does not fit the queue, the source prefix's part of the queue, the source
  prefix's share or the budget; nothing is deleted to make room. A request that sets a replica flag is refused when it
  is decoded: the message has no such field.
- `ReadIntro` is for the device itself: it asks for a challenge (purpose "intro
  read"), signs it with its device key, bound to this node's peer id, and gets
  the unexpired blobs. Reading does not delete them.

Every refusal other than a full queue is `DENIED`, the same answer for a limiter
that said no, a node that is not the custodian, an unknown device and a revoked
key.

- `ConfirmIntro` deletes intro blobs the device has read: under a fresh "intro
  read" challenge it names 1 to 64 blobs and signs them with its device key,
  bound to this node's peer id. Only a device this node holds prekeys for (it is
  the custodian of its join) can confirm; a temporary linking queue has its own
  confirm (see [Device linking](#device-linking)). Only blobs that `ReadIntro`
  would return now are deleted, and their writers' share comes back. A bad
  proof, another device's key, an unknown or revoked device and a spent
  challenge are all `DENIED` and delete nothing; a confirm that names nothing
  the queue holds writes nothing and gets the same empty answer as one that
  deleted.

The blobs live in `intro.db`, which is not the mailbox database and does not draw
on `--max-total-bytes`. The file uses `secure_delete` and a rollback journal (no
WAL). With `secure_delete`, the freed page content of a deleted or expired blob is
zeroed in the database file. The rollback journal is not zeroed: SQLite unlinks it
after a commit, so its pre-images can keep old ciphertext in freed filesystem
blocks until those blocks are reused. The blobs are sender-sealed ciphertext in
plain SQLite, the same posture as the mailbox store. Protection of data at rest is
the host's disk encryption. A blob expires after `--intro-expiry-days` and is never
served after that; the node also deletes expired blobs every
`--intro-expiry-sweep-secs`. When a device list stops listing a key as the active
holder of its device id, the queue of that device is deleted, once inside the
list's transaction and once more after it commits.

The node never writes a source prefix to disk, so a restart cannot tell who wrote
the blobs it still holds. Those bytes count as one *unknown-source share*, and
every allowance shrinks by it: with `U` the restored bytes still stored, an
allowance `cap` becomes `cap - min(U, cap - 256 KiB)`. This applies to the share
of a source prefix over all queues (with the `U` of the whole node), to its part
of one queue (with the `U` of that queue) and to temporary linking queues alike.
An allowance never falls below one largest blob (256 KiB), so strangers are not
locked out, and across `R` node restarts a prefix gains at most 256 KiB per restart:
after `R` restarts it holds at most its cap plus `R x 256 KiB`. The
unknown-source share shrinks again as its blobs are confirmed, expire (at most 30
days) or are deleted with a key change.

## Device linking

A new device that wants to join an account publishes a temporary *linking
bundle* at a node of the public network and shows its code (ADR 0025). The node
keeps the bundle in memory only, for two minutes plus a one-minute grace, and
answers the linking requests of [ADR 0025 section 9.4](../adr/0025-device-linking-bundle.md#94-the-wire-on-pigeonmailbox1)
on `/pigeon/mailbox/1`. The node checks a publish in this order, cheap before
expensive, and the first refusal is the answer ([ADR 0025 section 9.5](../adr/0025-device-linking-bundle.md#95-the-node)
numbers the checks in full):

1. A request over 1905 bytes is refused while it is read, and a bundle that is
   not exactly 1881 bytes, or has a wrong version, key type or registration id,
   is `INVALID`.
2. A `created_at_ms` further than `--put-replay-window-secs` from the node's
   clock gets the node's time back. A connection with no IP source address is
   `DENIED`.
3. **The publish rate of the source prefix** (`--linking-publish-per-hour`,
   `--linking-publish-burst`): a prefix with no token left gets
   `QUOTA_EXCEEDED`. Otherwise one token is spent here, whatever the later checks
   answer, so a stream of bad bundles costs the sender its allowance. The refusals
   of the first two points spend none. A prefix has a bucket only while it is not
   full; the buckets are kept in memory, never written to disk or logged, and
   bounded by `--max-incoming-connections` (not by the parked request buckets,
   which have their own setting): at that bound a prefix that has no bucket yet
   gets `QUOTA_EXCEEDED` until a bucket is full again and dropped, so a source
   that rotates through prefixes cannot push out and reset the limit of another
   (a prefix that already has a bucket is counted as usual).
4. The three keys must be in canonical form (`INVALID`).
5. A byte-identical retry of a live bundle is answered as applied and changes
   nothing. Other bytes for a live account, or an account that already has an
   `IdentityDoc` stored on this node, are `DENIED`. The refusal is publish-time
   only: if the `IdentityDoc` arrives later, the binding keeps answering for the
   temporary queue key until its expiry (at most 180 seconds). A node that
   cannot read its directory answers `DENIED` as well.
6. **The caps**: a source prefix holds at most 2 live bundles, and the node holds
   at most `floor(--intro-linking-reserve-bytes / 262144)` (16 with the default
   reserve, 4 at the 1 MiB floor); the next is `QUOTA_EXCEEDED`. The count is of
   invitations, not of reserved bytes.
7. Only then are the three signatures verified; any failure is `DENIED`.

The rate, the live counts and the bundles are forgotten at a restart.

## Logs

- Logs go to **standard error**. Standard output carries only the `LISTEN`
  lines.
- `RUST_LOG` picks the levels (default `info`). A few dependencies are capped
  below what `RUST_LOG` asks for because their detailed events can carry
  tokens; see [the logging audit](../security/logging.md).
- Logs never contain blobs, proofs, tokens, keys, account or device ids, or
  the source prefix of a requester.

## Health

`pigeon-node health` does not start a node. It reads the status file in
`--data-dir` and exits 0 only when the node on that directory has refreshed it
recently, listens on at least one address and can write to its store. On
success it prints one line, for example `healthy admission=open mailboxes=3/16` (the word is `closed`, `token` or `open`, as `--mailbox-admission` sets it);
otherwise it prints the reason on standard error and exits 1. The container
image uses it as its healthcheck. It honours the same `--data-dir`,
`--status-interval-secs` and `--status-max-age-secs` flags and variables. It
also applies the data directory rule of the start (see [The data directory](#the-data-directory)) without creating
anything: a directory the node would refuse, or a missing one, is unhealthy
with that reason, even when a fresh status file is in it.
It takes no lock on the data directory, so it runs beside a serving node.

### How long a start takes

A node listens when every private network is open or closed. Until then no network
answers, the public one included, and `health` exits 1. A client gets no connection and
tries again.

At each start the node reads every file of every private network whole and checks it, the
networks beside each other. With 3 full networks (28 672 accounts of 3 devices each, 6 GB
of files) that took:

| Where the files are | Time to the first `LISTEN` line |
| --- | --- |
| in the page cache, as after a restart of the node alone | 7 s |
| on an NVMe disk, as after a restart of the host | 10 to 12 s |
| on the same disk, with 2.25 GiB of memory for the node | 50 s |

Three things make a start long: large files, a slow disk, and too little memory to hold
the files while the node checks them, because it then reads parts of them more than
once. The networks of this table have 3 devices for each account and no mailboxes. More
devices make the files larger, and so do mailboxes: with `--private-max-mailboxes` a
network can hold up to 1/8 of `--max-total-bytes` more. A hard disk or a network volume
can take longer than this table (not measured). The very first start also makes the
proof of work of the node key (see [The node key](#the-node-key)).

The health check of the container image has a start period of 120 s: a check that fails
in it does not count. After that, 3 failed checks 10 s apart mark the container
unhealthy. So a node that hangs in its start is marked after about 140 s; one that
refuses to start exits at once. The check runs every second during the start, so a node
that is ready sooner is healthy sooner. A container with a start period of its own needs
the same 120 s: the option of `docker run` for it, `start_period` in a compose file, or
a `startupProbe` in Kubernetes. Give it more when your node takes longer than a minute
to print `LISTEN`. A supervisor that restarts an unhealthy container during the start
only makes the node begin again.

## Stopping and exit codes

`Ctrl-C` or `SIGTERM` stops the node cleanly and removes its status file.
Exit code 0 means a clean stop; 1 means the node could not start (a rejected
setting, a refused guard, an unusable data directory) or `health` found the node
unhealthy. A data directory that another user could reach (a group or other
permission bit, another owner, a symbolic link, a parent that another user can
write) is refused with a message that names the path and the command that fixes
it. A directory that was ever loose may hold files that another user planted:
the node refuses a file that is neither yours nor root's, and a file that has a
second hard link, so check every file in it and remove what you did not create,
or recreate the directory. Exit code 2 means the command line itself was refused before anything
ran: an unknown flag, a value that is not a number, or `0` for
`--requests-per-second` or `--request-burst`. Like `pigeon-cli`, the node disables core dumps and refuses to start
when `SSLKEYLOGFILE` is set or when its cryptographic self-test gives a wrong
answer.

## Not implemented yet

- No configuration file. The node makes and stores its own proof of work and checks the proof of every peer that opens node protocols; the DHT-only class of connection is not built yet.
- Bootstrap has only two sources: the peer cache and the invitation. There is
  no mDNS, no public DHT and no peer exchange yet.
- No automatic check whether the node can be reached from outside. The node passes data on between two others
  ([Passing data on between two nodes](#passing-data-on-between-two-nodes)), and is no end of such a transfer yet.
- No replication: the node hands no stored record or blob on to its peers, and nothing sends it
  a replica yet. There is no discovery beyond the two sources above and no swarm storage.
- In a private network, no replication; the desktop client names only the public network (see
  [The stores of a private network](#the-stores-of-a-private-network)). No governance or administration
  commands.
