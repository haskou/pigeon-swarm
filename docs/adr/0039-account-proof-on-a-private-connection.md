<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0039 — The account proof on a connection to a private network: who asks is proven once, whether he is a member is read at every request

- Status: **Accepted** (2026-12-24). Built on the node: the proof, the membership check, the members in memory and
  their bound, and the commands that bring an account in and take it out. Built in the client library: the proof, on
  each connection of class N to a private network and on the connection that asks which networks a node serves. Not
  built: the replication of the records of a private network.
- Custom construction: **yes, three, for external review.** The proof `pigeon.network-access.v1` (a signature of the
  device authentication key over a message of our own), the membership check, and the table of the members in memory
  with its new read after each commit. No library does any of them. No cryptography is added.
- Spec: sections 4.2 (networks), 4.5 (limits of a node) and 3.13 (records).
- Related: ADR 0001 section 2.3.1 (signing domains), ADR 0014 (directory), ADR 0021 sections 2.4.1 (challenges),
  2.13.1 (connection classes) and 2.14 (memory), ADR 0032 (hybrid device proofs), ADR 0036 (notices),
  [ADR 0038](0038-client-access-to-the-networks-of-a-node.md) (one connection, one network; the refusal floor).
- Date: 2026-12-24

## 1. Context

ADR 0038 gives each private network N a set of stores of its own and sorts the requests. A request that names an
account (the directory, the intro queues, the intro notify stream: its kind G) needs a member of N, and there was no way
to show one. The records of N were unreachable for everybody.

Two things have to be known about a request, and they age differently. **Who asks** does not change while a connection is
open. **Whether he is a member** can change at any moment: a device is revoked, an account leaves, the owner removes it.
So the first is proven once for each connection and the second is read for each request.

## 2. Decision

### 2.1 The proof

The client asks for a challenge on `/pigeon/mailbox/1` and answers it on `/pigeon/directory/0`.

| Message | Fields | Cap |
|---|---|---|
| mailbox `Challenge`, purpose 5 `NETWORK_ACCESS` | subject: `account_id` (32) | as every `Challenge` |
| `DirectoryRequest` 10 `ProveAccess` | 1 `account_id` 32; 2 `device_id` 1 to 127; 3 `device_auth_public_key` 33, canonical; 4 `nonce` 32; 5 `signature` 64, canonical | 174, always the same length |
| `DirectoryResponse` 10 `ProveAccess` | 1 `network_id`, repeated, strictly ascending; 2 `incomplete`, bool | 16 526 = 64 ids of 255 bytes, `public`, the flag and the framing |

The device authentication key signs these bytes. The node builds them itself from what it knows of the connection and
takes neither the network nor a peer id from the message:

```text
"pigeon.network-access.v1" (24) || u8 len(network_id) || network_id || node_peer_id (38) || client_peer_id (38)
|| nonce (32) || account_id (32) || device_id (1) || device_auth_public_key (33)
```

`network_id` is the network of the connection, `public` when none was opened.

- **The client proves only to the node of the address.** It asks for the challenge after the handshake proved the `PeerId` that
  the address names and after `OpenNetwork` was answered. Another node at that address gets neither the network nor a proof.
- **The list decides nothing.** On a connection that opened a network the client does not read it: the node judges each
  request.
- **Where the client reads the list.** To tell a person which networks of the account a node serves, the client opens a
  connection for that alone, sends no `OpenNetwork` and no other request, proves the account and reads the answer. The names
  that it shows are those of its own identity document. The answer only marks each one:

  | The answer of the node | The network is shown as |
  |---|---|
  | the list has it | available |
  | the list does not have it, and `incomplete` is not set | not available from this node |
  | the list does not have it, and `incomplete` is set | not known |
  | no connection, no answer, an error, an answer that cannot be read | every network is not known |

  A network that only the node names is not shown. For a network that is not available the client adds the nodes of it that
  it knows: the addresses of an accepted invitation, the address of `join-network` and nothing that came from a node, 8 at
  most for each network, in the profile record `network.nodes.v1.<network id in hex>` (`u8 format (1) || u8 count || count
  times (u8 length || binary multiaddr)`, the newest first, none twice). A node that lies can hide a network or claim one, and gets no name and no address from the client
  by it.
- **The device key and not the identity key.** Every device holds the identity key, a revoked one too, so a proof with it
  could never be taken back.
- **The challenge** is 32 random bytes of the node, valid for `--challenge-ttl-secs` (30 s), used once and bound to the
  purpose, the account and the `PeerId` of the handshake. With both peer ids and the network under the signature, a proof
  is worth nothing at another node, on another connection or in another network, and a node in the middle cannot pass it
  on. The node gives the challenge for any account, so it says nothing about one.
- **One proof for each connection, right or wrong.** At a second one the node closes the connection with no answer. A proof
  that finds no job slot is dropped and is spent all the same.
- **The challenge may come before `OpenNetwork`.** It does not decide the network of the connection. `ProveAccess` does:
  sent first, it puts the connection in the public network.
- **The answer is always a list, never an error.** On a connection that opened no network: `public`, and each private
  network of this node that the account is a member of. On one that opened N: N or nothing. A failed proof, an account that
  nobody knows and an account with no network here get the same bytes. The one error is `INTERNAL`, for a check that broke.
- **`incomplete`** is set when the node could not read the file of a network in which this device is a member as far as the
  memory knows. Only a member can see it.

**The order of the checks**, the cheap ones first: the size by the first byte, the canonical form, the rate of the
connection, one proof for each connection, the share of the source prefix and the job slot of a publish. Then the challenge
is taken out, and without a match no signature is checked. Then one signature check under the key that the message carries.
Then one look-up in the memory of **every** private network of the node, also after a bad signature. A file is read only
for a device whose signature was good and that the memory has. The key comes with the message, so a known and an unknown
account cost the same and no stand-in key is needed.

States of the proof of one connection:

| State | `ProveAccess` arrives | the check ends: good | the check ends: not good (signature, challenge used, expired or of another) | a G request | the connection closes |
|---|---|---|---|---|---|
| none | → checking | – | – | refused | forgotten |
| checking | the connection is closed | → proven | → failed | refused | forgotten; the result is thrown away |
| proven | the connection is closed | – | – | the membership is read (2.2) | forgotten |
| failed | the connection is closed | – | – | refused | forgotten |

A revoked device, an account that left and a network that a damage closed do not change the state. They change what the next
request reads. The device that comes back into the file is served again on the same connection.

**Post-quantum.** The proof has one `XEdDSA` signature now. It takes the closed form of ADR 0032 section 4.1 with the other
device proofs, as `pigeon.network-access.v2`. Until then the bound is its life: a proof is worth nothing after 30 s, so
nothing that is recorded today can be used later. Only an attacker who forges while the challenge is open gains, and he gets
what a stolen device key gets.

**What a stolen device key opens:** the directory of N as its account (who is there, the names, the device lists), the list
of the networks of the account on this node, and the encrypted intro queue. Not the mailbox, which has a key of its own,
and not the signing of a record.

### 2.2 The membership check

A device is one of a member of N when all of this is in the files **of N**, and nothing else counts:

1. the account holds a place: the owner of the node brought it in (ADR 0038 section 2.2);
2. its stored `IdentityDoc` lists N;
3. its joined `DeviceList` has this key active under this device id.

A document in the public set that lists N counts for nothing: everybody writes that list himself.

Every request that needs a member reads the membership again. The node keeps the members of each private network in memory:
the account and the active device keys. **The table refuses or passes on, and never admits: a grant is read from the file.**
After every commit that was tried, also one that answered an error, the account is read again from the file under one lock of
the network. A read that fails takes the account out until it can be read. So a revoked device is refused from the commit on,
and an entry that is behind opens nothing.

| Request of kind G on a connection that named N | Answer | Waits for the floor of ADR 0038 section 2.3 |
|---|---|---|
| no account proven, or N is not here or is closed | of the empty set | yes |
| the memory does not have the device | of the empty set; no file of N was read | yes |
| the memory has it and the file does not | of the empty set | yes |
| the memory has it and the file cannot be read | `INTERNAL`; the intro notify stream, which has no such status, ends without a byte | yes |
| the memory and the file have it | of the set of N | no |

- An answer to a proof waits always, whatever it says.
- One reader decides at the start, after a commit and for a grant, so there is one rule.
- An intro notify stream lives long. It ends when the memory no longer has its device: by a revocation, by leaving, by a
  removal, or by a read that failed.
- **A withheld revocation.** A node that no revoking list reached serves the stolen device. The bound is the first list
  that reaches the set of N. A device publishes a revoking list in each network
  of the account that it knows (ADR 0025 section 10).

### 2.3 The new read after a commit

Five stores write the file, each over a connection of its own, so nothing orders their changes of the memory. A list that
commits before a removal and writes the memory after it would bring the account back. So no writer puts what it stored into
the table. It asks for a new read of the account, and the new reads stand in line behind one lock of the network. The one
that starts last sees the last state, whatever the order of the commits was.

1. A guard is made before the commit.
2. The commit comes back, with a success or an error, and the transaction is gone.
3. The lock of the network is taken; it is never held over a write transaction or a signature check.
4. The place, the document and the list are read in one read transaction.
5. The result goes into the table. A read that failed takes the account out and marks the table as behind.
6. Only now is the publisher answered. The answer of a write that was committed does not depend on the read.

A panic between 1 and 5 drops the guard, which takes the account out and reads nothing. The order of the locks is: the write
connection, the lock of the network, the read connection, the table. A request takes the table alone, for one look-up.

| Event | File | Table |
|---|---|---|
| the set opens | read | every place, before the set is served; a row that does not decode, or more places than 2.4 allows, closes the network |
| a list or a document is accepted, or a revocation is learned from a refused list | changed | read again |
| the account leaves: a document without N | changed | the account out |
| the account is removed | the rows out | the account out |
| the commit answers an error and the change is in the file | changed | read again: the new state |
| the commit answers an error and the change is not in the file | as before | read again: the old state |
| the read after a commit fails | not known | the account out, the table is behind |
| a panic after a commit | not known | the account out, the table is behind |
| a crash | rules | made again at the start |

A table that is behind lacks a member until the next look, below. The log says so and names no account.

**A change of the owner.** The commands of ADR 0038 section 2.2 write the file from a process of their own, where no guard
of the node runs. Each `add` and `remove` puts a row with the account into the table `member_changes(seq, account_id)`, in
the transaction of the change, and keeps the newest 1 024 rows. The node reads the table every second, on a connection of
its own and never for a request. `PRAGMA data_version` was refused: it moves at every write of the node itself.

| Event | The place in `member_changes` that the node read | Table of the members |
|---|---|---|
| the set opens | the newest row, in the read transaction that fills the table | every place |
| a look finds rows after the place, in order | moves past each row whose account was read | the account is read again, and its keys leave the key cache; the intro queue goes of each device that was in the table and is no longer active in the file |
| the read of the rows, or of an account, fails | stays | as after a failed read; tried again a second later |
| rows are missing before the oldest one, or the table is behind | the newest row, read first; stays when an account was not read | every account of the table that left the file is read again, then every account of the file, also after one that cannot be read |
| an account finds the table full, because one that left is still in it | moves | the account is not taken in, and the table is behind |
| the table loses an account during such a read | as above | stays behind: the next look reads all again |
| a look finds a row that does not decode | stays | the network is closed, and no look runs again |

The queue goes by a comparison with the file, never with the table: a device that is left out for room (section 2.4) is
still active and keeps its queue. A read that failed deletes no queue. The key of a queue has no device key in it, so the
look deletes by the device id, and still a new holder of that id loses nothing. A queue takes a first message only when the
active holder of the id has a bundle in N, and the new holder can publish one only once the table has it, which is the moment
of the look.

So an added account is in the table within two seconds. That holds for a look that reads the rows. After a gap or a failed
read the look reads every account, which takes 4.3 to 6.5 s for a full network (section 2.4). A removal does not wait for the
look: the file decides each grant. Only an open notice stream does: it ends when the look takes the device out.

### 2.4 The memory bound

A private network holds at most **28 672 accounts** on a node. The owner adds each of them. Each account always keeps **8
devices** in the table. Devices over 8 share **65 536 places** of the network. When those are used, the device ids above the 8
lowest can be left out: such a device gets the answer of a stranger from this node, and the log of the owner says so. No
publication is refused for room, because the list that is refused could be the one that revokes a stolen device. At the start
the places go to the accounts in ascending order of their ids. The table takes at most 11.66 MiB for each network:

| Part | Bytes |
|---|---|
| the map: 32 768 buckets of 49 bytes (id 32, slice 16, control 1) and 16 at the end | 1 605 648 |
| 28 672 accounts x 8 devices of 34 bytes (id 1, key 33), with the header and the rounding of the allocator: 288 | 8 257 536 |
| 65 536 more devices x 36 | 2 359 296 |
| together | **12 222 480 = 11.66 MiB** |

28 672 is what a map of 32 768 buckets holds, so its room is reserved once. When accounts come and go at the full count, the
marks of the removed ones use that room up. Then the node makes the map again, with at most 1.6 MiB more for that moment.

A file with one account more closes the network for the run, as a damaged file does; the other networks open.

The start reads every member. **Measured** (2026-12-25, release, 8-core desktop, `the_parts_of_the_start_of_a_full_network`):
one network with 28 672 accounts of 3 devices, `directory.db` 399 765 504 bytes, `mailboxes.db` 53 248, `intro.db` 20 480;
beside other work, load 4 to 23:

| Part of the start | File in the page cache | File read from the disk |
|---|---|---|
| `PRAGMA quick_check(1)` of `directory.db` | 0.2 to 0.3 s | 9.8 to 39 s |
| the same of `mailboxes.db` and `intro.db` | under 0.01 s | under 0.01 s |
| the open of the stores | under 0.15 s | under 0.15 s |
| the members read into memory | 4.3 to 6.5 s | the same: the check has read the file before |
| the whole of that network | 4.3 to 5.4 s | 12 to 35 s |
| from the open networks to the listener | under 0.04 s | under 0.04 s |

With 3 devices for each account the members add 4.3 to 6.5 s; accounts with more devices take longer (not measured).
The rest is the integrity check of ADR 0038 section 2.5, which reads the whole file: its time grows with the file and
depends on the disk. It is there with and without the members in memory.

The table above was measured without the read that comes before the check. The check asks for the pages in the order of
the tables, and a disk answers that far slower than one read from the start of the file to its end. So the node reads
each file through once and then checks it. That read decides nothing: when it fails, the check still runs, and its
answer alone opens or closes the network.

The private networks open beside each other, each in a thread of its own, after the empty set and before the node
listens in any network. So their times do not add up: the start waits for the slowest one, and the networks share the
disk. **Measured** (in the night from 2026-12-26 to 2026-12-27, release image in a container, AMD Ryzen 7 7800X3D with 8
cores, 32 GB of memory, NVMe disk, no build and no test beside it, load 0.3 to 3): from the start of the process to its
first `LISTEN` line, with 3 private networks of 28 672 accounts of 3 devices, 3 runs of each, the middle one / the
longest. The second and third runs from the page cache came a quarter of an hour after the others.

| How the 3 networks open | Documents and lists, 0.40 GB for each network: disk | page cache | With a bundle and 100 one-time prekeys for each device, 2.03 GB for each: disk | page cache |
|---|---|---|---|---|
| one after the other | 30.9 / 37.3 s | 13.0 / 13.9 s | 118.1 / 139.9 s | 18.3 / 18.7 s |
| beside each other | 12.8 / 12.9 s | 4.4 / 4.5 s | 34.7 / 48.9 s | 6.2 / 6.3 s |
| **beside each other, each file read through before its check** | **5.5 / 5.5 s** | 4.5 / 4.5 s | **10.5 / 11.5 s** | 6.5 / 6.6 s |

With 2.25 GiB of memory for the node the larger files take 50 s from the disk, with and without the read before the
check (1 run each): 6 GB of files do not fit in that memory, so parts of them are read more than once, 17 GB in all with
that read and 11 GB without it. On a slow disk with little memory the read can therefore cost time (not measured).

The image gives a start 120 s (`HEALTHCHECK`, the start period), more than twice those 50 s, the longest start of the
node as it is. A failed check counts only after that; then 3 of them, 10 s apart, mark the container unhealthy. A
supervisor that restarts an unhealthy container would otherwise stop a sound node that still reads its files, the public
network with it. The price: a node that hangs in its start is marked after about 140 s and not after about 40 s. One
that refuses to start ends at once. A slower disk or larger files than the measured ones can need a longer period, which
the owner of the node sets ([the node guide](../guide/node.md#how-long-a-start-takes)).

Refused ways:

| Way | Why not |
|---|---|
| 3 584 accounts, each with room for its 127 devices | 15 MiB for an eighth of the accounts |
| one total for all keys | one member with 127 devices takes the places of others, and a list is refused for room, a revocation with it |
| a value that the owner configures | a value under what the file holds stops the start |
| the check read from the file for everybody | a stranger waits for the writes of the members, and the wait tells that N is here (ADR 0038 section 2.3) |
| the verdict kept on the connection | a revoked device stays in for as long as it holds the connection |

## 3. Consequences

- A member reaches the directory and the intro queues of his network. Everybody else gets the bytes of a network that is not
  there, also under the account id of a real member.
- The node learns the account, the device and the network of the connection. That connection is of class N (ADR 0021 section
  2.13.1). That node learns the account and the device that ask, with each record, username and contact they look up, also
  when only a contact card names the node. A connection of class U sends no proof.
- The node of the address that a person asks for the list learns the account and the device, also when it serves the public
  network only.
- To an observer of the encrypted line, the count of the connections and the length of the list hint at how many networks
  the account shares with the node.
- A device that no list names yet cannot prove an account: a new device in linking and a recovery (ADR 0026 section 1.2).

## 4. Proof

`pigeon-crypto` holds the vector of the signed bytes, made by an independent program, and one refusal for each changed
field, for another node, client, network and purpose and for each form that is not canonical. `pigeon-proto` holds the
lengths, the caps and the one encoding, and the fuzz target of the directory protocol starts from the new messages. The node
tests hold the table of states, each row of the tables of 2.2 and 2.3, a publish that is stopped after its commit while a
removal runs to its end, the same work and the same bytes for every refused proof, the answers to a stranger while another
program locks the files, the bytes and the counts of 2.4, and the moment of each answer under a paused clock.
The client tests hold what a connection of each class sends to a node that a test scripts, the proof verified against the two
peer ids of its handshake, and that a refused proof, a lost connection and another node at the address get nothing more.
They hold each row of the table of the list in 2.1, and all that the connection for it sends.
