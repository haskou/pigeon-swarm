<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# e2e: multi-node harness (spec §7.1 item 4, §7.3)

Docker-only. Nothing here runs on the host except the `docker` CLI.

```sh
e2e/harness/run.sh                # from the host shell (recommended)
E2E_NODES=6 e2e/harness/run.sh    # 1..6 node services
just e2e                          # same script, inside ./dev; needs the Docker passthrough (docs/dev.md)
e2e/harness/selftest.sh           # docker-free self-test of the check functions (also run first by run.sh)
e2e/harness/selftest.sh --control # planted-bug control: MUST fail (exit 1); run.sh runs it too
e2e/kad-dht/selftest.sh           # the same for the checks of the Kademlia server (run.sh runs both forms)
```

One run: build the node and CLI images (`Dockerfile` at the repo root, tag
`pigeon-node:e2e`; `e2e/cli/Dockerfile`, tag `pigeon-cli:e2e`; both labelled with
the digest of the tree, see "Images are built from this tree"), create the
internal network, start the `tcpdump` sidecar, start `dht` (the Kademlia server,
built from `e2e/kad-dht`) and the nodes, run the checks and the flows (skeleton, then F01), stop the capture and copy the pcap
out, `down -v`, verify nothing is left. Exit code 0 = all checks passed. About 30 s
warm, plus the flows.

## Flows

| Flow | Script | What it runs |
| --- | --- | --- |
| `skeleton` | `flows/skeleton_two_cli_roundtrip/flow.sh` | two CLIs, a mailbox, a canary; sourced by `harness/run.sh` |
| F01 | `flows/f01_create_identity/flow.sh` | create an identity on a node that allows it; sourced by `harness/run.sh` (after the skeleton flow) and by `flows/f01_create_identity/solo.sh` (alone, Docker only) |
| F08a | `flows/f08a_recover_identity/flow.sh` | recover the identity from its seed with `pigeon-cli recover`, `--finish` and `--give-up` against a real node; sourced by `harness/run.sh` (after F01) and by `flows/f08a_recover_identity/solo.sh` (alone, Docker only). F08b (account state and history, M2) is pending |
| F09 | `flows/f09_verify_fingerprint/flow.sh` | verify the safety number of a contact and what an identity change does to a verified one, with `pigeon-cli add-contact`, `verify`, `reconfirm` and `send` against two real nodes; a test tool image (`tool.Dockerfile`, which starts from the builder stage of the cli image, example `crates/libp2p-client/examples/f09_conflicting_identity.rs`, never a product image) signs the records a real user never signs and plays the hostile node; runs alone with `flows/f09_verify_fingerprint/run.sh` (Docker only), not part of `harness/run.sh` |
| F06 | `flows/f06_link_device/run.sh`, then `cli.sh` | the SDK test, then the CLI step: `pigeon-cli link-device` and `approve-link` link a second profile in two CLI containers against a real node; a wrong gate password and a refused check code once each; not part of `harness/run.sh` |
| F07 | `flows/f07_revoke_device/run.sh`, then `cli.sh` | the SDK test, then the CLI step: on the F06 account, `pigeon-cli revoke-device` behind the password gate, a contact whose one `receive` refuses the message that the revoked device sent before the revocation and accepts, within 30 s, the one that the remaining device sent after it, the revoked device's own-device notice; not part of `harness/run.sh` |
| F25 | `flows/f25_large_file/run.sh` | the node image and an internal network (Docker only): a file of 100 MB, encrypted on the host, is stored on one node with `pigeon-node object import`, pulled by a second node and from there by a third, and is equal after decryption; then a node behind a relay is reached by hole punching or through the relay as a forwarder, with the counters of every node: less than one block goes through the circuit relay, and with forwarding off the pull ends in `ObjectUnavailable`; not part of `harness/run.sh` |
| F29 | `flows/f29_add_contact_by_handle/run.sh` | the SDK test `crates/libp2p-client/tests/it/f29_add_contact_by_handle.rs` against a real node: a handle is found by its full suffix, added as a contact from the entry, the safety number is equal on both sides and a wrong number does not verify; a handle that is not published, mistyped or withdrawn finds nothing; no CLI step; not part of `harness/run.sh` |
| F30 | `flows/f30_rename_handle/run.sh` | the SDK test `crates/libp2p-client/tests/it/f30_rename_handle.rs` against a real node: a rename withdraws the old name, publishes the new one and keeps a verified contact verified; a second rename inside 24 hours, a full name key and a reserved name are refused; no CLI step; not part of `harness/run.sh` |
| F31 | `flows/f31_publish_handle_states/run.sh` | the SDK test `crates/libp2p-client/tests/it/f31_publish_handle_states.rs` against a real node: the three publication states and what a lookup by full handle and a search by name find in each; a full name key refuses a third account; no CLI step; not part of `harness/run.sh` |
| F33 | `flows/f33_node_identity_restart/run.sh` | the node image on its own (Docker only, nothing else of the harness): a node keeps its PeerId across a restart on the same data volume, and a start with another operator key refuses, changes nothing and names the node secret file; the operator keys are made by `pigeon-node operator-key create` in a one-off container as the node's user, in a volume of their own, and each node mounts one of them read-only as a single file at `/run/secrets/pigeon-operator-key`; the node container has exactly two mounts, the data volume read-write and that file; not part of `harness/run.sh` |
| F34 | `flows/f34_client_chat_backend/run.sh` | the `#[ignore]` tests of `apps/client/tests/chat_backend.rs` against a real node that the runner starts: the real first-run backend publishes an account, the chat runtime opens it, contacts are added by card and by name, aliased, deleted and listed, safety numbers compare through the account library, messages go through the node, and an account closed and opened again by its password reads its history; then the `#[ignore]` tests of `apps/client/tests/two_profiles.rs` against a second node: two people create an account, meet, compare the safety number, talk and read the history after a restart through the drawn screens, with a canary scan of the profiles, the client log and the bytes on the wire, and a contact outlives a restart of the node; the last line names the exit code of both parts; no CLI step; not part of `harness/run.sh` |
| F35 | `flows/f35_hybrid_key_exchange/run.sh` | the node image against `pq-peer` of `e2e/kad-dht`, a go-libp2p peer that offers TLS alone (Docker only): over TCP and over QUIC, with the node as listener and as dialer, the peer without the hybrid group (`GODEBUG=tlsmlkem=0`) is refused with the handshake failure alert, and the same peer, key and address with the default groups of Go connects; eight cases, one line of result each; a timeout or a closed port is a failed case, never a refusal; `E2E_F35_PREFIX` (default `pigeon-f35`) names what the run makes; not part of `harness/run.sh` |

`harness/run.sh` runs the skeleton, F01 and F08a. F08a reuses F01's functions under its own prefix
(`E2E_F08_PREFIX`, default `pigeon-f08`) and runs after F01 has been cleaned up;
`flows/f08a_recover_identity/solo.sh` runs it alone (Docker only). F06 and F07
(`flows/f06_link_device`, `flows/f07_revoke_device`) are cargo tests with their
own `run.sh`, not part of `harness/run.sh`; each `run.sh` runs its SDK test through
`harness/sdk_flow.sh` (in `./dev`) and then its `cli.sh` on the host (Docker and python3), and fails when
either fails (see "Flows F06 and F07 through the CLI").

## v1 flows (each with its e2e test in `e2e/flows.yaml`)

| ID | Flow |
|---|---|
| F01 | Create an identity on a node that allows it |
| F02 | A node refuses to create the identity; it is created on another node and then enters the first one |
| F03 | Enter another node of the same network and see the same state |
| F04 | Unlock with password + factor; a wrong factor fails |
| F05 | Change the local password |
| F06 | Link a device with a link code (a QR in the client, pasted text in the CLI) and confirm the account number |
| F07 | Revoke a device; contacts stop accepting it, and the remaining devices rotate their mailbox write keys |
| F08a | Recover the identity with the seed on a new device |
| F08b | Recover the account state and history on a new device |
| F09 | Verify the fingerprint; a change of a verified identity blocks sending |
| F10 | Claim a node with the first-start code |
| F11 | Configure the node from the UI; a value locked by the file cannot be changed |
| F12 | A node joins and leaves the public network |
| F13 | Create a private network |
| F14 | A node requests to join a private network and is approved by threshold |
| F15 | Add and remove administrators with quorum; an operation without quorum is rejected |
| F16 | Expel a node and rotate the key; the expelled node cannot get back in |
| F17 | An identity enters a private network according to its policy |
| F18 | A client sees only the node ∩ identity intersection, with a notice of the unavailable networks |
| F19 | Propagation between networks by the client |
| F20 | Propagation by bridge node; with the bridge disabled, nothing propagates |
| F21 | Quota full: explicit rejection and retry on another node |
| F22a | A swarm node goes down and the swarm repairs itself |
| F22b | Every holder of an object is lost: clients detect it and recover what they hold |
| F23 | A Node.js bot creates its identity, connects and receives events |
| F24 | The web serves the same UI: smoke test of flows F01 and F06 |
| F25 | A large file (≥100 MB) is uploaded, replicated and downloaded from another node over the data plane; the relay counters confirm it did not go through the relay |
| F26 | A new node joins with only the addresses of an invitation (no public DHT, no mDNS); after a restart, it reconnects with only its peer cache |
| F27 | The nodes of a private network find each other through the derived rendezvous point; a node without the secret cannot enumerate them |
| F28 | The network switches from full replication to k copies as it grows, and back as it shrinks, without losing data (T reduced in the test configuration) |
| F29 | Add a contact by full handle: the lookup finds only a published handle, the safety number of the new contact matches on both sides and a wrong number does not verify |
| F30 | Rename the handle once per 24 hours: a verified contact stays verified, the old name is withdrawn and a second rename inside 24 hours is refused |
| F31 | Publish the handle in one of three states: not published, findable by full handle only, findable by name; a full name key refuses a new account |
| F32 | Seal an account: nodes and clients that have seen the seal refuse every later record of it, every contact and device is told, and the sealing device ends in the closing state |
| F33 | A node keeps its PeerId across a restart; a start with another operator key refuses |
| F34 | The desktop client's chat backend runs on a real node: the first run publishes an account, contacts are added by card and by name, aliased and deleted, safety numbers compare, and messages arrive after a reopen by password; two people do the same through the drawn screens: each creates an account, one adds the other, they compare the number and chat 1:1 |
| F35 | A peer without the hybrid key exchange is refused |

CI fails if a flow has no test or if a test does not correspond to any flow.

Flow F07 (`f07_revoke_device`) revokes the second device of an account behind the password-or-presence gate and then runs the due rotation of the remaining devices on a manual clock; its last step is the DENIED case of §7.3: a `Put` signed with the mailbox write key that the revoked device holds is refused with `DENIED` once a node holds registration version + 1 (§4.5.7), while the same `Put` before the rotation is accepted.

Flows F29 to F31 (`f29_add_contact_by_handle`, `f30_rename_handle`, `f31_publish_handle_states`) are modules of the `it` test binary of
`pigeon-libp2p-client` at the SDK level, with no CLI step and no container: each `run.sh` is one call of the shared runner `harness/sdk_flow.sh`, which builds the node (`just node-prebuild`)
inside `./dev` and runs its module against real `pigeon-node` processes on the loopback address, with real accounts and
every call on the owned `Handle`. The same runner serves the SDK step of F06 and F07 with the name of their own test binary as a second argument. They have no variables; passwords and safety numbers are never in an argument. F34 (`f34_client_chat_backend`) calls the runner with `--client chat_backend` and then with `--client two_profiles`, whatever the first gave: the tests are those of `pigeon-client` that need a node, so the runner starts one `pigeon-node` itself and hands its address to the tests in the file named by `PIGEON_CLIENT_NODE_FILE`. F30 runs the
renaming account on a manual clock that starts 25 hours behind, because the node reads the real clock.

## Flows F06 and F07 through the CLI

`flows/f06_link_device/cli.sh` and `flows/f07_revoke_device/cli.sh` are the CLI step
of the two flows: the real `pigeon-cli` image against a real `pigeon-node` image on
an internal Docker network (no relay, no published port), the same pattern as F01
(prefixed names, the digest check of the images, the tcpdump sidecar, a canary
scan after planted controls). They reuse F01's functions, and F07 sources F06's
`flow.sh`, `link.sh` and `scan.sh` as a library. The two devices of an account live on two volumes (`<prefix>-profile`,
`<prefix>-newdev`), the public contact cards on a third. Every answer is typed
only after the script compared the two screens; the linking code and the passwords
go by standard input, never by argument or environment. A run publishes three
linking codes (F06), under the limits of spec 3.8.12 LV2, and makes new node
volumes each time.

| Variable | Default | Meaning |
| --- | --- | --- |
| `E2E_F06_PREFIX` | `pigeon-f06` | name prefix of the containers, volumes and network of F06's CLI step |
| `E2E_F07_PREFIX` | `pigeon-f07` | the same for F07's |

The other variables of F01 apply (`E2E_SKIP_BUILD`, `E2E_ALLOW_STALE_IMAGES`, `E2E_IMAGE`, `E2E_CLI_IMAGE`,
`E2E_ARTIFACTS`, `E2E_RUN_ID`, `E2E_CAPTURE_GRACE`). Use a `pigeon-<name>-...`
prefix of your own when you run one by hand. The rotation of the mailbox write keys after a
revocation is proven by the SDK test of F07 (`crates/libp2p-client/tests/f07_revoke_device/
rotation.rs`), not by the CLI step, which shows only that `devices` names the
network whose rotation is not finished.

## Flow F01: create an identity, capture its traffic

`flows/f01_create_identity/solo.sh` runs the flow alone; `harness/run.sh` runs the
same functions. The entry is not named `run.sh`, so the e2e host step (the harness and every
`flows/*/run.sh`) does not run the flow twice; the harness ends red when F01 or F08a, or the result file of its last canary scan, is missing. The flow is split by responsibility, all in
`flows/f01_create_identity/` and all sourced by `flow.sh` (functions only):
`flow.sh` (names, the CLI runs, the node, `f01_run`, `f01_cleanup`,
`f01_leftover_count`), `setup.sh` (self-test gate, preflight, images),
`capture.sh` (the tcpdump sidecar), `scan.sh` (collection of the profiles and the
canary scan), `assertions.sh` (what the runs must show), `parse.sh` (pure,
docker-free functions) with `parse-buggy.sh` and `selftest.sh`. The harness
selftest runs the AND-OR scan over every `.sh` of every flow directory.
The canary scan that the skeleton flow and F01 to F09 share (`scan_place`, `scan_control`,
`collect_run_output`) lives once in `harness/flow_scan.sh`; each flow's `scan.sh` keeps only its patterns, plants and places.

The flow owns a node that takes new identities for the network
`public`, its own internal network (Docker picks a free subnet), and a `tcpdump`
sidecar (`pigeon-e2e-tcpdump:e2e`, built from `e2e/tcpdump` when absent) that is
started before the node, with the same lockdown as the compose service (the VM's
network namespace, `NET_RAW` and the two capabilities it needs to drop to
`nobody`, read-only root, the pcap on a volume of its own) and filters on the
subnet it reads back from the network. After the last CLI run it waits
`E2E_CAPTURE_GRACE` seconds, sends SIGINT and copies `f01/capture.pcap` to the
artifacts. The capture must have a pcap magic and TCP packets addressed to the
node's address and port (`f01_packets_to`), or the run fails: a clean scan of an
empty capture proves nothing.

The canary scan (`f01_scan`) then looks for both recovery seeds (raw, hex, base64,
Rust `Debug` forms, spaced) and the profile password in the node's disk, its logs,
the CLI's standard error, the profile files and `capture.pcap`. Before the real
scans a control plants a copy in each place; for the traffic place the planted
copy is the real capture with the seed appended, and the scan must find it
(exit 1). The seed is on the CLI's standard output by design (the password is
not).

**Name prefix.** `E2E_F01_PREFIX` (default `pigeon-f01`; `pigeon-` and then
lower-case letters, digits and inner hyphens, 30 characters at most, checked by
`f01_prefix_ok`) is the prefix of every container, volume and network of a run
(`<prefix>-node`, `-cli`, `-net`, `-data`, `-profile`, `-capture`,
`-capture-data`, `-collect`, `-pcapread`). Two runs with different prefixes do not
collide (the subnet is picked by Docker, the artifacts directory name ends with
the prefix). A run whose names already exist exits 2 before it creates anything,
and its cleanup removes only what it created itself (`F01_OWNED`; it returns 1 and the run fails when a removal fails, and the harness teardown check also looks the flow's names up, `f01_leftover_count`), so a run that
lost a race for a name never deletes the resources of the run that won it. Use
a `pigeon-<name>-...` prefix of your own when you run it by hand.

**Self-test, by name.** `flows/f01_create_identity/selftest.sh` is docker-free
(one temporary directory). `selftest.sh --control` loads `parse-buggy.sh`, whose
`PLANTED` names every planted bug (the four parsers: `seed`, `asked_group`,
`account_id`, `published_prekeys`; and `prefix`, `digest`, `label`, `pcap_magic`,
`packets_to`, `subnet`, `dockerfile_inputs`). The control exits 1 only when every planted bug is caught
by a case of the group of that name; 3 and the names when one slipped through; 0
when nothing failed. `run.sh` of both kinds runs it first and refuses anything but 1.

## Images are built from this tree

`f01_images_prepare` (in `setup.sh`, used by both `run.sh`) builds the node and CLI
images and labels them `dev.pigeon.e2e.inputs-sha256=<digest>`: the SHA-256 over
the path and content of every build input, minus `target/`, `.DS_Store` and
`*.pcap` (`f01_inputs_digest`). The list of build inputs is not typed anywhere:
`f01_dockerfile_inputs` reads it from the Dockerfiles (every `COPY` or `ADD`
source that is not `--from=`), the `!` entries of `.dockerignore`, and the two
Dockerfiles and `.dockerignore` themselves, and refuses a source it cannot list
as a path (a wildcard, `.`, a variable, a URL). A new `COPY` is hashed the day it
appears; the selftest proves it with a fixture Dockerfile and a planted bug (a hand
copy of the list) that its control must catch by name. The digest is taken again
after each build and the run stops if the inputs changed meanwhile. With
`E2E_SKIP_BUILD=1` an image is reused only when its
label equals the digest of the tree being tested; otherwise the run exits 2 naming
both digests. `E2E_ALLOW_STALE_IMAGES=1` turns the refusal into a warning. A
digest and not a clock: a fully cached rebuild keeps its old creation time but
gets the new label, and BSD and GNU `date` parse timestamps differently.

## The firewall rule for QUIC (`harness/quic_filter.sh`)

Shows on a real node that the nftables rule of `docs/guide/node.md`, "QUIC listener", does what
the guide says. The script cuts the rule out of the guide, so it tests the text that an owner
copies. It starts one node with a QUIC and a TCP address, and loads the rule in the network
namespace of that node from a sidecar with `NET_ADMIN` (`e2e/nftables`); no rule of the host
is read or changed.

| Case | What it shows |
| --- | --- |
| E1 | one source that floods gets the burst of 100 and 50 Initials a second, no more, when each arrives as a packet of its own |
| E2 | an Initial with the fixed bit cleared is counted and dropped as well |
| E3 | a client that sends thousands of packets over QUIC loses none to the rule; only its connects count as Initials |
| E4 | a second source connects and sends over QUIC during the flood of E1 |
| E5 | a first fragment that ends before the byte the rule reads is dropped (in a namespace of its own); in the namespace of the node, where the address translation of Docker puts fragments together before the rule sees them, the whole Initials meet the limit of their source |
| E6 | Initials in bursts over a cable from another container, each burst led by a packet of an open connection, are each seen and held to the share of their source; the device of the node merges packets here, as a network card can, and the listener does not ask for it |
| E7 | the controls: a match that wants the fixed bit set counts none of the packets of E2, without the fragment lines all of the fragmented Initials of E5 arrive, and for a receiver that asks for merged packets the rule sees nearly none of the Initials of E6 |

It needs Docker and Python 3, builds its images and then takes about ten minutes. No gate runs it:
run it by hand after a change of the rule or of the script. The last line of each case is `PASS` or
`FAIL`; the exit code is 0 when all passed, 1 when a case failed, 2 for a setup problem.

| Variable | Default | Meaning |
| --- | --- | --- |
| `E2E_QUIC_FILTER_PREFIX` | `pigeon-quic-filter` | name prefix of the containers, volumes and network |
| `E2E_NFTABLES_IMAGE` | `pigeon-e2e-nftables:e2e` | tag of the sidecar image |

The variables of F01 for the node and CLI images, the run id and the artifacts apply too.

## Topology (`compose.yml`)

| Service | Image | Notes |
| --- | --- | --- |
| `dht` | `e2e/kad-dht` (go-libp2p-kad-dht, Go and distroless by digest) | local Kademlia server imitating an Amino server (§7.1 item 4); see "The Kademlia server" |
| `node1`..`node4` (`node5`, `node6` for `E2E_NODES>4`) | node image | each with its own named volume on `/data`; nothing is shared between nodes |
| `tcpdump` | `e2e/tcpdump` (alpine 3.23.7 by digest, tcpdump 4.99.5-r1) | writes `/artifacts/capture.pcap` into the `artifacts` volume |

All containers except `tcpdump` run as uid 65532, `read_only: true`,
`cap_drop: ALL`, `no-new-privileges`, with one writable mount (`/data`). The
network `pigeon-e2e-swarm` (10.231.77.0/24, override with `E2E_SUBNET`) is
`internal: true`: no route to the Internet, no published ports. The fixed name
lets other tools attach CLI/bot containers: `docker run --network pigeon-e2e-swarm ...`.

Node configuration (`crates/node/src/config.rs`): every node listens on `tcp/4001`
only (`PIGEON_LISTEN`; the harness fails on any other listen address, see "Checks the
harness runs"); the image sets `PIGEON_DATA_DIR=/data`. The harness starts `dht` first
and starts the nodes with `PIGEON_PEERS` set to its address
`/ip4/10.231.77.10/tcp/4001/p2p/12D3KooWG6D6aWtkqjq5KsUr6tDwqdApSUqjsmBrMRDz8DJDaZsv`
(`E2E_DHT_IP` is the fixed address, 10.231.77.10 by default).

Every node also needs its operator key file (`PIGEON_OPERATOR_KEY_FILE`, required, no default;
ADR 0031 section 5.1). The harness makes one per node with the host command `pigeon-node
operator-key create` in a one-off container as the node's user (65532, no network, no data
directory), after the compose create and before the start: the file lies in the volume
`nodeN-key` of that node, owner-only and owned by 65532, and compose mounts it read-only as a
single file at `/run/secrets/pigeon-operator-key` (`volume.subpath`), so it is never inside
the volume that holds `/data`. A node therefore has exactly two mounts, the data volume
read-write and that file read-only (`ck_mounts_ok ... key`); the dht has the data volume only.
The flows that start a node with `docker run` do the same through `f01_make_node_key`
(`flows/f01_create_identity/flow.sh`), one key volume `<data volume>-key` per node, removed
by the cleanup of the flow.

### The Kademlia server (`e2e/kad-dht`)

The `dht` service is not a node: it is a Kademlia server built on `go-libp2p-kad-dht`
v0.42.2 (`go.mod`; the version of the Amino servers that spike S8 tested, ADR 0010
S8-2 and S8-5) in server mode, with the protocol prefix `/ipfs` and the default
validator, which the library enforces for that prefix as it does on Amino. It accepts
a `PUT_VALUE` only under `/pk` and `/ipns` and refuses an IPNS record over 10 240
bytes (`put-check`, below). It keeps its records in memory, has no bootstrap peers,
listens on `tcp/4001` and dials nobody. What it does not copy from an Amino server:
QUIC, and the filter that drops non-public addresses from provider records (the
e2e network is private, so provider records are served with their private address
here).

* **Image.** `e2e/kad-dht/Dockerfile`: a Go builder and a distroless `static` runtime,
  both pinned by index digest; the binary runs as uid 65532 on a read-only root. Go
  modules are fetched at image build only, as the node image fetches crates: `go.sum`
  pins every module, `-mod=readonly` refuses a build that would change it, and
  `GOSUMDB` verifies each module the first time. A container never downloads and the
  network has no route out. Tag `pigeon-e2e-kad-dht:e2e` (`E2E_DHT_IMAGE`).
* **PeerId, learned in a fixed way.** The container prints no `LISTEN` line. Its
  identity is a fixed Ed25519 test key derived from a public label
  (`testid/testid.go`), so its PeerId is the constant
  `12D3KooWG6D6aWtkqjq5KsUr6tDwqdApSUqjsmBrMRDz8DJDaZsv`, stated once for scripts in
  `e2e/kad-dht/identity.sh` (`E2E_DHT_PEER_ID`, `dht_multiaddr <ip>`) and here. `put-check`
  refuses a server whose handshake authenticates another PeerId, so a stale constant
  turns the harness red. The key protects nothing: the server holds no data.
* **Address for the flows.** In `compose.yml` (skeleton, F01 and the compose nodes):
  `/ip4/$E2E_DHT_IP/tcp/4001/p2p/<PeerId>`, `run.sh` exports it as `PIGEON_PEERS`.
  In the M2 topology (F26 and F27, `e2e/flows/_m2_common/topology.sh`) Docker picks the
  IP, so `m2_run_dht` reads it from the running container and builds the same address
  with `dht_multiaddr`: it is `M2_DHT_ADDR`, which the nodes get as `PIGEON_PEERS`.
  The nodes have no Kademlia client yet, so for now the server only has to be a
  reachable libp2p peer for them.
* **Health.** `kad-dht health` (exec form, the image has no shell) opens a Kademlia
  stream to the server on loopback and sends a `PING`; it exits 0 only on the reply.
  `compose.yml` and the Dockerfile carry it; the harness asserts `healthy`
  and the exact command (`ck_dht_healthcmd_ok`).
* **Validation check.** After the topology checks, `run.sh` starts `put-check` from the
  same image once, on the e2e network, with the lockdown of every container. It writes
  PUT_VALUE requests on the wire (the DHT client would refuse a bad record on its own
  side and never send it): a 32-byte raw key and a custom namespace `/pigeon/...` are
  refused and not stored; a `/pk` record and a signed V2 IPNS record of exactly 10 240
  bytes are stored and read back; the same IPNS record at 10 241 bytes is refused and
  not stored. Every refusal has a stored twin of the same construction, so a refusal
  is not a broken transport. `ck_dht_putcheck_ok` accepts exactly the ten cases in
  order. Then the control: `put-check --control` runs the same cases against a planted
  server that accepts every key and size, and must see the six refusal cases fail
  and the others pass (`ck_dht_control_ok`). Self-test and planted-bug control of both
  checks: `e2e/kad-dht/selftest.sh [--control]`, docker-free.

## Checks the harness runs

Per container, through `docker inspect`/`docker top`: running (and still running
after all checks), `healthy` (real mode: required, see "Health"), numeric non-root `User`
(uid and gid, `65532:0` fails), `ReadonlyRootfs`, all capabilities dropped,
`no-new-privileges` set to true (`:false`/`=false` fail), exactly the mounts of its kind (a
node: a NAMED volume on `/data`, rw, and one NAMED volume with its operator key file on
`/run/secrets/pigeon-operator-key`, read-only; the dht: the `/data` volume only; an
anonymous volume, a 64-hex name, fails), an
empty `HostConfig.Tmpfs` (compose `tmpfs:` is reported there and never in
`.Mounts`, so the mount check alone cannot see it), only the swarm network, no
process with uid 0. Listen surface: `PIGEON_LISTEN` of every node container
(the compose nodes and the nodes of the skeleton, F01 and F08a flows) is set and
every entry is `/ip4|ip6/<address>/tcp/<port>`, and in real mode the whole stdout of
each of them, from `docker logs <container>`, holds only
`LISTEN /ip4|ip6/<address>/tcp/<port>/p2p/<id>` lines (`ck_listen_env_tcp_ok`,
`ck_tcp_listen_ok`; selftest groups `listen_env` and `tcp_listen`). The compose nodes
are read again after the flows, so a listener that reports late is seen; the flows read
their own nodes before removing them. The `dht` has no `PIGEON_LISTEN` and prints no `LISTEN` line, so these two
checks run on the nodes only. Real mode: every node logs `connected peer_id=<dht peer id>`. Across
containers: no volume shared; network internal. Capture: `capture.pcap` has a
valid pcap header and holds IP packets between containers (in real mode: the
nodes dialling the `dht`). After `down -v`, teardown must leave nothing, looked
up by compose label, by name, by image ancestor, by the volume names the
containers used, and as any harness dangling volume that did not exist at all
when the run started. That last computation is one sourced function,
`volume_leaks` (`harness/checks.sh`): `run.sh` hands it the raw `docker volume
ls -q` taken before the run and, taken after teardown, the raw
`docker volume ls -q -f dangling=true -f label=<label>`, the raw
`docker volume ls -q -f dangling=true` and the run prefixes, and it prints the leaked names (exit 0
none, 1 leaks, 2 malformed input such as an error message in the listing).
Label rule: every volume the harness creates carries one fixed label,
`E2E_VOLUME_LABEL` (`pigeon.e2e=harness`, set in `harness/checks.sh`): the
volumes of `compose.yml` get it from the `x-volume` anchor, and every explicit
`docker volume create` of a flow passes `--label "$E2E_VOLUME_LABEL"`. Two
selftest groups keep the rule from rotting: `volume_creates` reads the live text
of every `e2e/**/*.sh` and refuses a create without the label (a label only in a
comment does not count; zero creates found is refused), and `compose_volumes`
refuses a `compose.yml` volume that is not `<name>: *volume` or an anchor
without the label line. A leak is a new dangling volume that is labelled; or
anonymous (a 64-hex-digit name: an image `VOLUME` line made it, and it cannot
carry the harness label); or named with one of the run's own prefixes
(`<prefix>-*` or `<prefix>_*` for the compose project and the prefix of every
flow), which covers an implicit create by `-v name:/x` or `--mount`. Any other
named volume belongs to another process on the shared Docker daemon (a build's
`pigeon-target-psNNNN` volume, created while a run is in progress) and is ignored.
The baseline is every volume present before the run,
so a volume that was in use before and turned dangling during it is ignored too;
a baseline of dangling volumes only would report it, and the selftest group
`volume_leaks` holds that case, the labelled leak, the anonymous leak, the prefix leak and the
unlabelled named volume of another process with a planted twin in `checks-buggy.sh`. Nothing is
ever removed. The Docker daemon is shared: if another process creates a container
during the run and removes it without `-v`, its anonymous volume is new and
dangling, and the final check fails loudly (it names the volumes and removes
none); re-run when the daemon is quiet.

The matchers are pure functions in `harness/checks.sh`. `harness/selftest.sh`
(no Docker, runs first in `run.sh`, also callable alone) feeds them fixed inputs
and proves each one fails on the silent-pass cases: empty input, a root process
next to a non-root one (`0 65532`), extra mounts after `/data`, a tmpfs, an
anonymous volume, `no-new-privileges:false`, partial cap drops, `disconnected`
instead of `connected`, and so on.

`selftest.sh --control` is the planted-bug control. It loads
`harness/checks-buggy.sh`, which replaces each matcher with a deliberately buggy
one (substring match, last item only, never looks at `Tmpfs`, ...), and runs the
same cases. Every planted bug must be caught by at least one case: exit 1 is the
expected result (0 = control inert, 3 = a bug slipped through, 2 = setup error).
`run.sh` runs the normal selftest (must exit 0) and then the control (must exit
exactly 1) before touching Docker, and keeps the control output in
`selftest-control.log` of the run directory. Adding a matcher means adding its
cases, a buggy twin in `checks-buggy.sh` and its group name to `PLANTED`.

### Shell conventions of the harness scripts

* No AND-OR chains. `a && b || c` runs `c` when `b` fails, not only when `a`
  fails. Use `if a; then b; else c; fi`. The selftest scans every
  `e2e/harness/*.sh` with `ck_no_andor_chains` (group `andor`: fixtures for
  single-line, backslash-continued and operator-at-end-of-line chains, and a
  planted twin that looks at physical lines only and must be caught).
* Expected non-zero exits are captured with `|| rc=$?` so that `set -e` does not
  abort the script and the code can be asserted afterwards:

  ```sh
  rc=0; e2e/harness/selftest.sh --control 2>"$LOG" || rc=$?
  if [ "$rc" -ne 1 ]; then ...; fi
  ```

  Initialise `rc=0` first (an old value must not survive), assert the exact code
  (not just "non-zero"), and keep stderr: send it to a file or let it through.
  Do not use `|| true` where the exit code carries information.

Guards never discard stderr: `docker top`, the `tcpdump -r` read-back, `docker cp`,
`docker logs`, `docker build` (always `--progress=plain`, last 150 lines shown on
failure) write their stdout and stderr to files in the run directory
(`top-<svc>.err`, `pcap-read.err`, `cp-pcap.log`, `build-*.log`, ...), and a
command that fails is a failed check with its message shown, never "0 packets"
or an empty uid list. Presence after teardown is read from full `docker volume ls`
/ `docker network ls` listings, not from `inspect` errors treated as "gone".

### Node mode: `real` by default, `stub` only on request

`E2E_NODE_MODE=real` (default) runs the shipped `pigeon-node`. A node that
exits, even with code 0, fails the run (`up --wait`, the `running` checks and the
final "still running" check). There is no automatic fallback.

`E2E_NODE_MODE=stub` is opt-in, for debugging the topology and the capture
without a node: it builds `e2e/stub` (`pigeon-node-idle:e2e` = the node image
with `pigeon-idle` as entrypoint). `pigeon-idle` (`stub/idle.rs`) is an echo
server on :4001 plus `--probe` / `--ping`, which gives stub mode two runtime
proofs that `docker inspect` cannot: inside the container `/`, `/etc`, `/tmp`
are `EROFS`, `/data` is writable, there is no shell; and a TCP probe
node1 -> node2 carrying a marker that must show up in the pcap (proof that
inter-container traffic is captured). pigeon-node does not run in stub mode, so a
green stub run says nothing about the node. Delete `e2e/stub/` once nobody needs it.

Real nodes get docker-inspect checks, the health checks below and the log check
(the image has no shell, so there is no `pigeon-idle`-style runtime probe).

## Health

The node image has no shell, so the container healthcheck is the node binary in
exec form: `pigeon-node health`. The root `Dockerfile` bakes it in as
`HEALTHCHECK CMD ["/usr/local/bin/pigeon-node","health"]`, and `compose.yml`
(anchor `x-node`, so every node has it; the `dht` has its own, "The Kademlia server") repeats it with the timings
of the e2e run. The nodes `depends_on` the `dht` with `condition:
service_healthy` (anchor `x-after-dht`), so none starts before the dht listens;
the `dht` has the healthcheck `kad-dht health` of its own image in both modes. It exits 0 **only** when the node on the same data
directory is listening and its store is writable; otherwise it prints the
reason on stderr (`pigeon-node health: unhealthy: ...`, visible in
`docker inspect` under `.State.Health.Log`) and exits 1.

How a separate process learns that (`crates/node/src/health.rs`,
`status*.rs`): the running node rewrites a small status file,
`/data/node-status.txt`, atomically on every change of its listen addresses and
every `PIGEON_STATUS_INTERVAL_SECS` (5). It holds only a timestamp, the number
of listen addresses and whether a real write probe against the store worked
(one row of the `write_probe` table, not a mailbox), at most 100 bytes:

```
pigeon-node-status v1
updated_unix_secs=1761140000
listen_addresses=2
store_writable=true
```

`health` reads it (never more than 1 KiB, strict parser) and passes only when
the file exists and parses, is at most `PIGEON_STATUS_MAX_AGE_SECS` (15) old
and not from the future, `listen_addresses >= 1` and `store_writable=true`.
A hung or killed node stops refreshing the file, so it turns unhealthy within
that age; a node removes the file at start (a crashed predecessor's file must
not vouch for it) and at a clean stop. No address, key or blob is in the file.
`health` takes `--data-dir` / `PIGEON_DATA_DIR` (the image sets `/data`) and the
two timing values from the same flags or environment as the node, which is how
the healthcheck, running in the container, sees the node's configuration. The
age limit must be larger than the refresh interval (both validated).

Compose: `interval 3s`, `timeout 5s`, `retries 3`, `start_period 180s` with
`start_interval 1s`, so a node is `healthy` about one second after it listens.

What the harness asserts in **real** mode (`ck_health_ok`, `ck_healthcmd_ok`
in `harness/checks.sh`, wired in `run.sh`):

* every service reports `healthy`. A container without any healthcheck (docker
  prints no health status) **fails** the run;
* the healthcheck is exactly `["CMD","/usr/local/bin/pigeon-node","health"]`,
  so `healthy` cannot come from `CMD true` or a shell form;
* negative control: `docker exec node1 pigeon-node --data-dir /nonexistent health`
  must exit 1 with `unhealthy` on stderr (a `health` that always exits 0 would
  otherwise pass everything above).

Selftest groups `health` and `healthcmd` hold the cases (empty, `starting`,
`unhealthy`, lookalikes, shell forms, wrong binary, extra arguments);
`checks-buggy.sh` plants a permissive matcher (empty status passes, substring
match) and a substring command match, and `selftest.sh --control` must catch
them. In **stub** mode there is no node to ask: `run.sh` exports
`E2E_HEALTH_DISABLE=true`, which turns the compose healthcheck off, and an empty
health status is the expected one.

The unit and process tests of the command itself are in `crates/node`
(`tests/integration/health.rs`, module tests of `health`, `status*`). To inspect a
running node: `docker inspect -f '{{json .State.Health}}' pigeon-e2e-node1-1`
(with `E2E_KEEP=1`).

## Skeleton flow: two CLIs, one mailbox, a canary

`e2e/flows/skeleton_two_cli_roundtrip/flow.sh` is the `skeleton` entry of
`e2e/flows.yaml`. `run.sh` sources it; it runs only in `real` node mode with at
least 2 nodes. The nodes of `compose.yml` accept new mailboxes
(`PIGEON_MAILBOX_ADMISSION=open`, `PIGEON_MAX_MAILBOXES=16`); the `dht` is no node.

1. `run.sh` builds the CLI image (`e2e/cli/Dockerfile`, tag `pigeon-cli:e2e`,
   `E2E_CLI_IMAGE`; `E2E_SKIP_BUILD=1` reuses it). The image, like the node image,
   is non-root with a read-only root; its writable paths are `/share` (the public
   contact card) and `/profile` (the profile, below). Both exist in the image
   owned by uid 65532, so a fresh named volume mounted there is writable.
2. The harness draws a random payload (`SKELETON-CANARY-...`) and two random profile
   passwords, and starts a node of its own that takes new identities
   (`pigeon-skeleton-idnode`, memory-only `/data`; the mailbox nodes of the harness
   do not). Each CLI makes its account and profile with `create-identity` on it:
   the harness types the password and retypes the asked seed group, and keeps the
   seed shown on standard output (the two seeds are the test keys). The profile
   keeps the seed sealed in itself, so `send` and `receive` open it with the
   password alone and read no seed. The payload, the passwords and the
   seeds live in shell variables only (the seeds also in the `create-*` output
   files, which are outside the scanned places) and reach the CLI containers on
   standard input, never as a file in a scanned place, an argument or an
   environment variable. The CLIs keep the keys in memory for one run; the only
   thing that reaches a disk is the profile (below).
3. CLI `b` (container `pigeon-skeleton-cli-b`, on node2) registers a mailbox
   (challenge, proof of possession), writes its public contact card to the
   volume `pigeon-skeleton-share` and waits. CLI `a` (on node1) reads the card
   through a read-only mount, starts a libsignal session from the card's prekey
   bundle and stores the padded, encrypted blob in `b`'s mailbox. How the card
   travels (a shared volume) is the out-of-band channel of the skeleton; node
   discovery through the DHT is not built yet. The card names node2, so `a`
   writes to node2 directly and replication between nodes is not exercised.
   **What the profile writes** (`docs/guide/cli.md` section "The
   profile"): each CLI gets its own named volume, `pigeon-skeleton-profile-a` and
   `pigeon-skeleton-profile-b`, mounted at `/profile` (`--memory 768m`: the password
   takes 256 MiB of Argon2). A profile is two files and nothing else:
   `<name>.db` (a `SQLCipher` database with the registration id, the device
   authentication key and the seed, sealed) and `<name>.db.rootkey` (the database
   key, locked by the password only). Neither may hold the recovery seed, the
   password or the payload in clear. The harness creates the volumes, removes them in its
   teardown and checks that both files came back non-empty from each volume
   before it trusts the scan.
4. `b` decrypts and compares with the payload it was given on standard input;
   it prints only `payload matches` (`--expect-stdin`), so the payload is not in
   its output either.
5. Canary, after the capture is collected: the payload and both seeds, as raw
   bytes, hex (lower and upper case) and base64 (three alignments), must not be in
   (a) the disk of every node (`docker cp /data`), the shared volume and the two
   profile volumes (copied through a created container of the CLI image into
   `skeleton/disk/profile-a` and `profile-b`), (b) any
   log (node logs, CLI stdout/stderr, `docker logs`), (c) `capture.pcap`. Before
   the real scans, a **control** plants a copy of each canary in each of the four
   places and the scan must find it (exit 1); a scan that cannot is a failed run.
   The profile place is planted for real: a seed is written into a throwaway
   volume (`pigeon-skeleton-profile-control`, owned by uid 65532, written by a
   no-network helper) and collected exactly like the real profile volumes.
   The scan itself is `canary_scan` in `harness/canary.sh`: exit 0 clean, 1 hit,
   2 "nothing proven" (no paths, a missing path, an empty or too short pattern,
   grep failure). Its docker-free cases, and the buggy twins that the cases must
   catch, are in `selftest.sh` and `checks-buggy.sh` like every other matcher.

What the canary cannot say: the transport is TLS-encrypted, so the pcap scan
is a cheap guard against a plaintext regression, not proof by itself; the
disk, log and control checks are what carry the claim. The private identity and
mailbox keys never exist outside the CLI process, so only the seeds (their
root) are searched for.

## Traffic capture for the canary test (§7.3)

`tcpdump` runs in the Docker VM's network namespace (`network_mode: host`),
listens on `any` and filters on the e2e subnet. A bridge device does not show
unicast frames forwarded between its ports, but each container's veth does, so
every frame is recorded twice (leaving one veth, entering the other); fine for
scanning bytes. The harness waits `E2E_CAPTURE_GRACE` (2 s) before sending
SIGINT because tcpdump does not drain packets still queued in the kernel.

Output: `e2e/artifacts/<UTC run id>/capture.pcap`, plus `tcpdump.log`,
per-container logs, build logs, `teardown.log`; `e2e/artifacts/latest` points to
the last run. Node volumes disappear at `down -v`; a test that needs to scan
them must do it before teardown (`E2E_KEEP=1` leaves the stack up). A canary
scan is `grep -a -F -f canaries.txt capture.pcap` (also search hex and base64
forms of each canary). `e2e/.gitignore` keeps `artifacts/` and `.cache/` out
of git.

## M2 red tests

Thirteen flows of the M2 milestone start as red tests: each is a directory of `e2e/flows/` whose flow cannot pass
until the work it names exists. A red test fails at one named assertion, so it proves the check works and
cannot turn the test run of a change red by accident. The shared parts are in `e2e/flows/_m2_common/`:

| File | What it holds |
| --- | --- |
| `contract.sh` | the red-test contract (below); sourced, functions only |
| `topology.sh` | the topology of the flows: `m2_run_node`, `m2_topology_up`, `m2_check_lockdown`, teardown; sourced, functions only |
| `selftest.sh`, `contract-buggy.sh` | the docker-free self-test of the contract and its planted-bug control |
| `smoke.sh` | the Docker run that proves the topology (TS1 to TS5, below) |

**The contract.** A runner exits with the codes every runner of `e2e/flows/` uses: 0 the flow passed, 1 a check
failed, 2 a setup, build, image or usage problem. A run is red only when it exits 1 and its last line on standard
error is `RED <flow> <assertion-id>: <message>`; `m2_red <flow> <assertion-id> <message>` prints that line and exits 1.
`m2_is_red <exit code> <last line>` classifies a run, and a setup failure (exit 2), a bare usage error, an empty
assertion id and an exit 0 are never red. A surface the product does not offer yet is a named red point too:
`m2_assert_cli_has <flow> <command>` and `m2_assert_node_has <flow> <option or subcommand>` read the `--help` of the
real `pigeon-cli` and `pigeon-node` of the images and end the run with `SURFACE-<name>` and the flow's own message
(`m2_surface_has` is the whole-word match). The surface checks come first and every flow assertion follows them: the
change that makes a flow pass may change the commands of a flow, never its assertion functions or their dry cases. Each assertion is one pure
function in `assertions.sh`, and `selftest.sh` of the directory holds a `-dry-green` and a `-dry-red` case for it.

**Layout and names.** Each red directory starts with an underscore (`check_flows` ignores it, so the flow stays
`pending` in `e2e/flows.yaml`) and holds `red.sh` (the entry), `flow.sh` (the Docker steps), `assertions.sh` and
`selftest.sh`. The entry is never named `run.sh`: the e2e host step runs every `e2e/flows/*/run.sh` by glob and has
no skip list, so a red `run.sh` would turn every run of that step red. `e2e/harness/run.sh` runs
`e2e/flows/_m2_common/selftest.sh` (exit 0) and its `--control` (exit exactly 1) before it starts a container, and the
self-test checks NR1 (no `_*/run.sh`), NR2 (no `red.sh` in a directory without an underscore), DR1 (the `selftest.sh` of
every `_f*` directory runs and must pass) and DR2 (every `_f*` directory has one).

**The topology.** `m2_topology_up` starts, on one internal network named after `E2E_M2_PREFIX`, the Kademlia server
of `e2e/kad-dht` ("The Kademlia server") and six nodes: `pub1`, `pub2`, `pub3` (public network), `both` (public and private) and `priv1`, `priv2` (private), each
dialling the server through `PIGEON_PEERS`, with the capture sidecar of F01 running before the first node. Everything
is named `$E2E_M2_PREFIX-*` (`pigeon-` and at most 30 characters). A flow that sets
`M2_PRIVATE_NETWORK` to `70726976617465` before `m2_topology_up` gets that private network on `both`, `priv1` and `priv2`:
the helper writes the fixed operator key and the sealed network key file of
`crates/crypto/tests/vectors/pnet_key_file.txt` into their volumes before they start (user 65532, mode 0600, checked with
`stat`), and stops the run when two of their PeerIds are the same. `both` starts last and dials the other two in that network. Every other node draws an operator key of its own.
`m2_add_member` runs `network-member add` for the owner of a node. The Docker run that proves the topology:

```
E2E_M2_PREFIX=pigeon-m2-smoke E2E_IMAGE=pigeon-node:m2-e2e E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
E2E_ARTIFACTS=<a folder outside the tree> bash e2e/flows/_m2_common/smoke.sh
```

TS1 the seven containers are healthy, TS2 the lockdown checks of `e2e/harness/checks.sh` pass on each node, TS3 the
capture holds TCP packets to a node, TS4 teardown leaves no container, volume or network, TS5 the surface checks read
the real `--help` of both images.

| Flow | Directory | Owning change |
| --- | --- | --- |
| F27 | `_f27_private_rendezvous` | the rendezvous point of a private network |
| F02 | `_f02_refused_then_enter` | a node that refuses a new identity, and entering it later |
| F03 | `_f03_same_state` | the same state through another node of the network |
| F19 | `_f19_client_propagation` | propagation between networks by the client |
| F20 | `_f20_bridge_propagation` | propagation by a bridge node |
| F21 | `_f21_quota_full` | a full node: explicit refusal and retry elsewhere |
| F22a | `_f22a_swarm_repair` | repair of a swarm after a node goes down |
| F22b | `_f22b_mass_loss` | recovery of what a client holds after every holder of an object is lost |
| F28 | `_f28_replication_mode` | the switch between full replication and k copies |
| F08b | `_f08b_recover_account_state` | recovery of the account state and history on a new device |

**Turning one green.** The change that makes a flow pass does these in one commit: remove the underscore of the
directory; rename `red.sh` to `run.sh`; set `test` of the flow in `e2e/flows.yaml`; make `run.sh` read its own
prefix variable `E2E_<FLOW>_PREFIX` and set `E2E_M2_PREFIX` from it (as `e2e/flows/f09_verify_fingerprint/run.sh` sets
`E2E_F01_PREFIX` from `E2E_F09_PREFIX`); and add `E2E_<FLOW>_PREFIX=pigeon-<name>-<flow>` to the `env -i` list of
`run_e2e_host_step` in `.forgejo/scripts/ci-job.sh`, because the host step passes no other variable to a runner.
`.forgejo/` holds gate paths (`.forgejo/gate-paths.txt`): that file needs the review those paths require. The evidence
that a flow is green is the host-step line `e2e host step: <directory> exit 0` for that exact directory;
`check_flows` only checks that the directory exists, and the host step runs only `run.sh`. The change keeps the
assertion functions and their dry cases as they are.

## Platform run

`platform/run.sh` is the network of a run on a real platform: the nodes of the shipped image sit on an internal
network, and ONE relay lets exactly ONE client address reach them from the LAN, over TCP, for the length of the run.
Nothing else is published, and `down` removes every container, network and volume of the run. It is the only
multi-node set-up besides the harness above; the shipped node image still runs one node.

```sh
e2e/platform/run.sh up    --prefix pigeon-run --lan-ip <lan-ip> --client-ip <client-ip> [--mode rehearsal] [--nodes 2]
e2e/platform/run.sh check --prefix pigeon-run
e2e/platform/run.sh down  --prefix pigeon-run
e2e/platform/selftest.sh              # docker-free: every pure function and the refusals of `up`
e2e/platform/selftest.sh --control    # planted bugs: must FAIL with exit 1 (every bug caught)
```

`up` prints the node address file on standard output, one `/ip4/<lan-ip>/tcp/<port>/p2p/<peer id>` line per node
(the peer id is read from the node itself). The file holds LAN addresses: keep it out of the repository and out of
any shared note. A repeated run uses new node volumes and new node containers (new peer ids, empty stores, empty
rate-limiter state): `down`, then `up`; an old address file fails closed on the peer id.

**Shape.** The nodes are on the internal network only (`internal: true`: no route out). The relay is on that network
and on one edge bridge, because an internal network cannot publish ports. It publishes one port per node, as
`<lan-ip>:<port>/tcp` on the one IPv4 address given (never `0.0.0.0`, never IPv6, never UDP; the ports start at
`--port-base`, default 47401). Per node the relay runs one `socat` (Alpine 3.23 pinned by digest, `socat` pinned to
an exact package version) with `range=<client-ip>/32`, `max-children=16`, `backlog=4` and an idle timeout of 120 s.
The relay is user 65532, read-only, every capability dropped, `no-new-privileges`, 128 pids, 128 MiB, and it runs
under a hard stop of 8 h. Each node reads its operator key file from a key volume of its own, mounted read-only; `up`
makes the file with `pigeon-node operator-key create`. A `tcpdump` sidecar in the host network namespace captures the internal subnet only, so
the capture holds no LAN address. The capture image is built by `run.sh` with `docker build` under the run's own tag
`<prefix>-capture:e2e`, never through `docker compose` (a compose build labels the image with its project, and a
container inherits the labels of its image); `down` removes it. `down` selects containers and networks by the
`<prefix>-` name only, so a container of another run survives it unless that run's prefix starts with this prefix
and a hyphen (`down --prefix pigeon-run` also matches `pigeon-run-2-*`): give parallel runs prefixes where neither
extends the other.

**Modes.**

| Mode | The client | Use |
| --- | --- | --- |
| `hardware` (default) | a real machine: a unicast address that is on no Docker network and on no host interface | the run on a platform's machine |
| `rehearsal` (Linux only) | a container at the one accepted address of the fixed edge subnet (relay `.2`, client `.3`, second refused client `.4`) | the same checks on this host, the client being a container that the test run starts at that address |

`up` refuses, before it asks Docker to create anything, `0.0.0.0` and a missing or unfit client, a bind address that
no host interface holds, a client that is a host interface (it would admit the host's own processes) or lies in a Docker network (the bridge
gateway would admit every container), names of the prefix that exist, and a plan above the spawn cap of 8 containers. The count is the
nodes, the relay and the capture, plus, in `rehearsal`, room for the client and the Secret Service sidecar that the
test run starts: 4 nodes need 6 (hardware) or 8 (rehearsal). The default is 2 nodes, the least that exercises both connection classes; the
idle-timeout check adds one transient sink container, so it runs at 3 nodes or fewer in `rehearsal`.

**Checks (`check`).** The shape of every container first (user, read-only root, capabilities, mounts, networks,
published ports, limits), then (including the options of the running relay: `docker top` must show one `timeout` hard stop and exactly one `socat`
per listener with the range of the one client, the cap and the idle timeout):

| Check | What it shows |
| --- | --- |
| n1 | a dial from the host to every published address is accepted and closed at once with no byte, the relay log names the refusal, and no upstream connection was opened; `127.0.0.1` has no listener |
| n2 | the same refusal for a container on another network (it arrives as the gateway of the edge network) and for a second container on the edge network |
| n3 | `netstat` in the host namespace: TCP on the bind address and the node ports only, no UDP, no wildcard, no IPv6 |
| n4 | after `down`: the ports are closed and a dial is refused (run by `down`) |
| n5 | a node cannot dial out: the bind address and a public address are unreachable from the node's own namespace |
| n6 | the cap: 16 connections held, the next one waits 10 s and is served within 2 s after one closes; the idle timeout: an idle connection is closed at 120 s (plus or minus 5 s) and a kept-alive one is still open at 185 s |
| p1 | a client at the allowed address completes a libp2p handshake with the node's peer id through the relay; the same dial with a wrong peer id does not connect |
| capture | in `rehearsal`: `capture.pcap` is a capture file and holds TCP packets to every node on port 4001 |

In `hardware` mode `check` runs the shape, n1, n2, n3 and n5: the handshake, the cap and
idle checks and the capture need the client container of `rehearsal`. n6 runs against a throwaway echo sink behind an
extra listener of the relay, with the same `socat` options (a real node closes a stalled handshake after 5 s, so 16
connections cannot be held against it for 10 s).

**Limits behind the relay.** Every client connection reaches a node from one source address, the relay's. The counts
below are per node and per flow, against the per-source limits of the node (in brackets), with serial requests per
connection. One device holds, to one node and for each network, 2 connections at rest, 3 while its inbox uses its
directory connection and at most 7, besides one that is ending (ADR 0021 section 2.13.1). The 14 of the app run are two
apps with the 3 of the inbox, 2 of the running command, 1 of the re-check of the own list and 1 that is ending each; no
linking offer waits in that run. The connections of the command-line flows are the most that the captures of finished
runs show open at once.

| Flow | Connections | Other uses at one node |
| --- | --- | --- |
| F01 create | 1 [16 per prefix, 8 pending] | open challenges at most 1 [16 per prefix, 16 per peer]; Register 1 [burst 64, 60 per hour] |
| F04, F05 | 1 | challenges at most 1 |
| F06 link | 5 (old and new device at once) | challenges at most 2; Register 1; intro tickets 1; linking publishes 1 (2 with a retry) [burst 5, 10 per hour]; live bundles 1 (2 with a retry) [2] |
| F07 revoke and timed rotation | 6 | challenges at most 1; Register at most 2 |
| F08a recover | 2 | Register 1 |
| F09 fingerprint | 8 | prekey fetches 1 [burst 5, 10 per hour per target] |
| CLI chat | 9 | Register 2; intro tickets at most 2; prekey fetches 1 |
| app run, two instances | 14 | open challenges at most 4; at most 3 requests per second per connection [10 per second, burst 20]; Register 2; intro tickets at most 4; prekey fetches of one account by the other 2; notify streams at most 1 per instance |

Over a whole run (one source, one hour, every flow and both runs): 14 connections at the peak [16], Register at most
16 [64], intro tickets at most 10 [20], linking publishes at most 2 [5], live bundles at most 2 [2], prekey fetches
per target at most 4 [5], directory publishes in flight at most 2 [2]. The CLI flows, the chat and the app run never
overlap on one set of nodes (one at a time per `up`): the peak of 14 and the cap of 16 assume it. Two accounts created
within one minute from one address pass by count (one Register each); start the second creation after the first
has left its publishing step and run no third client in parallel.

**Residual.** An IP allowlist, not authentication; a LAN host taking the client address passes; bound: throwaway nodes
and seed, run window only. The relay carries only TLS ciphertext between the client and a node, so a LAN host that
passes the allowlist reaches throwaway nodes and nothing else. The host firewall is not edited by any of this.

**Environment.**

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLATFORM_NODE_IMAGE` | `$E2E_IMAGE`, else `pigeon-node:e2e` | node image; `up` builds it when missing and refuses one that does not carry this tree's digest |
| `PLATFORM_RELAY_IMAGE` | `pigeon-e2e-platform-relay:e2e` | relay image (`platform/relay/Dockerfile`), built by `up` |
| `PLATFORM_INT_SUBNET` | `10.231.78.0/24` | internal subnet (also the capture filter) |
| `PLATFORM_EDGE_SUBNET` | `10.231.79.0/24` | edge subnet; fixed in `rehearsal` |
| `E2E_ARTIFACTS` | `e2e/artifacts` | output dir: `platform-<prefix>/` (relay logs, capture, probe output, the 0600 override with the published ports) |

## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `E2E_NODES` | `4` | node services, 1..6 |
| `E2E_NODE_MODE` | `real` | `real` or `stub` (opt-in; see above) |
| `E2E_SKIP_BUILD` | unset | reuse the existing `$E2E_IMAGE` and `$E2E_CLI_IMAGE`, only when labelled with this tree's digest |
| `E2E_ALLOW_STALE_IMAGES` | unset | `1`: with `E2E_SKIP_BUILD=1`, run images from another tree with a warning |
| `E2E_F01_PREFIX` | `pigeon-f01` | name prefix of the F01 flow's containers, volumes and network |
| `E2E_KEEP` | unset | `1` leaves the stack and volumes up |
| `E2E_IMAGE` | `pigeon-node:e2e` | node image tag |
| `E2E_CLI_IMAGE` | `pigeon-cli:e2e` | CLI image tag of the skeleton and F01 flows |
| `E2E_ARTIFACTS` | `e2e/artifacts` | output dir |
| `E2E_NODE_MEM` | `256m` | memory limit per node container |
| `E2E_SUBNET` | `10.231.77.0/24` | swarm network subnet (also the capture filter) |
| `E2E_DHT_IP` | `10.231.77.10` | fixed address of `dht`; must lie inside `E2E_SUBNET` |
| `E2E_DHT_IMAGE` | `pigeon-e2e-kad-dht:e2e` | tag of the Kademlia server image (`e2e/kad-dht`), built by `run.sh` and by `topology.sh` |
| `E2E_CAPTURE_GRACE` | `2` | seconds before the capture is stopped |
| `E2E_HEALTH_DISABLE` | `false` | set to `true` by `run.sh` in stub mode only: switches the compose healthcheck off |

Ad-hoc containers and the share volume of the skeleton flow are named `pigeon-skeleton-*` and removed by the flow (also on failure, from the teardown trap). The F01 flow's are named `$E2E_F01_PREFIX-*` (see "Flow F01").

Only one run at a time (single-flight): project name `pigeon-e2e`, network and
subnet are fixed, and `run.sh` refuses to start when the project exists. Ad-hoc
containers the harness starts itself are named `pigeon-clicopy-*`, `pigeon-sockgid-*` and `pigeon-pcapread-*`. The Docker VM
has ~3.9 GiB: check `docker ps` before a heavy build.

## Risks

* The `tcpdump` sidecar shares the Docker VM's network namespace and holds
  `NET_RAW` (+ `SETUID`/`SETGID` to drop to `nobody` after opening the
  interfaces; `-i any` needs no `NET_ADMIN`). It sees all VM traffic (filtered to the e2e subnet on write).
  Use only on a development machine or a dedicated CI runner.
* Running `just e2e` through `./dev` needs the Docker socket, which is
  root-equivalent (docs/dev.md). Prefer `e2e/harness/run.sh` from the host.
* `apt`/`apk` packages in builder/sidecar images are not mirrored: a build can
  fail when a distro drops the pinned version (the tcpdump apk is pinned exactly).
