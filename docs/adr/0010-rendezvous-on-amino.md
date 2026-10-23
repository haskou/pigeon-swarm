<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0010 — Rendezvous on Amino: provider records for the public network, sealed IPNS records for private ones

- Status: **Proposed.** The mechanism (2.1, 2.2) is forced by the S8 evidence and keeps the properties the spec
  already states. The sealed-record construction for private networks (2.3) is a custom construction (spec §9), and
  the security review of PS-018 found blockers R1 to R7 in it. The ADR moves to **Accepted** only when review card
  PS-188 has resolved them (list in 2.3, "Required before Accepted") and decided or escalated O1 to O5 (2.4). Open
  values are listed in 2.4 and are not invented here.
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S8 report of NE-PS008-r2 and the review TD-PS008 · Reviewer:
  code-reviewer (card PS-018); security-lead for 2.3
- Spec: `docs/architecture/v1-design.md` §4.2, §4.3.1 (item 4), §7.1 point 4, §7.2 (F26, F27), §8 (S8), §9
- Inputs: spike S8 report (studio-internal), ADR 0003 §3.1 (a private instance never joins Amino with its
  per-network PeerId)
- Evidence: spike code `spikes/s8/` (studio-internal, throwaway; 18 unit and 4 swarm tests, a Kubo proof, a
  3-container end-to-end run and the Amino benchmark; reproduce commands and cold time in section 8)

## 1. Context

Spec §4.3.1 item 4 says: nodes reachable from the Internet publish a signed record under a well-known key in the
public IPFS DHT (Amino); for private networks the key is derived from the network secret
(`HKDF(psk, "pigeon.rendezvous.v1")`, the design that S8-2 rejects) and the record is encrypted with the network key, so that "only members can
find each other, and their nodes cannot be enumerated from outside". The S8 row of §8 asks whether rust-libp2p can
join Amino, publish and read signed and encrypted records, with latency below 10 s at p95; its fail path is to bring
plan B (signed records in the BitTorrent Mainline DHT, pkarr) forward.

Facts S8-1 to S8-7 (S8; the blockers R1 to R7 of the security review are a different list, in 2.3; rust-libp2p 0.57.1, libp2p-kad 0.49.0, Kubo 0.43.1 with go-libp2p-kad-dht v0.42.2 pinned by digest on an
internal Docker network):

| # | Fact |
|---|---|
| S8-1 | rust-libp2p joins Amino in client mode with the standard bootstrap list. The list has **7 multiaddrs for 6 distinct peers**; five peers have RSA identities, so the `rsa` feature is required. Kubo no longer ships a static list; it fetches one from an AutoConf URL, which spec §4.3.1 forbids. |
| S8-2 | **`PUT_VALUE` under a raw or namespaced custom key is rejected** by a go-libp2p-kad-dht server: `validating record: invalid record keytype`. The default validator has exactly two namespaces, `/pk` and `/ipns`. The spec's design (a signed or sealed record at a derived 32-byte key) does not work on Amino. Only go-libp2p-kad-dht v0.42.2 (what Amino servers overwhelmingly run) was tested, on one node, so replication to the 20 closest servers is not shown. rust-libp2p's own default store accepts any key, which is why local tests looked fine. |
| S8-3 | `ADD_PROVIDER` with a raw 32-byte key or a 34-byte SHA-256 multihash is accepted and served back by `GET_PROVIDERS` with the provider's address; a key longer than 80 bytes is rejected. The provider record is **not encrypted and not signed**; the server sees `(key -> PeerId + IP:port)`. `ADD_PROVIDER` has no response. |
| S8-4 | Amino's WAN DHT drops non-public addresses from provider records (`manet.IsPublicAddr`), so only nodes with public addresses are found this way. |
| S8-5 | A sealed record as the `Value` of an `/ipns/<name>` V2-signed IPNS record is accepted and read back; the **serialized record is limited to 10 240 bytes** (10 241 is rejected). A record signed by another key is rejected (negative control). |
| S8-6 | Latency (full 7-entry list, two passes pooled): first valid result, warm: p95 6.16 s with alpha 3 and 0.13 s with alpha 10; cold start p95 0.93 s and 0.31 s. A **full DHT walk** (what publishing needs): p95 22.4 s (alpha 3) and 16.7 s (alpha 10), p50 12.4 and 11.3 s, floored by the 10 s connection timeout of the rust-libp2p builder because some of the 20 closest servers are unreachable. Series B and C used popular content as a stand-in: **the read latency of one of our own records was not measured.** |
| S8-7 | Plaintext provider records for a private network would put members' IP and port on about 20 servers for 24 to 48 h, make Sybil placement cheap, link the private PeerId to the node's public instance by IP, and let anyone holding the derived key list all members. That contradicts spec §4.3.1 ("encrypted"), §9 ("cannot be enumerated") and weakens §4.2. |

## 2. Decision

### 2.1 Plan B is not brought forward for v1

What fails is `PUT_VALUE` on custom keys, not read latency. Reads pass; only the background publish is slow. Layers 1
to 3 of spec §4.3.1 (peer cache, invitation addresses, mDNS) stay the primary path; Amino is the fallback. Plan B
(Mainline DHT / pkarr) has a defined entry point (2.5) and explicit switch triggers (2.6).

### 2.2 Public network: provider records under a well-known key

- Nodes reachable from the Internet call `ADD_PROVIDER` for one well-known key, the 34-byte SHA-256 multihash of
  `pigeon.rendezvous.public.v1`, and republish within the 48 h record validity.
- A provider record carries only addresses. A reader dials each provider and trusts the **PeerId authenticated by
  Noise** and the **signed peer record of Identify**; the S8 run showed the dial-by-PeerId chain works. The spec's
  "signed record" is thus carried by Identify, not stored in the DHT.
- The set of providers is capped and probed under a policy against junk providers (card PS-030 sets the values;
  not invented here). That anyone can enumerate public nodes is accepted by spec §9 (they are public by definition).
- Because of S8-4, only nodes with public addresses are listed, which is the intended population.

### 2.3 Private networks: a sealed IPNS record (Proposed construction)

- **Name keys:** an Ed25519 key per slot, `HKDF(psk, "pigeon.rendezvous.v1/name/" + slot)`, K slots. The name
  `/ipns/<hash of the public key>` cannot be tied to a network without the PSK.
- **Value:** the signed envelope `{peer_id, addresses, capabilities, issued_at, ttl}`, sealed with AES-256-GCM under
  a key from `HKDF(psk, "pigeon.rendezvous.v1.enc")`, AAD binding the name and the IPNS sequence number, inside a
  V2-signed IPNS record of at most 10 240 bytes. DHT servers see opaque bytes, not the member's IP.
- **Readers** read K names. Only holders of the PSK can derive them.
- **Plaintext provider records are not used for private networks.** They need the user's *written* acceptance of S8-7;
  none exists.
- This is an own construction (name derivation, slot scheme, AAD binding, republish and sequence-number rules). The
  spike's encoders are hand-rolled and spike-only; product code goes through `crates/crypto`. The security-lead
  reviews it before use.
- **Labels.** The bare label `pigeon.rendezvous.v1` was the info string of the DHT key of the rejected design
  (S8-2, alternative 1); in this decision it **no longer has a role** as a derivation input and is not entered in the
  registry. It survives only as the prefix of the two real labels: `pigeon.rendezvous.v1/name/` followed by the
  slot (name key) and `pigeon.rendezvous.v1.enc` (AEAD key). The spike's known-answer test against OpenSSL 3.6.3
  (PSK `0x07` repeated 32 times) covers the bare label (`c6d8367b…3bd07808`) and `pigeon.rendezvous.v1.enc`
  (`72086a88…dd0e9609`); **the `/name/` + slot label has no known-answer vector yet**, so the vector for the bare
  label is not a product vector and a new one for `/name/` is part of PS-188. The two real labels are to be entered
  in the label registry (ADR 0001 §2.3 [A4]) by card PS-188, not by PS-090, which covers identity signing domains.

**Required before Accepted (blockers R1 to R7 of the PS-018 security review; owner: review card PS-188, which
resolves them in this section and moves the ADR to Accepted).** They are not solved here. The numbering follows the
order of the acceptance criterion of PS-188; the security-lead may renumber when resolving them.

| # | Blocker |
|---|---|
| R1 | AEAD nonce: every member seals under the same shared key, so a random nonce needs a bound on the number of seals per key (and a rotation), or a construction that does not reuse a nonce across members |
| R2 | Sequence-number freeze: any member can publish a slot with `seq = u64::MAX`, which locks it for everybody; names must rotate by epoch (see R3) so a locked slot expires |
| R3 | Linkage: a fixed name per slot lets observers link a network's records over time; the names rotate by epoch |
| R4 | Inner envelope checks: the signed envelope inside the sealed value is checked (fields, freshness, signature) before any of its content is used |
| R5 | The slot encoding in the name derivation is fixed-width (the spike uses a 2-byte big-endian slot; the product width is decided by PS-188) |
| R6 | The salt of the derivations: a defined, fixed-width salt where the spike uses none; the exact requirement is stated by PS-188 |
| R7 | Names derived from an old PSK are retired when the key rotates |

### 2.4 Open points (neither the spec, the user nor a spike decided them)

| # | Point | Where it is decided |
|---|---|---|
| O1 | Number of slots K, the per-member slot choice, the republish interval and the sequence-number handling | the rendezvous card (PS-030), with the security-lead |
| O2 | **Which identity and which IP publishes a private network's record.** ADR 0003 §3.1: a private instance never joins Amino with its per-network PeerId. So the publish and the K reads must come from the node's public-network instance or from an Amino-only identity, and an Amino server then sees that IP reading and writing opaque names. S8 did not analyse this | security-lead review of 2.3 |
| O3 | Mitigation of the **insider overwrite**: every member derives the same signing keys, so any member can overwrite a slot or bump its sequence number. K slots and a later membership certificate (spec §4.6) limit it; they do not remove it | security-lead review of 2.3 |
| O4 | Probing policy and caps for public providers (2.2) | PS-030 |
| O5 | The public publication test (S8b): `ADD_PROVIDER` on a random key read from a second process at 0, 5 and 30 minutes; a sealed IPNS record under a throwaway name; how many of about 20 servers reject a custom-key `PUT_VALUE`. About 100 small RPCs to 20 to 40 servers whose operators see the testing host's IP. **Needs the user's approval; not run.** | the user |

### 2.5 Interface and settings for `crates/net`

- A `RendezvousBackend` trait with `publish` and `lookup`, so Mainline/pkarr can slot in. BEP44 mutable items
  (Ed25519-signed, no namespace validators, about 1 000 bytes of payload in pkarr) fit the sealed-record design
  directly; their latency was **not** measured.
- Embed the fallback bootstrap list (the 7 multiaddrs of S8-1, from boxo `autoconf/fallbacks.go` at v0.43.0), make it
  configurable, **never fetch an AutoConf URL**, and refresh the embedded list with each release.
- Kademlia: alpha 10, stop reads at the first valid result, publish in the background, tune the connection timeout
  (a 3 s timeout gave a moderate improvement in the first run), do not wait for a full `bootstrap()` (2 to 3 minutes
  with alpha 3; a cold lookup answers in under a second).
- Enable the libp2p `rsa` feature (S8-1). It pulls `ring` into the graph; the architecture guard of ADR 0004 must accept
  it for `crates/net` when PS-030 turns it on (to be confirmed then).
- Accept a `get_record` result only after verification (`Node::get_valid` in the spike): results can come from
  malicious peers.

### 2.6 Switch triggers for plan B

Switch to Mainline/pkarr, or add it as a second backend, if any of these holds: sealed IPNS records are not
replicated or served reliably on the real network (needs O5); the read p95 of our own records is above 10 s; the
slot-overwrite problem or the republish load is unacceptable; or option 2.3 fails the security review.

## 3. Consequences

Positive:
- The spec's privacy properties for private networks (encrypted record, not enumerable) are kept, on a mechanism
  Amino accepts.
- No piece is ours and no piece is a single point of failure (spec §9): peer cache, invitations and mDNS come first.

Negative / accepted:
- The public record is unsigned in the DHT; trust comes from the connection. Junk providers need a cap and probing.
- K reads per private lookup instead of one; the republish load is ours; a full walk takes 11 to 22 s at p95, so
  publishing is a background task and never blocks.
- Insider overwrite (O3) and the publisher's IP (O2) are open.
- 10 240 bytes per private record.
- The Amino bootstrap list can go stale; it is refreshed per release.
- Without O5 nothing is known about replication, expiry or our own record's read latency on the real network.

## 4. Alternatives rejected

1. **The spec's original design** (signed or sealed value at a derived raw key with `PUT_VALUE`): rejected by
   go-libp2p-kad-dht servers (S8-2).
2. **Plaintext provider records for private networks:** S8-7; only with the user's written acceptance.
3. **Mainline/pkarr as the primary backend now:** its latency is unmeasured and Amino reads already pass; kept as plan B.
4. **A fetched AutoConf URL for the bootstrap list:** a URL in the code, forbidden by spec §4.3.1.
5. **Our own DHT or relay for rendezvous:** no URL and no node of our own may be required (spec §4.3.1).

## 5. Follow-ups

| Title | Owner | Points |
|---|---|---|
| S8b: public publication test on Amino and the Mainline/pkarr equivalent (publish and read 20 times, p50 and p95); **needs the user's approval** | network-engineer | 3 |
| PS-188: security review of the slot, name and AEAD construction (R1 to R7), including O2 and O3; moves this ADR to Accepted | security-lead | 3 |
| `RendezvousBackend` trait, embedded bootstrap list, kad settings in `crates/net` (inside PS-030) | network-engineer | inside PS-030 |

## 6. References

- S8 report (studio-internal): "Blocking finding", "Latency", "Bootstrap list and AutoConf", "Privacy", "Recommendation",
  "Public publication test".
- go-libp2p-kad-dht `internal/config/config.go`, `records/value_store.go`, `handlers.go`, `dual/dual.go`,
  `amino/defaults.go` (commit 4a66705); boxo `autoconf/fallbacks.go` and `ipns/validation.go` (v0.43.0);
  Kubo 0.43.1 `docs/config.md`.
- IPNS record specification: https://specs.ipfs.tech/ipns/ipns-record/
- ADR 0003 §3.1; spec §4.2, §4.3.1, §9.

## 7. Compliance with the card

- Criterion 1, item "rendezvous": sections 2.1 to 2.6.
- Criterion 2: the §4.3.1 item 4 text, the §9 risk bullets, the decision-log row and the S8 row of spec §8.

## 8. Reproduce

From the repository root, through the pinned non-root image, with `spikes/s8/` mounted read-only (own Docker
objects are named `pigeon-ps008-*`): `spikes/s8/run.sh 'cargo build --release --locked --bin s8'`;
`S8_SHARED_RO=1 spikes/s8/run.sh 'cargo test --release --locked --offline'` (22 tests); `spikes/s8/kubo-probe.sh <out>`
(about 2 minutes, no Internet; the Kubo image is pinned by digest `sha256:b293923d…a7be48`); the 3-container end to end run
(`docker compose -f spikes/s8/docker-compose.yml …`); and the Amino latency run `spikes/s8/bench-all.sh <out>`
(read-only against the public DHT, about 35 minutes, idle machine). Cold build with fresh volumes and `-j2`:
1 min 47 s; warm rebuild 12 to 35 s.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written |
| 2026-10-23 | PS-018 (rework) | Status Proposed as a whole; blockers R1 to R7 listed as required before Accepted (card PS-188); the bare label `pigeon.rendezvous.v1` has no role, the `/name/` label has no vector yet; the S8 facts are renumbered S8-1 to S8-7 so they do not clash with the blockers R1 to R7 |
