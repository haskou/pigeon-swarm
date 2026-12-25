<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm v1 — design

Map: [map.md](map.md) points from each flow F01-F31 and each topic to its section here, its explanation in [how-it-works.md](how-it-works.md) and its code. The design of Pigeon Swarm lives in the decision records ([`docs/adr/`](../adr/)), which hold the values and rules of every part that is built, and in how-it-works, which says what the code does today. This page is only an index. Each heading below keeps the text and the anchor it had, so an older link or a code comment that cites a section still resolves, and the line under it links the place that holds that text now. The decision rows of section 1 are in the decision records they belong to. A part that is not built yet says "Not built yet."; a heading that carried no design text says "No design text here."

## 0. Intent

[threat model section 1](../security/threat-model.md#1-what-is-protected). The other part: Not built yet.

## 1. Decisions

No design text here.

## 2. Architecture

No design text here.

### 2.1 Structure

[ADR 0004 section 13.1](../adr/0004-crate-graph.md#131-structure)

### 2.2 Dependency rules (checked in CI)

[ADR 0004 section 13.2](../adr/0004-crate-graph.md#132-dependency-rules-checked-in-ci)

#### 2.2.1 Crate graph: the values and rules of ADR 0004

[ADR 0004 section 13.3](../adr/0004-crate-graph.md#133-crate-graph-the-values-and-rules)

#### 2.2.2 Web client: the gates and the wasm settings of ADR 0005

[ADR 0005 section 2.4](../adr/0005-web-client.md#24-values-the-gates), [ADR 0005 section 2.5](../adr/0005-web-client.md#25-values-the-wasm-settings-gate-g1)

### 2.3 Why Rust everywhere

[ADR 0004 section 1](../adr/0004-crate-graph.md#1-context)

## 3. Identity and devices

No design text here.

### 3.1 Identity

[ADR 0001 section 2.1.1](../adr/0001-seed-and-identity-derivation.md#211-what-is-frozen-and-the-identity-the-seed-and-the-accountid) (the seed and the account), [ADR 0011, The records, the version rule, the merge and the revoked key](../adr/0011-identity-signing-domains.md#the-records-the-version-rule-the-merge-and-the-revoked-key). The other part: Not built yet.

### 3.2 Devices

[ADR 0025 section 10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps). The other part: Not built yet.

#### 3.2.1 Device and grant states

[ADR 0025 Appendix A](../adr/0025-device-linking-bundle.md#appendix-a-device-and-grant-states)

#### 3.2.2 Code map of the state tables (the M1.4 tree)

No design text here.

### 3.3 Local key protection

[ADR 0002 section 2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules)

#### 3.3.1 Argon2id parameters and crates

[ADR 0002 section 2.1.2](../adr/0002-password-kdf.md#212-argon2id-parameters-and-crates)

#### 3.3.2 The password: `Password` and its normalization

[ADR 0002 section 2.2.1](../adr/0002-password-kdf.md#221-the-password-password-and-its-normalization)

#### 3.3.3 The KDF header and the reader window

[ADR 0002 section 2.3.1](../adr/0002-password-kdf.md#231-the-kdf-header-and-the-reader-window)

#### 3.3.4 The derivation sequence

[ADR 0002 section 2.4.1](../adr/0002-password-kdf.md#241-the-derivation-sequence)

#### 3.3.5 Raising `m` on unlock; the floor re-wrap

[ADR 0002 section 2.5.1](../adr/0002-password-kdf.md#251-raising-m-on-unlock-the-floor-re-wrap)

#### 3.3.6 Combining password and factor (HKDF labels)

[ADR 0002 section 2.6.1](../adr/0002-password-kdf.md#261-combining-password-and-factor-hkdf-labels)

#### 3.3.7 Salt, fresh values, password change; the wrap

[ADR 0002 section 2.7.1](../adr/0002-password-kdf.md#271-salt-fresh-values-password-change-the-wrap)

#### 3.3.8 Web

Not built yet.

#### 3.3.9 Known-answer vectors (normative)

[ADR 0002 section 2.9.1](../adr/0002-password-kdf.md#291-known-answer-vectors-normative)

#### 3.3.10 The `SQLCipher` database settings

[ADR 0002 section 2.11.1](../adr/0002-password-kdf.md#2111-the-sqlcipher-database-settings)

### 3.4 Invariants on secrets

[ADR 0001 section 2.7.2, items 1 to 5](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5). The other part: Not built yet.

### 3.5 Recovery

[ADR 0001 section 2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)

### 3.6 Username (handle)

[ADR 0030](../adr/0030-usernames.md) holds the built part. The other part: Not built yet.

#### 3.6.1 What the username is, and is not

[ADR 0030, Context](../adr/0030-usernames.md#context). The other part: Not built yet.

#### 3.6.2 Uniqueness: name plus suffix

[ADR 0030, Context](../adr/0030-usernames.md#context) and [section 1](../adr/0030-usernames.md#1-what-a-username-is-as-built). The other part: Not built yet.

#### 3.6.3 Format and normalisation

[ADR 0030 section 1](../adr/0030-usernames.md#1-what-a-username-is-as-built). The other part: Not built yet.

#### 3.6.4 Binding to the `AccountId` and publication per network

[ADR 0030 sections 1 to 3](../adr/0030-usernames.md#1-what-a-username-is-as-built). The other part: Not built yet.

#### 3.6.5 Rename, release and expiry

[ADR 0030 section 3](../adr/0030-usernames.md#3-the-client) (rename) and [section 2.2](../adr/0030-usernames.md#22-the-store) (expiry). The other part: Not built yet.

#### 3.6.6 How clients show it (anti-impersonation)

Not built yet.

#### 3.6.7 Suffix length and its limit

Not built yet.

#### 3.6.8 Mentions and typing a username

Not built yet.

### 3.7 Account seal

Not built yet.

#### 3.7.1 The record

Not built yet.

#### 3.7.2 The absorbing rule

Not built yet.

#### 3.7.3 Who issues it, the gate, what is allowed afterwards

Not built yet.

#### 3.7.4 Node checks (`/pigeon/directory/0`, ADR 0014)

Not built yet.

#### 3.7.5 Client rules

Not built yet.

#### 3.7.6 Propagation

Not built yet.

#### 3.7.7 Owned nodes and network administration (§4.6)

Not built yet.

#### 3.7.8 The old account on the device (closing state)

Not built yet.

#### 3.7.9 What a verifier that never gets the seal does

Not built yet.

### 3.8 Device linking: bundle, wire, provisioning

[ADR 0025 section 9](../adr/0025-device-linking-bundle.md#9-values-and-rules-of-the-linking)

#### 3.8.1 The values of one linking

[ADR 0025 section 9.1](../adr/0025-device-linking-bundle.md#91-the-values-of-one-linking)

#### 3.8.2 The bundle and what is signed

[ADR 0025 section 9.2](../adr/0025-device-linking-bundle.md#92-the-bundle-and-what-is-signed)

#### 3.8.3 Fingerprint, invitation code, check code, account number

[ADR 0025 section 9.3](../adr/0025-device-linking-bundle.md#93-fingerprint-invitation-code-check-code-account-number)

#### 3.8.4 The wire, on `/pigeon/mailbox/1`

[ADR 0025 section 9.4](../adr/0025-device-linking-bundle.md#94-the-wire-on-pigeonmailbox1)

#### 3.8.5 The node

[ADR 0025 section 9.5](../adr/0025-device-linking-bundle.md#95-the-node)

#### 3.8.6 The existing device: fetch, authentication, refusals

[ADR 0025 section 9.6](../adr/0025-device-linking-bundle.md#96-the-existing-device-fetch-authentication-refusals)

#### 3.8.7 Provisioning: the message and the payload

[ADR 0025 section 9.7](../adr/0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload)

#### 3.8.8 The new device: from publication to acceptance

[ADR 0025 section 9.8](../adr/0025-device-linking-bundle.md#98-the-new-device-from-publication-to-acceptance)

#### 3.8.9 Step 3: the reply, and step 4

[ADR 0025 section 9.9](../adr/0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4)

#### 3.8.10 The new device after the reply

[ADR 0025 section 9.10](../adr/0025-device-linking-bundle.md#910-the-new-device-after-the-reply)

#### 3.8.11 The grants that did not fit: the overflow batches

[ADR 0025 section 9.11](../adr/0025-device-linking-bundle.md#911-the-grants-that-did-not-fit-the-overflow-batches)

#### 3.8.12 Registry, network rule and values

[ADR 0025 section 9.12](../adr/0025-device-linking-bundle.md#912-registry-network-rule-and-values), [ADR 0001 section 2.3.1](../adr/0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4)

#### 3.8.13 Client-endpoint hints for private networks (ADR 0026)

Not built yet.

### 3.9 Signing domains of the identity key

[ADR 0011 section 2.2](../adr/0011-identity-signing-domains.md#22-records-and-their-domains)

#### 3.9.1 Rules

[ADR 0011, The rules](../adr/0011-identity-signing-domains.md#the-rules)

#### 3.9.2 Records and their domains

[ADR 0011 section 2.2](../adr/0011-identity-signing-domains.md#22-records-and-their-domains)

#### 3.9.3 Why no domain collides: the check

[ADR 0011, Why no domain collides: the check in full](../adr/0011-identity-signing-domains.md#why-no-domain-collides-the-check-in-full)

#### 3.9.4 Rules for later changes

[ADR 0011, The rules for later changes in full](../adr/0011-identity-signing-domains.md#the-rules-for-later-changes-in-full)

### 3.10 Identity records: signed bytes, wire form, device list rules, device address

[ADR 0011, Identity records: signed bytes, wire form, device list rules, device address](../adr/0011-identity-signing-domains.md#identity-records-signed-bytes-wire-form-device-list-rules-device-address)

#### 3.10.1 Signed bytes, wire form and the receiver order

[ADR 0011, Signed bytes, wire form and the receiver order](../adr/0011-identity-signing-domains.md#signed-bytes-wire-form-and-the-receiver-order)

#### 3.10.2 Which keys verify, the identity conflict, the version rule

[ADR 0011, Which keys verify, the identity conflict, the version rule](../adr/0011-identity-signing-domains.md#which-keys-verify-the-identity-conflict-the-version-rule)

#### 3.10.3 Fields and caps

[ADR 0011, Fields and caps](../adr/0011-identity-signing-domains.md#fields-and-caps)

#### 3.10.4 `DeviceList`: keys, ids and the merge

[ADR 0011, `DeviceList`: keys, ids and the merge](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)

#### 3.10.5 The device address

[ADR 0011, The device address](../adr/0011-identity-signing-domains.md#the-device-address)

#### 3.10.6 What a device id proves

[ADR 0011, What a device id proves](../adr/0011-identity-signing-domains.md#what-a-device-id-proves)

#### 3.10.7 The device bundle is not signed by the identity key

[ADR 0011, The device bundle is not signed by the identity key](../adr/0011-identity-signing-domains.md#the-device-bundle-is-not-signed-by-the-identity-key)

#### 3.10.8 Own-device notice: observed set, notices and bounds

[ADR 0027 section 10](../adr/0027-own-device-list-change-notice.md#10-values-and-stored-forms-of-the-notice), [ADR 0027 section 2.10](../adr/0027-own-device-list-change-notice.md#210-tombstone-compaction-the-observed-set-the-anchor-and-the-notices-under-a-floor)

### 3.11 The first message and the bound reply session

[ADR 0011 section 2.6.5](../adr/0011-identity-signing-domains.md#265-the-first-message-and-the-bound-reply-session-values-and-rules)

#### 3.11.1 The records in the first message: frame, sizes, bucket

[ADR 0011, The records in the first message: frame, sizes, bucket](../adr/0011-identity-signing-domains.md#the-records-in-the-first-message-frame-sizes-bucket)

#### 3.11.2 Plain ratchet padding (padding version 2)

[ADR 0011, Plain ratchet padding, padding version 2](../adr/0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2)

#### 3.11.3 Decrypt-then-bind

[ADR 0011, Decrypt-then-bind](../adr/0011-identity-signing-domains.md#decrypt-then-bind)

#### 3.11.4 The bound reply session (CB1)

[ADR 0011, The bound reply session CB1](../adr/0011-identity-signing-domains.md#the-bound-reply-session-cb1), [ADR 0011 section 2.6.3, the reasons](../adr/0011-identity-signing-domains.md#263-the-bound-reply-session-cb1)

#### 3.11.5 Bypass paths and session persistence

[ADR 0011, Bypass paths and session persistence](../adr/0011-identity-signing-domains.md#bypass-paths-and-session-persistence)

### 3.12 Crypto agility and the post-quantum stages

[ADR 0012 section 10](../adr/0012-crypto-agility-and-pq-roadmap.md#10-values-and-rules-of-crypto-agility-and-the-post-quantum-stages)

#### 3.12.1 Rules (AG1 to AG9)

[ADR 0012 section 10.1](../adr/0012-crypto-agility-and-pq-roadmap.md#101-rules-ag1-to-ag9)

#### 3.12.2 Registry of versioned constructions

[ADR 0012 section 10.2](../adr/0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions)

#### 3.12.3 Negotiation, window and downgrade protection by class

[ADR 0012 section 10.3](../adr/0012-crypto-agility-and-pq-roadmap.md#103-negotiation-window-and-downgrade-protection-by-class)

#### 3.12.4 What forces a new account

[ADR 0012 section 10.4](../adr/0012-crypto-agility-and-pq-roadmap.md#104-what-forces-a-new-account)

#### 3.12.5 Stages, and one-to-one chats (stage Q0)

[ADR 0012 section 10.5](../adr/0012-crypto-agility-and-pq-roadmap.md#105-stages-and-one-to-one-chats-stage-q0)

#### 3.12.6 Dual signatures (stage Q2)

[ADR 0012 section 10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)

#### 3.12.7 The ML-DSA implementation: RustCrypto `ml-dsa` `=0.1.1`

[ADR 0012 section 10.7](../adr/0012-crypto-agility-and-pq-roadmap.md#107-the-ml-dsa-implementation-rustcrypto-ml-dsa-011)

#### 3.12.8 Communities (stage Q1)

Not built yet.

### 3.13 Seed, derivations, identifiers and the registry of `pigeon.` strings

[ADR 0001 section 2.1.1](../adr/0001-seed-and-identity-derivation.md#211-what-is-frozen-and-the-identity-the-seed-and-the-accountid)

#### 3.13.1 The seed: canonical form and typed input (ADR 0001 §2.1, §2.2)

[ADR 0001 section 2.1.2](../adr/0001-seed-and-identity-derivation.md#212-the-seed-canonical-form-and-typed-input)

#### 3.13.2 Derivation and known answers (ADR 0001 §2.3, §2.4)

[ADR 0001 section 2.1.2](../adr/0001-seed-and-identity-derivation.md#212-the-seed-canonical-form-and-typed-input), [ADR 0001 section 2.4.1](../adr/0001-seed-and-identity-derivation.md#241-derivation-and-known-answers)

#### 3.13.3 The seed in `crates/crypto`: API, display, confirmation, sealed seed (ADR 0001 §2.5)

[ADR 0001 section 2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed)

#### 3.13.4 Generation and parsing of the seed (ADR 0001 §2.6)

[ADR 0001 section 2.6.1](../adr/0001-seed-and-identity-derivation.md#261-generation-and-parsing-of-the-seed)

#### 3.13.5 Rules on secret types and libsignal types (ADR 0001 §2.7)

[ADR 0001 section 2.7.1](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types)

#### 3.13.6 The libsignal pin and what a bump re-reads (ADR 0001 §2.8, tag [A6])

[ADR 0001 section 2.8.1](../adr/0001-seed-and-identity-derivation.md#281-the-libsignal-pin-and-what-a-bump-re-reads)

#### 3.13.7 `AccountId` [A1] and canonical identity keys [A2] (ADR 0001 §2.9)

[ADR 0001 section 2.9.1](../adr/0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2)

#### 3.13.8 Short device fingerprint [A28] (ADR 0001 §2.10)

[ADR 0001 section 2.10.1](../adr/0001-seed-and-identity-derivation.md#2101-short-device-fingerprint-a28)

#### 3.13.9 Account safety number [A31] (ADR 0001 §2.11)

[ADR 0001 section 2.11.1](../adr/0001-seed-and-identity-derivation.md#2111-account-safety-number-a31)

#### 3.13.10 Registry of every `pigeon.` string (ADR 0001 §2.3, tag [A4])

[ADR 0001 section 2.3.1](../adr/0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4)

### 3.14 Communities: the OpenMLS provider, storage and credential binding (ADR 0006)

Not built yet.

#### 3.14.1 Provider, ciphersuite, versions

Not built yet.

#### 3.14.2 Storage

Not built yet.

#### 3.14.3 Credential binding to the libsignal identity (custom construction)

Not built yet.

#### 3.14.4 Wording of the audit claim

Not built yet.

#### 3.14.5 Conditions (each one has an owner)

Not built yet.

### 3.15 Keystore second factor: kinds, port, locator file and T1 store (ADR 0008)

[ADR 0008 section 2.1](../adr/0008-keystore-second-factor.md#21-the-factor-contract)

#### 3.15.1 The factor contract

[ADR 0008 section 2.1](../adr/0008-keystore-second-factor.md#21-the-factor-contract)

#### 3.15.2 Mechanisms: macOS, Windows and Linux

Reasons: [ADR 0008 section 2.4](../adr/0008-keystore-second-factor.md#24-windows-and-linux-designs-each-is-validated-on-its-own). Not built yet.

#### 3.15.3 Kinds, constructions and labels (one construction per kind)

[ADR 0008 section 2.8](../adr/0008-keystore-second-factor.md#28-kinds-constructions-and-labels-one-construction-per-kind). The other part: Not built yet.

#### 3.15.4 Unlock modes, header and AAD, no silent downgrade

[ADR 0008 section 2.9](../adr/0008-keystore-second-factor.md#29-unlock-modes-header-and-aad-no-silent-downgrade). The other part: Not built yet.

#### 3.15.5 The factor port

[ADR 0008 section 2.7](../adr/0008-keystore-second-factor.md#27-the-factor-port). The other part: Not built yet.

#### 3.15.6 Crates (versions of the crates.io API on 2026-10-22; each row says whether it was compiled)

[ADR 0008 section 2.6](../adr/0008-keystore-second-factor.md#26-crates). The other part: Not built yet.

#### 3.15.7 The locator file and the attempt list

[ADR 0008 section 2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)

#### 3.15.8 T1 stores: build bans and tests

[ADR 0008 section 2.13](../adr/0008-keystore-second-factor.md#213-t1-stores-build-bans-and-tests). The other part: Not built yet.

### 3.16 Randomness: the generator, the hedged derivation, the inventory and generator failure (ADR 0013)

[ADR 0013 section 3](../adr/0013-randomness.md#3-decision)

#### 3.16.1 One source: the operating system's generator, drawn per value (decision D2)

[ADR 0013 section 3.1](../adr/0013-randomness.md#31-one-source-the-operating-systems-generator-drawn-per-value-decision-d2)

#### 3.16.2 The hedged derivation (decision D3)

[ADR 0013 section 3.2](../adr/0013-randomness.md#32-the-hedged-derivation-decision-d3)

#### 3.16.3 Inventory: every random value with a security role

[ADR 0013 section 3.3](../adr/0013-randomness.md#33-inventory-every-random-value-with-a-security-role)

#### 3.16.4 Where hedging is impossible, and what covers it (decision D4)

[ADR 0013 section 3.4](../adr/0013-randomness.md#34-where-hedging-is-impossible-and-what-covers-it-decision-d4)

#### 3.16.5 Randomness drawn inside libraries

[ADR 0013 section 3.5](../adr/0013-randomness.md#35-randomness-drawn-inside-libraries)

#### 3.16.6 Generator failure aborts the process (decision D5)

[ADR 0013 section 3.6](../adr/0013-randomness.md#36-generator-failure-aborts-the-process-decision-d5)

#### 3.16.7 Start-up health check (decision D6)

[ADR 0013 section 3.7](../adr/0013-randomness.md#37-start-up-health-check-decision-d6)

#### 3.16.8 Rules for code

[ADR 0013 section 3.8](../adr/0013-randomness.md#38-rules-for-code-summary)

### 3.17 Image codec: the rules, the decoders, the webview rule and the crate (ADR 0017)

No design text here.

#### 3.17.1 Rules (cited by number from other documents)

[ADR 0017 section 2.1](../adr/0017-image-codec.md#21-rules-cited-by-number-from-other-documents)

#### 3.17.2 Decoders

[ADR 0017 section 2.2](../adr/0017-image-codec.md#22-decoders)

#### 3.17.3 The encoder

No design text here.

#### 3.17.4 Received images (policy 1)

[ADR 0017 section 2.4](../adr/0017-image-codec.md#24-received-images-policy-1)

#### 3.17.5 Source images (policy 2, sender only)

Not built yet.

#### 3.17.6 The webview only receives PNG generated by our code (IC7)

Not built yet.

#### 3.17.7 Accepted input formats

[ADR 0017 section 2.7](../adr/0017-image-codec.md#27-accepted-input-formats-in-one-line). The other part: Not built yet.

#### 3.17.8 The crate `pigeon-image` (`crates/image`)

[ADR 0017 section 2.8](../adr/0017-image-codec.md#28-where-the-code-lives-a-new-leaf-crate-pigeon-image-cratesimage)

#### 3.17.9 Room for stickers and attachments

Not built yet.

## 4. Nodes, networks and storage

No design text here.

### 4.1 The node

[node guide, The data directory](../guide/node.md#the-data-directory), [ADR 0021 section 2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)

### 4.2 Networks

[ADR 0003 section 4](../adr/0003-private-network-transport.md#4-consequences), [ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md), [node guide, Private networks](../guide/node.md#private-networks). The other part: Not built yet.

#### 4.2.1 Transports of a network

[ADR 0003 section 3.1](../adr/0003-private-network-transport.md#31-transport-matrix). QUIC on a private network: Not built yet.

#### 4.2.2 Ports

[ADR 0003 section 3.2](../adr/0003-private-network-transport.md#32-ports)

#### 4.2.3 The membership gate (custom construction, security review)

[ADR 0003 section 4](../adr/0003-private-network-transport.md#4-consequences), "Deny half of the membership gate". The certificate half: Not built yet.

#### 4.2.4 Denial of service on QUIC

[ADR 0003 section 3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic). The other part: Not built yet.

#### 4.2.5 Dialing, fallback and stale governance

Not built yet.

#### 4.2.6 Data plane in private networks

Not built yet.

#### 4.2.7 The QUIC policy switch and its default

[ADR 0003 section 3.6](../adr/0003-private-network-transport.md#36-per-network-policy-switch-and-its-default). The other part: Not built yet.

#### 4.2.8 Browser transport and the client endpoint

Not built yet.

### 4.3 Transport

[ADR 0003, Consequences (the built listeners)](../adr/0003-private-network-transport.md#4-consequences), [ADR 0009 section 2.7](../adr/0009-data-plane.md#27-the-control-plane-message-cap-and-the-mailbox-blob-exception-built). The other part: Not built yet.

### 4.3.1 Bootstrap without centralization

Not built yet.

### 4.3.2 Data plane: block-protocol configuration, conditions of the S7 verdict and the E1 values (ADR 0009)

[ADR 0009 section 2.7, mailbox blobs](../adr/0009-data-plane.md#27-the-control-plane-message-cap-and-the-mailbox-blob-exception-built). The conditions of the S7 verdict: [ADR 0009 section 2.5](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict). Not built yet.

### 4.3.3 Rendezvous: the public provider record and the sealed IPNS record of a private network (ADR 0010)

Not built yet.

#### 4.3.3.1 Envelope fields: `capabilities` and the client-facing address

Not built yet.

#### 4.3.3.2 Public network: provider record

Not built yet.

#### 4.3.3.3 Key schedule, epochs and names (R3, R5, R6)

Not built yet.

#### 4.3.3.4 Seal (R1)

Not built yet.

#### 4.3.3.5 The signed envelope: signer, domain, binding and fields (R4)

Not built yet.

#### 4.3.3.6 Publishing (R2; O1)

Not built yet.

#### 4.3.3.7 Reading: order of checks and the typed error (R4)

Not built yet.

#### 4.3.3.8 Network key rotation: old names retired (R7)

Not built yet.

#### 4.3.3.9 Who publishes and reads, from which identity (O2), and detection of frozen slots (O3)

Not built yet.

#### 4.3.3.10 Costs

Not built yet.

#### 4.3.3.11 Tests and vectors

Not built yet.

#### 4.3.3.12 Interface and settings for `crates/net`

Not built yet.

### 4.4 Swarms

Not built yet.

### 4.5 Mailboxes and quotas

[ADR 0021 section 2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), [node guide](../guide/node.md), [threat model section 2.9](../security/threat-model.md#29-denial-of-service-against-a-node-open-residuals), [ADR 0014 section 2](../adr/0014-identity-record-transport.md#2-decision). The other part: Not built yet.

#### 4.5.1 Keys and identifiers

[ADR 0021 section 2.1.1](../adr/0021-mailbox-write-permission.md#211-keys-and-identifiers-values-and-rules)

#### 4.5.2 Who holds, sees or can decrypt each value; secret types and sealed storage

[ADR 0021 section 2.2.1](../adr/0021-mailbox-write-permission.md#221-who-holds-sees-or-can-decrypt-each-value-secret-types-and-sealed-storage-values-and-rules)

#### 4.5.3 Registration

[ADR 0021 section 2.3.1](../adr/0021-mailbox-write-permission.md#231-registration-values-and-rules)

#### 4.5.4 Reading; the purpose of every challenge

[ADR 0021 section 2.4.1](../adr/0021-mailbox-write-permission.md#241-reading-the-purpose-of-every-challenge-values-and-rules)

#### 4.5.5 The write permission: holders, grants, accepting a grant, the store rules

[ADR 0021 section 2.5.1](../adr/0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules).
Where a held grant is written (a `Put` only to the node the grant names; the fan-out of a linked
device, the rotation and the intro answer use the intro queue):
[ADR 0021 section 2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules)

#### 4.5.6 What the node checks on every `Put`; replica treatment

[ADR 0021 section 2.5.2](../adr/0021-mailbox-write-permission.md#252-what-the-node-checks-on-every-put-replica-treatment-values-and-rules)

#### 4.5.7 Revocation of the permission: blocking, own-device revoke, the rotation

[ADR 0021 section 2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules). The other part: Not built yet.

#### 4.5.8 A stranger's first message: the intro queue

[ADR 0021 section 2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules)

#### 4.5.9 Replay window, confirm floor and confirmed set

[ADR 0021 section 2.8.1](../adr/0021-mailbox-write-permission.md#281-replay-window-confirm-floor-and-confirmed-set-values-and-rules)

#### 4.5.10 Randomness and the strings of the registry

[ADR 0021 section 2.9.1](../adr/0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules), [ADR 0013 section 3.3](../adr/0013-randomness.md#33-inventory-every-random-value-with-a-security-role), [ADR 0001 section 2.3.1](../adr/0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4)

#### 4.5.11 Wire

[ADR 0021 section 2.12.1](../adr/0021-mailbox-write-permission.md#2121-wire-values-and-rules)

#### 4.5.12 Connections: the two-connection rule

[ADR 0021 section 2.13.1](../adr/0021-mailbox-write-permission.md#2131-connections-the-two-connection-rule-values-and-rules)

#### 4.5.13 Caps on the node: the byte cap of a mailbox, the commit time

[ADR 0021 section 2.14.1](../adr/0021-mailbox-write-permission.md#2141-caps-on-the-node-the-byte-cap-of-a-mailbox-the-commit-time-values-and-rules), [threat model section 2.9](../security/threat-model.md#29-denial-of-service-against-a-node-open-residuals)

### 4.6 Administration

Not built yet.

#### 4.6.1 Governance log: principle and terms

Not built yet.

#### 4.6.2 Signed messages

Not built yet.

#### 4.6.3 Validity

Not built yet.

#### 4.6.4 Fork choice

Not built yet.

#### 4.6.5 Finality

Not built yet.

#### 4.6.6 Administrator seals in governance

Not built yet.

#### 4.6.7 Admissions

Not built yet.

#### 4.6.8 Zero administrators and the bounds a node holds

Not built yet.

#### 4.6.9 Witnessed finality: terms, assumption and properties

Not built yet.

#### 4.6.10 The witness key, witness status and the counted set

Not built yet.

#### 4.6.11 The witness vote and the head message

Not built yet.

#### 4.6.12 Justification and finality

Not built yet.

#### 4.6.13 What an honest witness does

Not built yet.

#### 4.6.14 The provisional head, seals and S5

Not built yet.

#### 4.6.15 Gate, joins and keys on a reorganisation; administrators' votes above the last final entry

Not built yet.

#### 4.6.16 Pruning, bounds and verification cost

Not built yet.

#### 4.6.17 What clients and screens show

Not built yet.

#### 4.6.18 Reclaiming a node and replacing an administrator

Not built yet.

### 4.7 Identity propagation between networks

[ADR 0027 section 8](../adr/0027-own-device-list-change-notice.md#8-open-points). The other part: Not built yet.

### 4.8 What each actor can learn

[threat model section 2](../security/threat-model.md#2-attacker-classes)

### 4.9 The directory protocol `/pigeon/directory/0` (ADR 0014)

[ADR 0014 section 2](../adr/0014-identity-record-transport.md#2-decision)

#### 4.9.1 One protocol, `/pigeon/directory/0`

[ADR 0014 section 2.1](../adr/0014-identity-record-transport.md#21-one-new-protocol-pigeondirectory0)

#### 4.9.2 Messages

[ADR 0014 section 2.2](../adr/0014-identity-record-transport.md#22-messages)

#### 4.9.3 Swarm keys

[ADR 0014 section 2.3](../adr/0014-identity-record-transport.md#23-swarm-keys). Not built yet.

#### 4.9.4 Who may write

[ADR 0014 section 2.4](../adr/0014-identity-record-transport.md#24-who-may-write)

#### 4.9.5 Order of checks

[ADR 0014 section 2.5](../adr/0014-identity-record-transport.md#25-order-of-checks)

#### 4.9.6 The device bundle and the one-time prekeys

[ADR 0014 section 2.6](../adr/0014-identity-record-transport.md#26-the-device-bundle-and-the-one-time-prekeys)

#### 4.9.7 One-time prekey rate limit

[ADR 0014 section 2.7](../adr/0014-identity-record-transport.md#27-one-time-prekey-rate-limit), [node guide](../guide/node.md)

#### 4.9.8 Size caps

[ADR 0014 section 2.8](../adr/0014-identity-record-transport.md#28-size-caps)

#### 4.9.9 Replay and rollback: version floors

[ADR 0014 section 2.9](../adr/0014-identity-record-transport.md#29-replay-and-rollback-version-floors)

#### 4.9.10 What a node stores, and for how long

[ADR 0014 section 2.10](../adr/0014-identity-record-transport.md#210-what-a-node-stores-and-for-how-long)

#### 4.9.11 What a node learns from fetches (privacy)

[ADR 0014 section 2.11](../adr/0014-identity-record-transport.md#211-what-a-node-learns-from-fetches-privacy)

#### 4.9.12 Strings registered for this protocol

[ADR 0014 section 2.12](../adr/0014-identity-record-transport.md#212-strings), [ADR 0001 section 2.3.1](../adr/0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4)

## 5. SDK, binding and CLI

[ADR 0004 section 13.4](../adr/0004-crate-graph.md#134-the-sdk-and-cli-crates). The other part: Not built yet.

## 6. UI

No design text here.

### 6.1 Principles

Not built yet.

### 6.2 Structure

Not built yet.

### 6.3 v1 screens

Not built yet.

### 6.4 States and errors

Not built yet.

## 7. Quality

No design text here.

### 7.1 Test types

[docs/dev.md, Testing](../dev.md#testing). The other part: Not built yet.

#### 7.1.1 Client e2e tooling (ADR 0007)

Not built yet.

### 7.2 v1 flows (each with its e2e test in `e2e/flows.yaml`)

[e2e/README.md, v1 flows](../../e2e/README.md#v1-flows-each-with-its-e2e-test-in-e2eflowsyaml)

### 7.3 Security tests (inside e2e)

[threat model section 2.15](../security/threat-model.md#215-tests-of-the-claims-canaries-and-attacks-that-must-fail)

### 7.4 CI (`just ci`; later GitHub Actions will run this same command)

No design text here.

## 8. Phases

Not built yet.

## 9. Risks and points to verify

[threat model section 3.1](../security/threat-model.md#31-risks-and-points-to-verify)
