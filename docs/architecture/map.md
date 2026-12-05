<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Map: from a topic or a flow to the rule, the explanation and the code

Find your topic or flow, then open the three places of its row. This page holds links only; the values live in the
[decision records](../adr/), which the [design index](v1-design.md) links heading by heading, and
[how it works](how-it-works.md) says what the code does today.

- **Design**: the heading of the rule in the [design index](v1-design.md); the line under it links the decision record or guide that holds the rule with its values (normative there).
- **How it works**: the explanation, checked against the code. Where the two disagree, the code wins.
- **Code**: the crate and module path that hold it, relative to the repository root. A module is a `.rs` file or a folder.
- **not built**: the flow has no code yet ([section 8](how-it-works.md#8-what-is-not-built-yet)); its test is `pending` in `e2e/flows.yaml`.
- Decisions and their reasons: [`docs/adr/`](../adr/).

## Topics

| Topic (how it works) | Design | How it works | Code |
|---|---|---|---|
| The eight journeys | [§7.2](v1-design.md#72-v1-flows-each-with-its-e2e-test-in-e2eflowsyaml) | [what happens when you use it](how-it-works.md#what-happens-when-you-use-it) | `crates/cli/src/commands/identity`, `crates/cli/src/commands/messaging`, `crates/cli/src/commands/contacts`, `crates/cli/src/commands/linking`, `crates/cli/src/commands/revoke_device` |
| 1 The parts, crate rules | [§2.1](v1-design.md#21-structure), [§2.2.1](v1-design.md#221-crate-graph-the-values-and-rules-of-adr-0004) | [1](how-it-works.md#1-the-parts-and-how-they-fit) | `crates/platform/src/target_gate`, `crates/platform/src/hardening`, `crates/net/src/mailbox_v1`, `crates/proto/src/mailbox_v1`, `tools/guards/metadata_check.py` |
| 1 The owned handle, key types | [ADR 0028 §2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread), [ADR 0028 §2.5](../adr/0028-where-rules-and-ports-live.md#25-profile-gets-capability-handles-design-a-pilot-then-the-waves) | [1](how-it-works.md#1-the-parts-and-how-they-fit) | `crates/sdk/src/handle`, `crates/sdk/src/profile/capability/vault`, `crates/sdk/src/profile/capability/device_signer` |
| 2.1 PQXDH, ML-KEM prekey | [§3.12.5](v1-design.md#3125-stages-and-one-to-one-chats-stage-q0) | [2.1](how-it-works.md#21-pqxdh-the-ml-kem-1024-prekey) | `crates/crypto/src/keys/kem`, `crates/proto/src/directory` |
| 2.2 Triple Ratchet, floor | [§3.12.3](v1-design.md#3123-negotiation-window-and-downgrade-protection-by-class) | [2.2](how-it-works.md#22-the-triple-ratchet-with-spqr) | `crates/crypto/src/session/floor` |
| 2.3 ML-DSA identity key | [§3.12.6](v1-design.md#3126-dual-signatures-stage-q2) | [2.3](how-it-works.md#23-the-ml-dsa-87-identity-key) | `crates/crypto/src/identity_pq`, `crates/crypto/src/dual_signature` |
| 2.4 Cost on the wire | [§3.11.1](v1-design.md#3111-the-records-in-the-first-message-frame-sizes-bucket), [§3.11.2](v1-design.md#3112-plain-ratchet-padding-padding-version-2) | [2.4](how-it-works.md#24-what-it-costs-on-the-wire) | `crates/core/src/padding`, `crates/crypto/src/session` |
| 2.5 PQ roadmap | [§3.12.5](v1-design.md#3125-stages-and-one-to-one-chats-stage-q0), [§8](v1-design.md#8-phases) | [2.5](how-it-works.md#25-the-roadmap) | none (plan) |
| 3.1 Keys that exist | [§3.1](v1-design.md#31-identity), [§3.13.2](v1-design.md#3132-derivation-and-known-answers-adr-0001-23-24) | [3.1](how-it-works.md#31-the-keys-that-exist) | `crates/crypto/src/derive`, `crates/crypto/src/account` |
| 3.2 Seed and account keys | [§3.13.1](v1-design.md#3131-the-seed-canonical-form-and-typed-input-adr-0001-21-22), [§3.13.7](v1-design.md#3137-accountid-a1-and-canonical-identity-keys-a2-adr-0001-29), [§3.5](v1-design.md#35-recovery) | [3.2](how-it-works.md#32-the-seed-and-the-account-keys) | `crates/crypto/src/seed`, `crates/crypto/src/creation`, `crates/crypto/src/identity`, `crates/core/src/account` |
| 3.3 Device keys | [§3.2](v1-design.md#32-devices), [§3.13.8](v1-design.md#3138-short-device-fingerprint-a28-adr-0001-210), [§3.10.5](v1-design.md#3105-the-device-address) | [3.3](how-it-works.md#33-device-keys) | `crates/crypto/src/device_auth`, `crates/crypto/src/prekeys`, `crates/store/src/prekey_ids`, `crates/core/src/device_id`, `crates/core/src/registration` |
| 3.4 Randomness | [§3.16](v1-design.md#316-randomness-the-generator-the-hedged-derivation-the-inventory-and-generator-failure-adr-0013) | [3.4](how-it-works.md#34-randomness) | `crates/crypto/src/random` |
| 3.5 Password and root key | [§3.3](v1-design.md#33-local-key-protection), [§3.15](v1-design.md#315-keystore-second-factor-kinds-port-locator-file-and-t1-store-adr-0008) | [3.5](how-it-works.md#35-the-password-and-the-root-key) | `crates/crypto/src/password`, `crates/crypto/src/kdf`, `crates/crypto/src/local_protection`, `crates/platform/src/keystore` |
| 3.6 On disk (storage) | [§3.3.10](v1-design.md#3310-the-sqlcipher-database-settings), [§3.4](v1-design.md#34-invariants-on-secrets), [§3.15.7](v1-design.md#3157-the-locator-file-and-the-attempt-list) | [3.6](how-it-works.md#36-what-is-on-disk-and-how-it-is-protected) | `crates/store/src/database`, `crates/store/src/key_files`, `crates/platform/src/key_files`, `crates/crypto/src/secret` |
| 4.1 The three identity records | [§3.10.1](v1-design.md#3101-signed-bytes-wire-form-and-the-receiver-order), [§3.10.3](v1-design.md#3103-fields-and-caps) | [4.1](how-it-works.md#41-the-three-identity-records) | `crates/proto/src/identity_records`, `crates/crypto/src/identity_records` |
| 4.2 Canonical encoding | [§3.10.1](v1-design.md#3101-signed-bytes-wire-form-and-the-receiver-order), [§3.13.7](v1-design.md#3137-accountid-a1-and-canonical-identity-keys-a2-adr-0001-29) | [4.2](how-it-works.md#42-the-canonical-encoding-rule) | `crates/proto/src/one_body`, `crates/proto/src/identity_records/codec` |
| 4.3 Verifying a record | [§3.10.2](v1-design.md#3102-which-keys-verify-the-identity-conflict-the-version-rule), [§3.10.4](v1-design.md#3104-devicelist-keys-ids-and-the-merge), [§4.9.5](v1-design.md#495-order-of-checks) | [4.3](how-it-works.md#43-how-a-client-and-a-node-verify-a-record) | `crates/crypto/src/identity_records`, `crates/node/src/records`, `crates/sdk/src/contacts`, `crates/core/src/held_record` |
| 4.4 What a device signs | [§3.9](v1-design.md#39-signing-domains-of-the-identity-key), [§4.9.6](v1-design.md#496-the-device-bundle-and-the-one-time-prekeys), [§3.10.7](v1-design.md#3107-the-device-bundle-is-not-signed-by-the-identity-key) | [4.4](how-it-works.md#44-what-a-device-signs) | `crates/proto/src/signing_domains`, `crates/proto/src/directory`, `crates/crypto/src/device_bundle` |
| 5.1 Messages today | [§4.5](v1-design.md#45-mailboxes-and-quotas), [§3.11](v1-design.md#311-the-first-message-and-the-bound-reply-session) | [5.1](how-it-works.md#51-what-works-today-in-one-paragraph) | `crates/cli/src/commands/messaging`, `crates/sdk/src/messenger`, `crates/core/src/outbound`, `crates/core/src/inbox` |
| 5.2 Mailboxes, write permission | [§4.5.1](v1-design.md#451-keys-and-identifiers), [§4.5.3](v1-design.md#453-registration), [§4.5.5](v1-design.md#455-the-write-permission-holders-grants-accepting-a-grant-the-store-rules) | [5.2](how-it-works.md#52-mailboxes-and-the-write-permission) | `crates/crypto/src/mailbox_key`, `crates/crypto/src/write_grant`, `crates/core/src/grants`, `crates/node/src/registry`, `crates/node/src/registration` |
| 5.3 Setting up a session | [§3.11.3](v1-design.md#3113-decrypt-then-bind), [§3.11.4](v1-design.md#3114-the-bound-reply-session-cb1) | [5.3](how-it-works.md#53-setting-up-a-session) | `crates/sdk/src/peer`, `crates/crypto/src/session`, `crates/core/src/frame` |
| 5.4 Intro queues | [§4.5.8](v1-design.md#458-a-strangers-first-message-the-intro-queue) | [5.4](how-it-works.md#54-intro-queues-first-contact) | `crates/crypto/src/intro_queue_key`, `crates/node/src/intro` |
| 5.5 What a node sees | [§4.8](v1-design.md#48-what-each-actor-can-learn), [§4.5.2](v1-design.md#452-who-holds-sees-or-can-decrypt-each-value-secret-types-and-sealed-storage) | [5.5](how-it-works.md#55-what-a-node-sees-and-what-it-cannot-see) | `crates/core/src/envelope`, `crates/node/src/store` |
| 5.6 Verifying a contact | [§3.13.9](v1-design.md#3139-account-safety-number-a31-adr-0001-211) | [5.6](how-it-works.md#56-verifying-a-contact) | `crates/crypto/src/safety_number`, `crates/sdk/src/contacts`, `crates/cli/src/commands/contacts` |
| 6.1 Node transport | [§4.3](v1-design.md#43-transport), [§4.5.11](v1-design.md#4511-wire), [§4.5.12](v1-design.md#4512-connections-the-two-connection-rule) | [6.1](how-it-works.md#61-transport) | `crates/node/src/node`, `crates/libp2p-client/src/transport` |
| 6.2 Node start | [§4.1](v1-design.md#41-the-node) | [6.2](how-it-works.md#62-how-a-node-starts) | `crates/node/src/startup`, `crates/node/src/config`, `crates/node/src/main.rs` |
| 6.3 Node limits | [§4.5.6](v1-design.md#456-what-the-node-checks-on-every-put-replica-treatment), [§4.5.13](v1-design.md#4513-caps-on-the-node-the-byte-cap-of-a-mailbox-the-commit-time), [§4.9.7](v1-design.md#497-one-time-prekey-rate-limit), [§4.9.8](v1-design.md#498-size-caps) | [6.3](how-it-works.md#63-the-limits-a-node-enforces) | `crates/node/src/config`, `crates/node/src/connection_gate`, `crates/node/src/request_limiter`, `crates/node/src/challenge`, `crates/crypto/src/signature_gate` |
| 6.4 What a node stores (storage) | [§4.1](v1-design.md#41-the-node), [§4.9.10](v1-design.md#4910-what-a-node-stores-and-for-how-long) | [6.4](how-it-works.md#64-what-a-node-stores) | `crates/node/src/store`, `crates/node/src/storage_policy`, `crates/node/src/records` |
| 6.5 Usernames | [§3.6.4](v1-design.md#364-binding-to-the-accountid-and-publication-per-network), [§3.6.5](v1-design.md#365-rename-release-and-expiry), [ADR 0030](../adr/0030-usernames.md) | [6.5](how-it-works.md#65-usernames) | `crates/node/src/records/handle_entry`, `crates/core/src/handle_publication`, `crates/sdk/src/profile/username`, `crates/sdk/src/handle/username_calls.rs`, `crates/store/src/own_handles.rs` |
| 7.1 Linking a device | [§3.8](v1-design.md#38-device-linking-bundle-wire-provisioning) | [7.1](how-it-works.md#71-linking-a-new-device) | `crates/sdk/src/linking`, `crates/sdk/src/linking_code`, `crates/new-device/src/machine`, `crates/crypto/src/identity_records/linking_bundle` |
| 7.2 Recovery from the seed | [§3.5](v1-design.md#35-recovery) | [7.2](how-it-works.md#72-recovering-from-the-seed) | `crates/sdk/src/recovery`, `crates/core/src/recovery`, `crates/core/src/own_list` |
| 7.3 Own-device notices | [§3.10.8](v1-design.md#3108-own-device-notice-observed-set-notices-and-bounds) | [7.3](how-it-works.md#73-own-device-notices) | `crates/crypto/src/identity_records/device_list`, `crates/store/src/own_device_notices`, `crates/cli/src/notices` |
| 7.4 Revoking a device | [§4.5.7](v1-design.md#457-revocation-of-the-permission-blocking-own-device-revoke-the-rotation), [§3.2](v1-design.md#32-devices) | [7.4](how-it-works.md#74-revoking-a-device) | `crates/sdk/src/revocation`, `crates/core/src/rotation`, `crates/core/src/registration` |
| 8 Not built yet | [§8](v1-design.md#8-phases) | [8](how-it-works.md#8-what-is-not-built-yet) | none |
| Where the decision records differ from the code | none | [where the decision records differ from the code](how-it-works.md#where-the-decision-records-differ-from-the-code) | none |

## Flows F01-F28

The flow list is [§7.2 of the design index](v1-design.md#72-v1-flows-each-with-its-e2e-test-in-e2eflowsyaml), which links the table in [e2e/README.md](../../e2e/README.md). F08 is split into F08a and F08b.

| Flow | Design | How it works | Code and test |
|---|---|---|---|
| F01 | [§3.1](v1-design.md#31-identity), [§3.10](v1-design.md#310-identity-records-signed-bytes-wire-form-device-list-rules-device-address), [§4.9.4](v1-design.md#494-who-may-write) | [create an account](how-it-works.md#create-an-account), [4.1](how-it-works.md#41-the-three-identity-records) | `crates/cli/src/commands/identity`, `crates/sdk/src/identity`, `crates/core/src/registration`, `e2e/flows/f01_create_identity` |
| F02 | [§4.2](v1-design.md#42-networks), [§4.7](v1-design.md#47-identity-propagation-between-networks) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F03 | [§4.4](v1-design.md#44-swarms) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F04 | [§3.3.4](v1-design.md#334-the-derivation-sequence), [§3.15.4](v1-design.md#3154-unlock-modes-header-and-aad-no-silent-downgrade) | [unlock the app](how-it-works.md#unlock-the-app), [3.5](how-it-works.md#35-the-password-and-the-root-key) | `crates/sdk/src/profile`, `crates/crypto/src/local_protection`, `e2e/flows/f04_unlock_with_factor` |
| F05 | [§3.3.7](v1-design.md#337-salt-fresh-values-password-change-the-wrap) | [change the password](how-it-works.md#change-the-password), [3.5](how-it-works.md#35-the-password-and-the-root-key) | `crates/sdk/src/profile`, `crates/crypto/src/local_protection`, `e2e/flows/f05_change_password` |
| F06 | [§3.8](v1-design.md#38-device-linking-bundle-wire-provisioning) | [add a device](how-it-works.md#add-a-device), [7.1](how-it-works.md#71-linking-a-new-device) | `crates/sdk/src/linking`, `crates/new-device/src/machine`, `crates/core/src/own_list`, `e2e/flows/f06_link_device` |
| F07 | [§4.5.7](v1-design.md#457-revocation-of-the-permission-blocking-own-device-revoke-the-rotation), [§7.2](v1-design.md#72-v1-flows-each-with-its-e2e-test-in-e2eflowsyaml) | [revoke a device](how-it-works.md#revoke-a-device), [7.4](how-it-works.md#74-revoking-a-device) | `crates/sdk/src/revocation`, `crates/core/src/rotation`, `crates/core/src/registration`, `e2e/flows/f07_revoke_device` |
| F08a | [§3.5](v1-design.md#35-recovery), [§3.8.9](v1-design.md#389-step-3-the-reply-and-step-4) | [recover from the seed](how-it-works.md#recover-from-the-seed), [7.2](how-it-works.md#72-recovering-from-the-seed) | `crates/sdk/src/recovery`, `crates/core/src/recovery`, `crates/core/src/own_list`, `e2e/flows/f08a_recover_identity` |
| F08b | [§3.5](v1-design.md#35-recovery) | [8](how-it-works.md#8-what-is-not-built-yet) | not built (`crates/crypto/src/history` only seals and opens) |
| F09 | [§3.13.9](v1-design.md#3139-account-safety-number-a31-adr-0001-211) | [verify a contact](how-it-works.md#verify-a-contact), [5.6](how-it-works.md#56-verifying-a-contact) | `crates/crypto/src/safety_number`, `crates/sdk/src/contacts`, `e2e/flows/f09_verify_fingerprint` |
| F10 | [§4.6.18](v1-design.md#4618-reclaiming-a-node-and-replacing-an-administrator) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F11 | [§6.2](v1-design.md#62-structure) | [6.2](how-it-works.md#62-how-a-node-starts), [8](how-it-works.md#8-what-is-not-built-yet) | UI not built; the file side is `crates/node/src/config` |
| F12 | [§4.2](v1-design.md#42-networks) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F13 | [§4.2](v1-design.md#42-networks), [§4.6.1](v1-design.md#461-governance-log-principle-and-terms) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F14 | [§4.6.7](v1-design.md#467-admissions) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F15 | [§4.6.1](v1-design.md#461-governance-log-principle-and-terms), [§4.6.3](v1-design.md#463-validity) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F16 | [§4.2.3](v1-design.md#423-the-membership-gate-custom-construction-security-lead-review), [§4.3.3.8](v1-design.md#4338-network-key-rotation-old-names-retired-r7), [§4.6.15](v1-design.md#4615-gate-joins-and-keys-on-a-reorganisation-administrators-votes-above-the-last-final-entry) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F17 | [§4.2](v1-design.md#42-networks) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F18 | [§4.2](v1-design.md#42-networks) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F19 | [§4.7](v1-design.md#47-identity-propagation-between-networks) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F20 | [§4.7](v1-design.md#47-identity-propagation-between-networks) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F21 | [§4.4](v1-design.md#44-swarms), [§4.5.13](v1-design.md#4513-caps-on-the-node-the-byte-cap-of-a-mailbox-the-commit-time) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F22 | [§4.4](v1-design.md#44-swarms) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F23 | [§5](v1-design.md#5-sdk-binding-and-cli) | [8](how-it-works.md#8-what-is-not-built-yet) | not built (`crates/sdk-node` is a stub) |
| F24 | [§2.2.2](v1-design.md#222-web-client-the-gates-and-the-wasm-settings-of-adr-0005), [§6.3](v1-design.md#63-v1-screens) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F25 | [§4.3.2](v1-design.md#432-data-plane-block-protocol-configuration-conditions-of-the-s7-verdict-and-the-e1-values-adr-0009) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F26 | [§4.3.1](v1-design.md#431-bootstrap-without-centralization) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F27 | [§4.3.3](v1-design.md#433-rendezvous-the-public-provider-record-and-the-sealed-ipns-record-of-a-private-network-adr-0010) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
| F28 | [§4.4](v1-design.md#44-swarms) | [8](how-it-works.md#8-what-is-not-built-yet) | not built |
