// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-libp2p-client` that need no daemon, no nested
//! cargo and no process-wide premise, as one test binary named `it`.
//!
//! Every subject is a module here, so its tests are selected by
//! `test(/^recovery::/)` in `.config/nextest.toml`.
//!
//! This binary is valid only under `cargo nextest`, which runs every test in its
//! own process: the product keeps the raise-once Argon2id gate
//! (`PROCESS_UPGRADE_GATE`, `profile/environment.rs` of `pigeon-sdk`) per process,
//! and a plain `cargo test` would spend it in the first of the modules.
//!
//! These stay binaries of their own, for the reason given: `permits_ui`
//! (compile-fail runs in a nested build), `client_key_bans` (clippy runs in a
//! nested build), `os_keychain_profile_daemon` (Secret
//! Service stage, selected by `binary()`), and `node_wire` and `f06_link_device`
//! (named in the always-on union of the card-tier recipes, `card_always_on` in the
//! `justfile`).

// The helpers are shared with the binaries that stay separate (`node_wire`,
// `f06_link_device`, `os_keychain_profile_daemon`), so they keep their place.
#[path = "../support/mod.rs"]
mod support;
// The relay in front of a node, shared with the binary `f07_revoke_device`.
#[path = "../f07_revoke_device/relay.rs"]
mod relay;

mod account_at_node;
mod client_presence;
mod client_redial;
mod client_transport_limits;
mod connections_per_node;
mod f29_add_contact_by_handle;
mod f30_rename_handle;
mod f31_publish_handle_states;
mod first_resend;
mod handle;
mod intro_answer;
mod kdf_cost_contract;
mod linked_correspondents;
mod linking_existing_device;
mod linking_from_profile;
mod linking_invitation;
mod linking_new_device;
mod linking_provisioning;
mod linking_support;
mod node_join_states;
mod node_probe_states;
mod own_node_move;
mod prekey_rotation;
mod private_network;
mod probe_node;
mod protocol_floor;
mod publish_order;
mod raw_peer;
mod recovery;
mod revocation;
mod revoked_device_at_the_node;
mod rotation_run;
mod send;
mod sibling_rotation;
mod third_party_dial;
mod transport_group;
mod typed_node;
mod username_node_policy;
