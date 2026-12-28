// SPDX-License-Identifier: AGPL-3.0-only
//! The owned handle over a real profile on a connector double: its life (one thread, shutdown,
//! drop, panic), its queue (backpressure, a caller who stops waiting), its receivers, and the
//! re-check that runs beside a read. The operations that need a real node are checked against
//! expected values in `crates/libp2p-client/tests/it/handle.rs`; the removed-device case compares
//! `Handle::send` with `Messenger::send` on the same state (`recheck.rs`).

mod care;
mod changed_lookup;
mod changed_request;
mod checked_names;
mod classes;
mod closing;
mod confirmed_start;
mod contact_device_notices;
mod contact_facts;
mod contact_list;
mod contact_names;
mod contacts;
mod conversations;
mod deletion;
mod delivery;
mod directory_dial;
mod first_check;
pub(super) mod fixture;
mod full_handle;
mod held_linking;
mod held_read;
mod history;
mod idle_sweep;
mod keep_text;
mod lifecycle;
mod link_scene;
mod linking_caller;
mod linking_close;
mod linking_commands;
mod linking_failures;
mod linking_status;
mod linking_types;
mod local_names;
mod local_reads;
mod message_requests;
mod names_node;
mod net;
mod network_use;
mod operations;
mod outbox_state;
mod own_device_names;
mod own_device_notices;
mod own_device_scene;
mod own_devices;
mod password_change;
mod profiles;
mod queue;
mod read_place;
mod receivers;
mod recheck;
mod request_texts;
mod retention;
mod target;
mod thread_end;
mod try_anyway;
mod unsent;
mod usernames;
