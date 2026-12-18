// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-core` as one test binary named `it`.
//!
//! Every file that was a test binary of its own is a module here, named as the
//! file was (`roundtrip::...`), so a test is selected by `test(/^roundtrip::/)`
//! in `.config/nextest.toml`. One binary links the crate once instead of once
//! per file.

mod device_bound;
mod first_message_prekey;
mod first_message_records;
mod grant_payload;
mod held_record_judge;
mod own_grant_batch;
mod own_list_compaction;
mod payload_envelope_limit;
mod provisioning_padding;
mod registration_id;
mod support;
