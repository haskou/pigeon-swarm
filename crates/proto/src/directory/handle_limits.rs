// SPDX-License-Identifier: AGPL-3.0-only
//! The sizes of the three handle bodies of `/pigeon/directory/0` and the
//! limits and defaults of the username design (spec 3.6.3 and 3.6.4) that the
//! node and the client configuration both start from, with the compile-time
//! checks that the largest message the field rules allow fits its cap.
//!
//! A cap is the body at its field maximum; the transport adds
//! [`ENVELOPE_FRAMING_BYTES`] around it (as for a bundle).

use super::limits::{ENVELOPE_FRAMING_BYTES, FIELD_OVERHEAD, MAX_DIRECTORY_MESSAGE_BYTES};
use crate::handle_entry::MAX_HANDLE_ENTRY_ENCODED;
use crate::identity_records::{ACCOUNT_ID_BYTES, MAX_NETWORK_ID_BYTES};

/// An index key: a full SHA-256 output (spec 3.6.4).
pub const HANDLE_INDEX_KEY_BYTES: usize = 32;
/// Most accounts under one full-handle key (spec 3.6.4, "Slots per key").
pub const MAX_ACCOUNTS_PER_FULL_HANDLE_KEY: usize = 8;
/// Most accounts under one name key (spec 3.6.4, "Search by name").
pub const MAX_ACCOUNTS_PER_NAME_KEY: usize = 32;
/// Most whole records in one `FetchHandlesResponse`: eight records of at most
/// [`MAX_HANDLE_ENTRY_ENCODED`] bytes fill 61 168 of the 65 536 bytes of a
/// message, a ninth would not fit. A full-handle key is one page, a name key
/// at least four (spec 3.6.4, "What a node holds, worst case").
pub const HANDLES_PER_RESPONSE: usize = 8;

/// Largest `PublishHandleRequest`: its four fields at their maxima.
pub const MAX_PUBLISH_HANDLE_REQUEST_BYTES: usize =
    MAX_HANDLE_ENTRY_ENCODED + MAX_NETWORK_ID_BYTES + HANDLE_INDEX_KEY_BYTES + 4 * FIELD_OVERHEAD;
/// Largest `LookupHandleRequest` and `SearchHandlesRequest`: the network, a
/// key and (for a search) the cursor.
pub const MAX_HANDLE_READ_REQUEST_BYTES: usize =
    MAX_NETWORK_ID_BYTES + HANDLE_INDEX_KEY_BYTES + ACCOUNT_ID_BYTES + 3 * FIELD_OVERHEAD;
/// Largest `FetchHandlesResponse`: [`HANDLES_PER_RESPONSE`] records, the cursor and
/// the key capacity.
pub const MAX_FETCH_HANDLES_RESPONSE_BYTES: usize = HANDLES_PER_RESPONSE
    * (MAX_HANDLE_ENTRY_ENCODED + FIELD_OVERHEAD)
    + ACCOUNT_ID_BYTES
    + FIELD_OVERHEAD
    + FIELD_OVERHEAD;

/// The reserved names (spec 3.6.3): the default list of the node and client
/// configuration, which stay the place the list is kept and may be changed.
pub const DEFAULT_RESERVED_HANDLE_NAMES: [&str; 7] = [
    "pigeon",
    "admin",
    "administrator",
    "support",
    "system",
    "security",
    "root",
];

/// Default most that `published_at` may be ahead of the clock: 5 minutes
/// (spec 3.6.4, "Clock skew range").
pub const DEFAULT_MAX_CLOCK_SKEW_SECONDS: u64 = 300;
/// Lowest allowed clock skew: 60 seconds (spec 3.6.4, "Clock skew range").
pub const MIN_CLOCK_SKEW_SECONDS: u64 = 60;
/// Highest allowed clock skew: one hour (spec 3.6.4, "Clock skew range").
pub const MAX_CLOCK_SKEW_SECONDS: u64 = 3_600;

const _: () = assert!(
    MAX_PUBLISH_HANDLE_REQUEST_BYTES + ENVELOPE_FRAMING_BYTES <= MAX_DIRECTORY_MESSAGE_BYTES
);
const _: () = assert!(
    MAX_FETCH_HANDLES_RESPONSE_BYTES + ENVELOPE_FRAMING_BYTES <= MAX_DIRECTORY_MESSAGE_BYTES
);
// A ninth record would not fit one response, so the page size is the largest
// that does.
const _: () = assert!(
    (HANDLES_PER_RESPONSE + 1) * (MAX_HANDLE_ENTRY_ENCODED + FIELD_OVERHEAD)
        + ACCOUNT_ID_BYTES
        + 2 * FIELD_OVERHEAD
        + ENVELOPE_FRAMING_BYTES
        > MAX_DIRECTORY_MESSAGE_BYTES
);
// A full-handle key is one page; a name key is at least four.
const _: () = assert!(MAX_ACCOUNTS_PER_FULL_HANDLE_KEY <= HANDLES_PER_RESPONSE);
const _: () = assert!(MAX_ACCOUNTS_PER_NAME_KEY.div_ceil(HANDLES_PER_RESPONSE) == 4);
const _: () = assert!(HANDLE_INDEX_KEY_BYTES == 32);
const _: () = assert!(MIN_CLOCK_SKEW_SECONDS <= DEFAULT_MAX_CLOCK_SKEW_SECONDS);
const _: () = assert!(DEFAULT_MAX_CLOCK_SKEW_SECONDS <= MAX_CLOCK_SKEW_SECONDS);
