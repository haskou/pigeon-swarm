// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the node codec of `/pigeon/directory/0`: the wire layer
//! itself is specified in `pigeon-proto` (`directory::wire_tests`).

use pigeon_proto::directory::limits::{MAX_DIRECTORY_MESSAGE_BYTES, MAX_FETCH_REQUEST_BYTES};
use pigeon_proto::directory::{
    DirectoryRequest, DirectoryResponse, DirectoryWireError, ErrorCode, RecordKind, request_cap,
};

mod read_budget;

const ACCOUNT: [u8; 32] = [0xa0; 32];
