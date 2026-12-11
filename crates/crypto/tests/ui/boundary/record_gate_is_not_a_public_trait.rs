// SPDX-License-Identifier: AGPL-3.0-only
// The session floor lives inside the adapter: no caller can name a gate trait
// to build a session store that writes a record below the floor.
use pigeon_keys::RecordGate;
use pigeon_keys::session_store::RecordGate as StoreRecordGate;

struct AdmitAll;

impl RecordGate for AdmitAll {}
impl StoreRecordGate for AdmitAll {}

fn main() {}
