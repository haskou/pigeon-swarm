#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F29 (e2e/flows.yaml): add a contact by full handle. SDK level, the test is crates/libp2p-client/tests/it/f29_add_contact_by_handle.rs.
# Usage, from anywhere: e2e/flows/f29_add_contact_by_handle/run.sh (the body is e2e/harness/sdk_flow.sh)
exec "$(dirname "$0")/../../harness/sdk_flow.sh" f29_add_contact_by_handle
