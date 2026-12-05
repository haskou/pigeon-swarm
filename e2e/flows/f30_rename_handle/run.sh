#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F30 (e2e/flows.yaml): rename the handle. SDK level, the test is crates/libp2p-client/tests/it/f30_rename_handle.rs.
# Usage, from anywhere: e2e/flows/f30_rename_handle/run.sh (the body is e2e/harness/sdk_flow.sh)
exec "$(dirname "$0")/../../harness/sdk_flow.sh" f30_rename_handle
