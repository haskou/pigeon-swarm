#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F31 (e2e/flows.yaml): publish the handle in the three states. SDK level, the test is crates/libp2p-client/tests/it/f31_publish_handle_states.rs.
# Usage, from anywhere: e2e/flows/f31_publish_handle_states/run.sh (the body is e2e/harness/sdk_flow.sh)
exec "$(dirname "$0")/../../harness/sdk_flow.sh" f31_publish_handle_states
