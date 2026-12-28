#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F34 (e2e/flows.yaml): the desktop client against a real node, in two parts. The tests are the `#[ignore]` tests of
# apps/client/tests/chat_backend.rs (the chat backend) and of apps/client/tests/two_profiles.rs (two people through the
# drawn screens). The second part runs whatever the first one gave; the last line names the result of both.
# Usage, from anywhere: e2e/flows/f34_client_chat_backend/run.sh (the body is e2e/harness/sdk_flow.sh)
sdk_flow=$(dirname "$0")/../../harness/sdk_flow.sh
"$sdk_flow" --client chat_backend
first=$?
"$sdk_flow" --client two_profiles
second=$?
echo "F34: chat_backend exit $first, two_profiles exit $second"
[ "$first" -eq 0 ] || exit "$first"
exit "$second"
