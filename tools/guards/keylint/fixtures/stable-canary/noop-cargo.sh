#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# A planted cargo that does nothing and succeeds (a hostile CARGO that cargo-clippy would run).
echo "NOOP cargo ran" >&2
exit 0
