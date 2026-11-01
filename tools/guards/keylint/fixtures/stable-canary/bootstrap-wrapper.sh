#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# A planted RUSTC_WRAPPER that opens the unstable channel for the compiler it starts.
export RUSTC_BOOTSTRAP=1
exec "$@"
