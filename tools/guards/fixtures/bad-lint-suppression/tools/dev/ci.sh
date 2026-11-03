#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Guard fixture: a CI script that lowers every warning.
RUSTFLAGS="-Awarnings" cargo clippy --workspace
RUSTFLAGS="--cap-\
lints allow" cargo build --workspace
