#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Guard fixture: a harness script that lets a variable choose the cap level.
RUSTFLAGS="--cap-lints=${LEVEL:-allow}" cargo clippy --workspace
