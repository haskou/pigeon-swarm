#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The RUSTC_WRAPPER of `held_cargo` in lib-holders.sh (PS-845): it runs the compiler command it is given with the
# allowed-features row as the LAST argument. rustc keeps the last `-Zallow-features` it receives, so no
# rustflags source (`build`, `target`, `host` or `profile` rustflags, an @argfile, `[unstable]`) can widen the
# list for any unit it compiles, build scripts and procedural macros included, whichever of them cargo
# applies it to. KEYLINT_ALLOWED_FEATURES is the `allowed_features` row of lib.sh.
exec "$@" "$KEYLINT_ALLOWED_FEATURES"
