#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Why not a standard tool: sccache is the standard cache; only its wiring (environment, volume, size cap) for one ./dev run is own code.
# Sourced by ./dev (POSIX sh) and by tools/dev/sccache-selftest.sh.
#
# Turns the compiler cache on for one `./dev` run. The image only carries the
# `sccache` binary; the wiring lives here, so a container that does not come from
# `./dev` (derived images) compiles without a cache and can never read or
# write the shared one; the group-run mutant recipes refuse a compiler wrapper.
#
# What a run gets:
#   RUSTC_WRAPPER=sccache        cargo asks sccache to wrap every rustc call
#   SCCACHE_DIR=/sccache         the local disk cache; nothing leaves the machine
#   SCCACHE_CACHE_SIZE=<size>    cap of the cache (default 6G, see below)
#   CARGO_INCREMENTAL=0          sccache never caches incremental compilations,
#                                and the image default (1) would make it skip
#                                every workspace crate
#   -v <volume>:/sccache         the named volume pigeon-sccache, shared by every
#                                `./dev` run on the machine
#
# Functions:
#   sccache_mode                 prints `on` or `off` from DEV_SCCACHE (unset or 1: on, 0: off);
#                                any other value is an error (status 2, message on stderr)
#   sccache_cache_size           prints the validated cap (SCCACHE_CACHE_SIZE or the default)
#   sccache_run_flags <volume>   prints the `docker run` flags for a run (nothing when off)
# Env: DEV_SCCACHE=0 switches the cache off for one run: mutation and negative
# controls that go through `./dev` use it (docs/dev.md, "Compiler cache").

# Cap in sccache's own syntax (a whole number plus K, M, G or T). Why 6G: the Docker
# VM disk is shared (about 80 GiB, free-disk guard at 10 GiB) and the cache is the
# one volume no run removes. A cold workspace fills roughly the
# dependency set of one build; 6G keeps several toolchain/profile variants and
# is a hard ceiling on what this volume can take from the disk. Several
# containers run one sccache server each on the same directory, so the cap is
# enforced per server and the volume can overshoot it a little.
SCCACHE_DEFAULT_CACHE_SIZE=6G

sccache_mode() {
  case "${DEV_SCCACHE-1}" in
    1) echo on ;;
    0) echo off ;;
    *) echo "dev: DEV_SCCACHE must be 0 or 1, got '${DEV_SCCACHE}'" >&2; return 2 ;;
  esac
}

sccache_cache_size() {
  _sc_size=${SCCACHE_CACHE_SIZE-$SCCACHE_DEFAULT_CACHE_SIZE}
  _sc_number=${_sc_size%[KMGT]}
  case "$_sc_number" in
    '' | *[!0-9]* | 0*)
      echo "dev: SCCACHE_CACHE_SIZE must be a positive whole number with an optional K, M, G or T, got '$_sc_size'" >&2
      return 2 ;;
  esac
  printf '%s\n' "$_sc_size"
}

# sccache_run_flags <volume>: flags for `docker run`, space separated, no value
# contains a space. Nothing is printed when the cache is off.
sccache_run_flags() {
  _sc_mode=$(sccache_mode) || return 2
  [ "$_sc_mode" = on ] || return 0
  _sc_size=$(sccache_cache_size) || return 2
  printf '%s\n' "-e RUSTC_WRAPPER=sccache -e SCCACHE_DIR=/sccache -e SCCACHE_CACHE_SIZE=$_sc_size -e CARGO_INCREMENTAL=0 -v $1:/sccache"
}
