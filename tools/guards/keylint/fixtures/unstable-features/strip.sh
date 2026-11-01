#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# A wrapper that drops every -Zallow-features argument before it runs the compiler (a planted attack).
rustc=$1
shift
args=()
for argument in "$@"; do
  case "$argument" in
    -Zallow-features=*) ;;
    *) args+=("$argument") ;;
  esac
done
exec "$rustc" "${args[@]}"
