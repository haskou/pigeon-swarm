#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# A compiler stand-in that drops every -Zallow-features argument (a planted attack).
args=()
for argument in "$@"; do
  case "$argument" in
    -Zallow-features=*) ;;
    *) args+=("$argument") ;;
  esac
done
exec rustc "${args[@]}"
