#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `setpriv` (used at the end) only drops the user; the cache volumes must be re-owned first, in the same exec.
# Runs as root inside the container, fixes ownership of the cache volumes, then
# drops to DEV_UID:DEV_GID and execs the command. Used only via ./dev.
set -eu

uid="${DEV_UID:-0}"
gid="${DEV_GID:-0}"

if [ "$uid" = "0" ]; then
  exec "$@"
fi

# Volumes may have been created (or written) by root containers.
# Re-own only when something is not already ours.
for d in /usr/local/cargo/registry /usr/local/cargo/git /target /sccache; do
  [ -d "$d" ] || continue
  if [ -n "$(find "$d" ! -uid "$uid" -print -quit 2>/dev/null)" ]; then
    chown -R "$uid:$gid" "$d"
  fi
done

export HOME=/tmp/dev-home
mkdir -p "$HOME"
chown "$uid:$gid" "$HOME"

exec setpriv --reuid="$uid" --regid="$gid" --clear-groups "$@"
