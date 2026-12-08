# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# What a killed run leaves on the shared Docker daemon (a cancelled group run, a
# SIGKILL: no trap ran) and turns the next run red: the compose project and its
# network, the flows' fixed-prefix containers and volumes. One function, sourced
# by harness/run.sh. The caller defines `log`. POSIX sh only.

# stale_sweep <compose project or -> <name prefix>...: removes every container, volume
# and network of this run's own names: those labelled with the compose project,
# and those named `<prefix>-...` (`-` as the project: no compose project). Every docker list carries one of those filters;
# nothing is listed or removed without it, and a name that is not a pigeon name of
# lower-case letters, digits and hyphens is refused (exit 2, nothing touched) so
# a bad prefix can never widen the filter. Containers go first (force, with their
# anonymous volumes), then volumes, then networks. Exit 1 when docker fails; the
# reason is on stderr. It assumes one e2e run at a time on the daemon, as the
# harness always did: it also removes the stack of a run that is still alive.
stale_sweep() {
  for ss_name in "$@"; do
    case "$ss_name" in pigeon-?*|-) ;; *) log "stale sweep: '$ss_name' is not a pigeon name"; return 2 ;; esac
    case "$ss_name" in *[!a-z0-9-]*) log "stale sweep: '$ss_name' has a character outside a-z, 0-9 and -"; return 2 ;; esac
  done
  ss_filters=""
  if [ "$1" != - ]; then ss_filters="label=com.docker.compose.project=$1"; fi
  shift
  for ss_name in "$@"; do
    if [ "$ss_name" = - ]; then log "stale sweep: '-' is no name prefix"; return 2; fi
    ss_filters="$ss_filters name=^$ss_name-"
  done

  ss_ids=$(ss_list docker ps -a --format '{{.Names}}') || return 1
  # shellcheck disable=SC2086 # ss_ids is a list of ids, split on purpose
  if [ -n "$ss_ids" ]; then log "stale sweep: removing containers: $(printf '%s' "$ss_ids" | tr '\n' ' ')"; docker rm -f -v $ss_ids >/dev/null || return 1; fi
  ss_ids=$(ss_list docker volume ls --format '{{.Name}}') || return 1
  # shellcheck disable=SC2086
  if [ -n "$ss_ids" ]; then log "stale sweep: removing volumes: $(printf '%s' "$ss_ids" | tr '\n' ' ')"; docker volume rm $ss_ids >/dev/null || return 1; fi
  ss_ids=$(ss_list docker network ls --format '{{.Name}}') || return 1
  # shellcheck disable=SC2086
  if [ -n "$ss_ids" ]; then log "stale sweep: removing networks: $(printf '%s' "$ss_ids" | tr '\n' ' ')"; docker network rm $ss_ids >/dev/null || return 1; fi
  return 0
}

# ss_list <docker list command>...: the names the command prints once per filter of
# ss_filters, each once.
ss_list() {
  ssl_out=""
  for ssl_filter in $ss_filters; do
    ssl_one=$("$@" --filter "$ssl_filter") || return 1
    ssl_out="$ssl_out $ssl_one"
  done
  # shellcheck disable=SC2086 # a list of ids, split on purpose
  printf '%s\n' $ssl_out | sort -u
}
