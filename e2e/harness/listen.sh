# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The listen check of the e2e flows: one function, sourced by
# harness/run.sh and by the standalone runners of F01 and F08a (solo.sh) and of F09 (run.sh), so a flow
# run on its own checks the same thing as the harness run. It talks to Docker,
# which is why it is not in checks.sh (docker-free, covered by selftest.sh).
# The caller defines `log`, `pass`, `fail` and sources checks.sh first
# (`ck_listen_env_tcp_ok`, `ck_tcp_listen_ok`).
# POSIX sh only.

# check_node_listen <label> <container> <file stem> <real|stub>: a node of the
# run listens on TCP only (QUIC is off by default, and no M1 flow turns it
# on). Two checks, each on the container it names:
#   PIGEON_LISTEN from `docker inspect` is TCP only (real and stub mode);
#   the whole of its stdout, from `docker logs <container>` (never `dc logs`,
#   whose `node1 | ` prefix hides the LISTEN lines), holds only plain TCP LISTEN
#   lines. The stdout goes to <stem>.stdout and the stderr to <stem>.stderr; a
#   failed `docker logs` fails the check. Stub mode prints a log line, never a pass.
# Called when the node is up and again after the flows, before the node is
# removed, so a listener that reports late is seen too.
check_node_listen() {
  cnl_label=$1; cnl_container=$2; cnl_stem=$3; cnl_mode=$4
  if [ -z "$cnl_container" ]; then fail "$cnl_label: no container to read the listen settings of"; return 0; fi
  cnl_env=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$cnl_container") \
    || { fail "$cnl_label: docker inspect of the environment failed (reason above)"; return 0; }
  cnl_value=$(printf '%s\n' "$cnl_env" | awk '/^PIGEON_LISTEN=/ { value = substr($0, 15) } END { print value }')
  if ck_listen_env_tcp_ok "$cnl_value"; then pass "$cnl_label: PIGEON_LISTEN is TCP only ($cnl_value)"
  else fail "$cnl_label: PIGEON_LISTEN is unset, empty or not TCP only: '$cnl_value'"; fi
  if [ "$cnl_mode" = stub ]; then log "$cnl_label: ck_tcp_listen_ok skipped (stub): no pigeon-node runs, so there is no LISTEN line to read"; return 0; fi
  docker logs "$cnl_container" >"$cnl_stem.stdout" 2>"$cnl_stem.stderr" \
    || { cat "$cnl_stem.stderr" >&2; fail "$cnl_label: docker logs failed (stderr above, also in $cnl_stem.stderr)"; return 0; }
  if ck_tcp_listen_ok "$(cat "$cnl_stem.stdout")"; then pass "$cnl_label: ck_tcp_listen_ok: stdout holds only plain TCP LISTEN lines ($(wc -l <"$cnl_stem.stdout" | tr -d ' ') lines)"
  else fail "$cnl_label: ck_tcp_listen_ok: stdout is empty or holds a line that is not a plain TCP LISTEN line (QUIC?): $(tr '\n' '|' <"$cnl_stem.stdout")"; fi
}
