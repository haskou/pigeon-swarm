# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Docker-free checks of the e2e Kademlia server, sourced by e2e/harness/run.sh and
# by selftest.sh of this folder (the cases and the planted-bug control). The
# docker part is in probe.sh. POSIX sh only.

# The healthcheck of the server as `docker inspect` shows it (compose.yml and the Dockerfile).
E2E_DHT_HEALTHCHECK='["CMD","/usr/local/bin/kad-dht","health"]'
# The cases of put-check (putcheck/putcheck.go), in the order it prints them.
DHT_PUTCHECK_CASES="raw-key-refused raw-key-not-stored custom-namespace-refused custom-namespace-not-stored pk-accepted pk-read-back ipns-10240-accepted ipns-10240-read-back ipns-10241-refused ipns-10241-not-stored"
# The cases that a server which accepts everything must fail (the negative control).
DHT_CONTROL_FAILS="raw-key-refused raw-key-not-stored custom-namespace-refused custom-namespace-not-stored ipns-10241-refused ipns-10241-not-stored"

# ck_dht_healthcmd_ok <`{{json .Config.Healthcheck.Test}}`>: the healthcheck of the
# server is exactly the exec form of its own `health` subcommand, which sends a
# Kademlia PING. A shell form, `CMD true` or another binary would make `healthy`
# prove nothing about the server.
ck_dht_healthcmd_ok() {
  [ "${1:-}" = "$E2E_DHT_HEALTHCHECK" ]
}

# ck_dht_putcheck_ok <put-check stdout>: the output is exactly one `PUT-CHECK PASS
# <case>` line for every case of DHT_PUTCHECK_CASES in order, then `PUT-CHECK DONE
# <number of cases>`. A FAIL line, a missing, repeated, reordered or unknown case,
# any other line and empty output all fail.
ck_dht_putcheck_ok() {
  cp_want=""
  cp_count=0
  for cp_case in $DHT_PUTCHECK_CASES; do
    cp_want="${cp_want}PUT-CHECK PASS $cp_case
"
    cp_count=$((cp_count + 1))
  done
  cp_want="${cp_want}PUT-CHECK DONE $cp_count"
  [ "${1:-}" = "$cp_want" ]
}

# ck_dht_control_ok <put-check --control stdout>: the planted server that accepts
# everything failed exactly the cases of DHT_CONTROL_FAILS, passed every other case
# and the last line says the control is ok. Anything else fails.
ck_dht_control_ok() {
  printf '%s\n' "${1:-}" | awk -v cases="$DHT_PUTCHECK_CASES" -v fails="$DHT_CONTROL_FAILS" '
    BEGIN {
      n = split(cases, order, " ")
      m = split(fails, f, " ")
      for (i = 1; i <= n; i++) known[order[i]] = 1
      for (i = 1; i <= m; i++) mustfail[f[i]] = 1
    }
    { last = $0 }
    /^PUT-CHECK CONTROL ok: / { ok++; next }
    /^PUT-CHECK PASS / { name = $3; if (name in mustfail) bad = 1; seen[name]++; next }
    /^PUT-CHECK FAIL / { name = $3; sub(/:$/, "", name); if (!(name in mustfail)) bad = 1; seen[name]++; next }
    { bad = 1 }
    END {
      for (name in seen) if (!(name in known)) bad = 1
      for (i = 1; i <= n; i++) if (seen[order[i]] != 1) bad = 1
      exit !(ok == 1 && last ~ /^PUT-CHECK CONTROL ok: / && !bad)
    }'
}
