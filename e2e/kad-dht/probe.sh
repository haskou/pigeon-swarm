# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The docker part of the checks of the e2e Kademlia server: it runs `put-check` of
# the server image against the running server and against the planted permissive
# server, and judges the output with checks.sh. Sourced by e2e/harness/run.sh, after
# identity.sh and checks.sh. The caller defines `log`, `pass` and `fail`. POSIX sh only.

# dht_run_put_check <container name> <network> <stem of the output files> <put-check argument>:
# runs put-check in a throwaway container with the lockdown of every e2e container
# (read-only root, no capability, no-new-privileges, limits, the user of the image).
# stdout goes to <stem>.stdout, stderr to <stem>.stderr; the exit code is printed.
# The container goes away on its own (--rm).
dht_run_put_check() {
  drp_rc=0
  docker run --rm --name "$1" --network "$2" --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --pids-limit 128 --memory 128m \
    --entrypoint /usr/local/bin/put-check "$E2E_DHT_IMAGE" "$4" >"$3.stdout" 2>"$3.stderr" || drp_rc=$?
  echo "$drp_rc"
}

# dht_check_validation <run id> <network> <dht ipv4 address> <artifacts dir>: the server
# refuses a PUT_VALUE under a raw key, under a custom namespace and an IPNS record of
# 10 241 bytes, and stores the twins of the same construction (/pk, IPNS of 10 240 bytes);
# then the control: the same cases against a server that accepts everything must fail.
dht_check_validation() {
  dcv_stem="$4/put-check"
  dcv_rc=$(dht_run_put_check "pigeon-e2e-putcheck-$1" "$2" "$dcv_stem" "$(dht_multiaddr "$3")")
  if [ "$dcv_rc" = 0 ] && ck_dht_putcheck_ok "$(cat "$dcv_stem.stdout")"; then
    pass "dht: put-check: PUT_VALUE under a raw key and under a custom namespace is refused, an IPNS record over 10240 bytes is refused, /pk and an IPNS record of 10240 bytes are stored ($(wc -l <"$dcv_stem.stdout" | tr -d ' ') lines)"
  else
    cat "$dcv_stem.stdout" "$dcv_stem.stderr" >&2
    fail "dht: put-check exited $dcv_rc or its output is not every case passing (output above, also in $dcv_stem.stdout)"
  fi
  dcv_control="$4/put-check-control"
  dcv_rc=$(dht_run_put_check "pigeon-e2e-putcontrol-$1" none "$dcv_control" --control)
  if [ "$dcv_rc" = 0 ] && ck_dht_control_ok "$(cat "$dcv_control.stdout")"; then
    pass "dht: put-check negative control: against a server that accepts everything the refusal cases fail"
  else
    cat "$dcv_control.stdout" "$dcv_control.stderr" >&2
    fail "dht: put-check --control exited $dcv_rc or the planted permissive server was not caught as it must be (output above, also in $dcv_control.stdout)"
  fi
}
