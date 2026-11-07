# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F04: the S3 probe (card PS-023, holder S3, ruling SL-ASK-PS023: no
# pid-namespace sharing). Functions only, sourced by flow.sh after cli.sh. A
# container with the flags of a CLI run (f04_cli_flags: the same function the runs
# use) must see the bus socket and nothing of the sidecar: no process, no process
# root that holds the keyring home, no other process's environment. The probe runs
# the sidecar image's python (the distroless CLI image has none; namespaces and
# mounts are those of the flags). A planted control runs it with the sidecar's pid
# namespace shared and must see the sidecar, or the probe cannot be trusted.

# f04_probe_script: the python the probe runs. One line of key=value on standard
# output (read by f04_probe_isolated and f04_probe_sees_sidecar).
f04_probe_script() {
  cat <<'PYTHON'
import os, stat
me = str(os.getpid())
daemons = proc_roots = environ_other = 0
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    try:
        if open("/proc/" + entry + "/comm").read().strip().startswith(("gnome-keyring", "dbus-daemon")):
            daemons += 1
    except OSError:
        pass
    if os.path.exists("/proc/" + entry + "/root/keyring-home/data"):
        proc_roots += 1
    if entry != me:
        try:
            if open("/proc/" + entry + "/environ", "rb").read():
                environ_other += 1
        except OSError:
            pass
bus = stat.S_ISSOCK(os.stat("/run/user/65532/bus").st_mode)
print("keyring_processes=%d keyring_data=%s proc_roots=%d environ_other=%d bus=%s" % (
    daemons, "present" if os.path.exists("/keyring-home/data") else "absent", proc_roots, environ_other,
    "socket" if bus else "missing"))
PYTHON
}

# f04_probe_run <name> [docker option]...: one run of the probe with the flags of
# a CLI run with the bus plus the extra options. Leaves stdout and stderr in
# $F01_DIR/<name> and sets F01_RC.
f04_probe_run() {
  pr4_name=$1; shift
  pr4_dir="$F01_DIR/$pr4_name"
  mkdir -p "$pr4_dir"
  pr4_flags=$(f04_cli_flags bus)
  F01_RC=0
  # shellcheck disable=SC2086 # pr4_flags is the options of f04_cli_flags
  docker run --rm --user 65532:65532 $pr4_flags "$@" \
    --entrypoint python3 "$F04_SIDECAR_IMAGE" -I -c "$(f04_probe_script)" >"$pr4_dir/stdout" 2>"$pr4_dir/stderr" || F01_RC=$?
}

# f04_step_isolation: S3 re-probe. The probe, with the flags of a CLI run, sees the
# bus socket and nothing of the sidecar.
f04_step_isolation() {
  f04_probe_run probe-isolation
  if [ "$F01_RC" -eq 0 ] && f04_probe_isolated "$(cat "$F01_DIR/probe-isolation/stdout")"; then
    pass "F04: a container with the flags of a CLI run sees the bus socket but no sidecar process, no process root of the keyring home and no other environment (S3)"
  else fail "F04: the S3 re-probe found the sidecar's processes, roots or environment, or no bus (exit $F01_RC, $F01_DIR/probe-isolation)"; fi
}

# f04_step_isolation_control: the planted control of the probe. The same probe with
# the sidecar's pid namespace shared must see a daemon, the keyring home through a
# process root and another process's environment; if it does not, the clean answer
# above proves nothing.
f04_step_isolation_control() {
  f04_probe_run probe-isolation-control --pid "container:$F04_SIDECAR"
  if [ "$F01_RC" -eq 0 ] && f04_probe_sees_sidecar "$(cat "$F01_DIR/probe-isolation-control/stdout")"; then
    pass "F04: the S3 probe control: with the sidecar's pid namespace shared the probe sees its daemons, keyring home and environments"
  else fail "F04: the S3 probe control: with the sidecar's pid namespace shared the probe saw no daemon, no keyring home or no environment (exit $F01_RC, $F01_DIR/probe-isolation-control): the probe cannot be trusted"; fi
}
