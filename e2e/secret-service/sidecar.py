# SPDX-License-Identifier: AGPL-3.0-only
"""The process 1 of the Secret Service sidecar of the F04 flow (card PS-023, holder SL-HOLD-PS959).

Starts `dbus-daemon` on the one unix socket of session.conf, then `gnome-keyring-daemon` unlocked with a
random login password that this process draws, hands to the keyring on its standard input and never
writes anywhere, prints or keeps in a file. Writes /tmp/sidecar-ready once the default collection exists,
and stops both daemons on SIGTERM. Test tooling only: nothing here is a product artifact.

The keyring's own runtime directory is /tmp/keyring-runtime, not the volume the CLI mounts: the CLI sees
the bus socket and nothing else of the sidecar.
"""

import base64
import os
import signal
import subprocess
import sys
import time

import dbus

BUS_SOCKET = "/run/user/65532/bus"
BUS_ADDRESS = "unix:path=" + BUS_SOCKET
KEYRING_RUNTIME = "/tmp/keyring-runtime"
READY_FILE = "/tmp/sidecar-ready"
SERVICE = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
SERVICE_INTERFACE = "org.freedesktop.Secret.Service"
WAIT_SECONDS = 20


def wait_until(condition, what):
    deadline = time.monotonic() + WAIT_SECONDS
    while not condition():
        if time.monotonic() > deadline:
            raise TimeoutError(what)
        time.sleep(0.05)


def start_bus():
    return subprocess.Popen(
        ["dbus-daemon", "--config-file=/etc/pigeon-secret-service/session.conf", "--nofork"],
        stdin=subprocess.DEVNULL,
    )


def start_keyring():
    os.makedirs(KEYRING_RUNTIME, mode=0o700, exist_ok=True)
    environment = dict(os.environ)
    environment.update(
        {
            "DBUS_SESSION_BUS_ADDRESS": BUS_ADDRESS,
            "XDG_RUNTIME_DIR": KEYRING_RUNTIME,
            "XDG_DATA_HOME": "/keyring-home/data",
            "HOME": "/tmp/keyring-home",
        }
    )
    os.makedirs(environment["HOME"], mode=0o700, exist_ok=True)
    daemon = subprocess.Popen(
        ["gnome-keyring-daemon", "--foreground", "--components=secrets", "--unlock"],
        stdin=subprocess.PIPE,
        env=environment,
    )
    login_password = base64.b64encode(os.urandom(24))
    daemon.stdin.write(login_password)
    daemon.stdin.close()
    return daemon


def default_collection_exists():
    bus = dbus.bus.BusConnection(BUS_ADDRESS)
    if not bus.name_has_owner(SERVICE):
        return False
    service = dbus.Interface(bus.get_object(SERVICE, SERVICE_PATH), SERVICE_INTERFACE)
    return str(service.ReadAlias("default")) != "/"


def main():
    children = []

    def stop(_signal, _frame):
        for child in children:
            child.terminate()
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    bus = start_bus()
    children.append(bus)
    wait_until(lambda: os.path.exists(BUS_SOCKET), "the bus made no socket")
    keyring = start_keyring()
    children.append(keyring)
    wait_until(default_collection_exists, "the keyring made no default collection")
    with open(READY_FILE, "w", encoding="ascii") as ready:
        ready.write("ready\n")
    while all(child.poll() is None for child in children):
        time.sleep(0.5)
    sys.exit("a daemon of the sidecar ended")


if __name__ == "__main__":
    main()
