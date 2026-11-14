#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The oracle of the Secret Service tests (PS-839): plants, locks and reads items past the adapter.

Test tooling only, run inside the derived image (tools/dev/wasm/Dockerfile) in the session of
session.sh. It shares no code with the adapter, and the Rust tests hold no bus call site, so a bug in the
adapter cannot hide itself. Every failure is an uncaught exception, which a test reports as a failure.

Commands (the bus comes from DBUS_SESSION_BUS_ADDRESS):
  start-keyring [--no-login] [--data-home <dir>]
                                      starts gnome-keyring-daemon; --no-login leaves no default collection,
                                      --data-home keeps its storage under <dir>, a store of its own;
                                      the daemon's own output goes to DAEMON_LOG in $HOME (PS-1100)
  stop-keyring                        stops every gnome-keyring-daemon and waits until each is gone
  lock                                locks the login collection
  plant <collection> <account> <hex>  a new item with replace=false; prints its object path
  search <account>                    prints `unlocked <path>` and `locked <path>` lines
  marks                               prints `unlocked <path>` and `locked <path>` lines of the store marks
  plant-mark <collection> <tag>       a new store mark (PS-966) with replace=false and an empty secret; prints its path
  count                               prints how many items of this application the store holds
  read <path>                         prints the value of an unlocked item in hex
  describe <path>                     prints the sorted attributes and the label of an item
  overwrite <path> <hex>              replaces the value of an item
  delete <path>                       deletes an item, as another program would (PS-959 D6)

The first keyring call of a command follows the protocol of the adapter (ADR 0008 section 2.7 Create,
holder SL-HOLD-PS1173 H6): gnome-keyring 42.1 makes the record of a caller from an idle callback after its
first message, and a call that races it answers "/" (ReadAlias) or UnknownMethod (SearchItems), or aborts
the daemon (OpenSession). So every command that talks to the keyring sends ReadAlias("default") or its
SearchItems first, sends that call again on the race answer at most RACE_REPEATS times, RACE_PAUSE_SECONDS
apart, and prints one stderr line per repeat. The last answer is then used as it is, as before.
"""

import os
import signal
import subprocess
import sys
import time

import dbus

SERVICE = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
SERVICE_INTERFACE = "org.freedesktop.Secret.Service"
COLLECTION_INTERFACE = "org.freedesktop.Secret.Collection"
ITEM_INTERFACE = "org.freedesktop.Secret.Item"
PROPERTIES_INTERFACE = "org.freedesktop.DBus.Properties"
LOGIN_PATH = SERVICE_PATH + "/collection/login"
SESSION_PATH = SERVICE_PATH + "/collection/session"
APPLICATION = "pigeon-swarm"
STORE_MARK = "pigeon-swarm-store"
LOGIN_PASSWORD = b"pigeon-test-login"
KEYRING_NAME_PREFIX = "gnome-keyring-d"  # /proc/<pid>/comm keeps 15 bytes
WAIT_SECONDS = 10
RACE_REPEATS = 2  # the bound of the adapter, crates/platform/src/keystore/secret_service/bus/first_call.rs
RACE_PAUSE_SECONDS = 0.05  # RACE_PAUSE there
UNKNOWN_METHOD = "org.freedesktop.DBus.Error.UnknownMethod"
DAEMON_LOG = "keyring-daemon.log"  # in $HOME, the session home of session.sh, which prints its warnings at exit


def wait_until(condition, what):
    deadline = time.monotonic() + WAIT_SECONDS
    while not condition():
        if time.monotonic() > deadline:
            raise TimeoutError(what)
        time.sleep(0.02)


def service_of(bus):
    return dbus.Interface(bus.get_object(SERVICE, SERVICE_PATH), SERVICE_INTERFACE)


def default_alias_exists(bus):
    return str(service_of(bus).ReadAlias("default")) != "/"


def is_a_race_error(method, error):
    return method == "SearchItems" and error.get_dbus_name() == UNKNOWN_METHOD


def is_a_race_reply(method, reply):
    return method == "ReadAlias" and str(reply) == "/"


def first_keyring_call(method, send):
    """The answer of send(), the first keyring call of this command, sent again on its race answer.

    The race answer is UnknownMethod for SearchItems and "/" for ReadAlias. After the last repeat the last
    answer is returned or raised, as without repeats.
    """
    repeat = 0
    while True:
        try:
            reply = send()
        except dbus.exceptions.DBusException as error:
            if not is_a_race_error(method, error) or repeat == RACE_REPEATS:
                raise
        else:
            if not is_a_race_reply(method, reply) or repeat == RACE_REPEATS:
                return reply
        repeat += 1
        time.sleep(RACE_PAUSE_SECONDS)
        print(f"control: first-call race repeat {repeat} of {method}", file=sys.stderr)


def settle_the_first_call(bus):
    """ReadAlias("default") as the first keyring call, for a command whose own first call is another one.

    Its answer is not used: "/" is also the real answer of a store started with --no-login.
    """
    first_keyring_call("ReadAlias", lambda: service_of(bus).ReadAlias("default"))


def daemon_output():
    """Where the daemon's stderr goes (PS-1100): a file in the session home, at the default log level.

    The daemon aborts with a few CRITICAL lines when a client races it, and nothing else names the cause.
    The file holds test fixtures only: the login password travels on stdin and the daemon never echoes it.
    Without a home there is nowhere safe to write, and the output is dropped as before.
    """
    home = os.environ.get("HOME")
    if not home:
        return subprocess.DEVNULL
    return open(os.path.join(home, DAEMON_LOG), "ab")


def start_keyring(arguments):
    login = "--no-login" not in arguments
    environment = dict(os.environ)
    environment.pop("G_MESSAGES_DEBUG", None)  # debug output would hold more than the default log level (PS-1100)
    if "--data-home" in arguments:
        environment["XDG_DATA_HOME"] = arguments[arguments.index("--data-home") + 1]
    command = ["gnome-keyring-daemon", "--foreground", "--components=secrets"]
    if login:
        command.append("--unlock")
    output = daemon_output()
    daemon = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=output,
        env=environment,
        start_new_session=True,
    )
    if output is not subprocess.DEVNULL:
        output.close()  # the daemon holds its own copy of the descriptor
    daemon.stdin.write(LOGIN_PASSWORD if login else b"")
    daemon.stdin.close()
    bus = dbus.SessionBus()
    wait_until(lambda: bus.name_has_owner(SERVICE), "gnome-keyring-daemon took no name")
    if login:
        wait_until(lambda: default_alias_exists(bus), "no default collection appeared")


def keyring_processes():
    """The live keyring processes: a zombie is gone, and the container has no init that reaps it."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/comm", encoding="utf-8") as comm:
                named = comm.read().startswith(KEYRING_NAME_PREFIX)
            with open(f"/proc/{entry}/stat", encoding="utf-8") as stat:
                zombie = stat.read().rpartition(") ")[2].startswith("Z")
            if named and not zombie:
                found.append(int(entry))
        except OSError:
            continue  # the process ended while the list was read
    return found


def stop_keyring(_arguments):
    for process in keyring_processes():
        os.kill(process, signal.SIGTERM)
    wait_until(lambda: not keyring_processes(), "gnome-keyring-daemon did not stop")
    bus = dbus.SessionBus()
    wait_until(lambda: not bus.name_has_owner(SERVICE), "the name stayed owned")


def lock(_arguments):
    bus = dbus.SessionBus()
    settle_the_first_call(bus)
    _, prompt = service_of(bus).Lock([dbus.ObjectPath(LOGIN_PATH)])
    if str(prompt) != "/":
        raise RuntimeError("lock asked for a prompt")


def plain_session(bus):
    _, session = service_of(bus).OpenSession("plain", dbus.String("", variant_level=1))
    return session


def secret_of(session, value):
    return dbus.Struct(
        (session, dbus.Array([], signature="y"), dbus.ByteArray(value), "application/octet-stream"),
        signature="oayays",
    )


def plant(arguments):
    collection, account, value = arguments
    path = {"login": LOGIN_PATH, "session": SESSION_PATH}[collection]
    bus = dbus.SessionBus()
    settle_the_first_call(bus)
    session = plain_session(bus)
    properties = dbus.Dictionary(
        {
            "org.freedesktop.Secret.Item.Label": dbus.String("planted", variant_level=1),
            "org.freedesktop.Secret.Item.Attributes": dbus.Dictionary(
                {"service": APPLICATION, "account": account}, signature="ss", variant_level=1
            ),
        },
        signature="sv",
    )
    target = dbus.Interface(bus.get_object(SERVICE, path), COLLECTION_INTERFACE)
    item, prompt = target.CreateItem(properties, secret_of(session, bytes.fromhex(value)), False)
    if str(prompt) != "/" or str(item) == "/":
        raise RuntimeError("the planted item asked for a prompt")
    print(item)


def plant_mark(arguments):
    collection, tag = arguments
    path = {"login": LOGIN_PATH, "session": SESSION_PATH}[collection]
    bus = dbus.SessionBus()
    settle_the_first_call(bus)
    session = plain_session(bus)
    properties = dbus.Dictionary(
        {
            "org.freedesktop.Secret.Item.Label": dbus.String("planted mark", variant_level=1),
            "org.freedesktop.Secret.Item.Attributes": dbus.Dictionary(
                {"service": STORE_MARK, "store": tag}, signature="ss", variant_level=1
            ),
        },
        signature="sv",
    )
    target = dbus.Interface(bus.get_object(SERVICE, path), COLLECTION_INTERFACE)
    item, prompt = target.CreateItem(properties, secret_of(session, b""), False)
    if str(prompt) != "/" or str(item) == "/":
        raise RuntimeError("the planted mark asked for a prompt")
    print(item)


def search_items(bus, attributes):
    """SearchItems as the first keyring call of search, marks and count."""
    return first_keyring_call(
        "SearchItems", lambda: service_of(bus).SearchItems(dbus.Dictionary(attributes, signature="ss"))
    )


def search(arguments):
    bus = dbus.SessionBus()
    unlocked, locked = search_items(bus, {"service": APPLICATION, "account": arguments[0]})
    for path in unlocked:
        print(f"unlocked {path}")
    for path in locked:
        print(f"locked {path}")


def marks(_arguments):
    bus = dbus.SessionBus()
    unlocked, locked = search_items(bus, {"service": STORE_MARK})
    for path in unlocked:
        print(f"unlocked {path}")
    for path in locked:
        print(f"locked {path}")


def count(_arguments):
    bus = dbus.SessionBus()
    unlocked, locked = search_items(bus, {"service": APPLICATION})
    print(len(unlocked) + len(locked))


def read(arguments):
    bus = dbus.SessionBus()
    settle_the_first_call(bus)
    session = plain_session(bus)
    item = dbus.Interface(bus.get_object(SERVICE, arguments[0]), ITEM_INTERFACE)
    secret = item.GetSecret(session)
    print(bytes(bytearray(secret[2])).hex())


def describe(arguments):
    bus = dbus.SessionBus()
    settle_the_first_call(bus)
    item = dbus.Interface(bus.get_object(SERVICE, arguments[0]), PROPERTIES_INTERFACE)
    attributes = item.Get(ITEM_INTERFACE, "Attributes")
    for key in sorted(attributes):
        print(f"attribute {key} {attributes[key]}")
    print(f"label {item.Get(ITEM_INTERFACE, 'Label')}")


def overwrite(arguments):
    path, value = arguments
    bus = dbus.SessionBus()
    settle_the_first_call(bus)
    session = plain_session(bus)
    item = dbus.Interface(bus.get_object(SERVICE, path), ITEM_INTERFACE)
    item.SetSecret(secret_of(session, bytes.fromhex(value)))


def delete(arguments):
    bus = dbus.SessionBus()
    settle_the_first_call(bus)
    item = dbus.Interface(bus.get_object(SERVICE, arguments[0]), ITEM_INTERFACE)
    prompt = item.Delete()
    if prompt != "/":
        raise RuntimeError(f"deleting {arguments[0]} asks for a prompt: {prompt}")


COMMANDS = {
    "start-keyring": start_keyring,
    "stop-keyring": stop_keyring,
    "lock": lock,
    "plant": plant,
    "search": search,
    "marks": marks,
    "plant-mark": plant_mark,
    "count": count,
    "read": read,
    "describe": describe,
    "overwrite": overwrite,
    "delete": delete,
}


if __name__ == "__main__":
    COMMANDS[sys.argv[1]](sys.argv[2:])
