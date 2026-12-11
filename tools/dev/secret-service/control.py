#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: the oracle must share no code with the adapter, and `secret-tool` can neither start, lock nor unlock a keyring.
"""The oracle of the Secret Service tests: plants, locks and reads items past the adapter.

Test tooling only, run inside the derived image (tools/dev/wasm/Dockerfile) in the session of
session.sh. It shares no code with the adapter, and the Rust tests hold no bus call site, so a bug in the
adapter cannot hide itself. Every failure is an uncaught exception, which a test reports as a failure.

Commands (the bus comes from DBUS_SESSION_BUS_ADDRESS):
  start-keyring [--no-login] [--data-home <dir>]
                                      starts gnome-keyring-daemon and returns once it answers a client
                                      (wait_until_it_answers): with a login collection, after its unlock and
                                      one item written and deleted; --no-login leaves no default collection
                                      and no unlock or write is waited for; --data-home keeps its storage
                                      under <dir>, a store of its own; the daemon's own output goes to
                                      DAEMON_LOG in $HOME
  stop-keyring                        stops every gnome-keyring-daemon and waits until each is gone
  lock                                locks the login collection
  plant <collection> <account> <hex>  a new item with replace=false; prints its object path
  search <account>                    prints `unlocked <path>` and `locked <path>` lines
  marks                               prints `unlocked <path>` and `locked <path>` lines of the store marks
  plant-mark <collection> <tag>       a new store mark with replace=false and an empty secret; prints its path
  count                               prints how many items of this application the store holds
  read <path>                         prints the value of an unlocked item in hex
  describe <path>                     prints the sorted attributes and the label of an item
  overwrite <path> <hex>              replaces the value of an item
  delete <path>                       deletes an item, as another program would

The first keyring call of a command follows the protocol of the adapter (ADR 0008 section 2.7 Create):
gnome-keyring 42.1 makes the record of a caller from an idle callback after its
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
PROBE_SERVICE = "pigeon-swarm-start-probe"
LOGIN_PASSWORD = b"pigeon-test-login"
KEYRING_NAME_PREFIX = "gnome-keyring-d"  # /proc/<pid>/comm keeps 15 bytes
WAIT_SECONDS = 10
RACE_REPEATS = 2  # the bound of the adapter, crates/platform/src/keystore/secret_service/bus/first_call.rs
RACE_PAUSE_SECONDS = 0.05  # RACE_PAUSE there
UNKNOWN_METHOD = "org.freedesktop.DBus.Error.UnknownMethod"
NO_REPLY = "org.freedesktop.DBus.Error.NoReply"
SESSION_INTERFACE = "org.freedesktop.Secret.Session"
CALL_TIMEOUT_SECONDS = WAIT_SECONDS  # dbus-python waits 25 s by default, longer than the bound of the start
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
    """Where the daemon's stderr goes: a file in the session home, at the default log level.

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
    environment.pop("G_MESSAGES_DEBUG", None)  # debug output would hold more than the default log level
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
    wait_until_it_answers(bus, login)


def bounded(what, send):
    """send(timeout), a bus call of the start probe: a call that gets no reply in time raises TimeoutError."""
    try:
        return send(CALL_TIMEOUT_SECONDS)
    except dbus.exceptions.DBusException as error:
        if error.get_dbus_name() != NO_REPLY:
            raise
        raise TimeoutError(f"the keyring did not answer {what} within {CALL_TIMEOUT_SECONDS} s") from error


def probe_proxy(bus, path, interface):
    """An object of the keyring for the start probe, without the introspection call, which has no bound of its own.

    dbus-python introspects an object on its first call and waits 25 s for it, so a stalled keyring would
    show as a stall of 25 s and not as a call of the probe. Every probe call is typed, so none needs it.
    """
    return dbus.Interface(bus.get_object(SERVICE, path, introspect=False), interface)


def login_is_unlocked(bus):
    login = probe_proxy(bus, LOGIN_PATH, PROPERTIES_INTERFACE)
    locked = bounded(
        "a read of the login collection", lambda timeout: login.Get(COLLECTION_INTERFACE, "Locked", timeout=timeout)
    )
    return not locked


def wait_until_it_answers(bus, login):
    """Returns once the daemon answers what the first calls of a client ask of it, or raises.

    A name owner and a default collection are not enough: a test then makes its first store call
    on a connection of its own, which the adapter bounds at two seconds, and a daemon still busy with the
    first work of its new login collection (the unlock, the first write of its file) can miss that bound
    on a loaded machine, so the test fails with Temporary(ServiceInterrupted) before it tests anything.
    The probe runs that first work here, under a bound of its own that names what did not answer: the login
    collection is unlocked, a search answers, and one item is written and deleted again (both only with a login
    collection: a start with --no-login has neither an unlock nor a collection to write to). The item has a
    service of its own (PROBE_SERVICE), which no test counts or lists, and nothing of it stays. The seconds
    it took go to stderr, which a failed test shows.
    """
    started = time.monotonic()
    service = probe_proxy(bus, SERVICE_PATH, SERVICE_INTERFACE)
    bounded(
        "the first call",
        lambda timeout: first_keyring_call("ReadAlias", lambda: service.ReadAlias("default", timeout=timeout)),
    )
    if login:
        wait_until(lambda: login_is_unlocked(bus), "the login collection stayed locked")
    attributes = dbus.Dictionary({"service": APPLICATION}, signature="ss")
    bounded("a search", lambda timeout: service.SearchItems(attributes, timeout=timeout))
    algorithm_input = dbus.String("", variant_level=1)
    opened = bounded("a session", lambda timeout: service.OpenSession("plain", algorithm_input, timeout=timeout))
    session = opened[1]
    if login:
        write_and_delete_a_probe_item(bus, session)
    closing = probe_proxy(bus, session, SESSION_INTERFACE)
    bounded("the close of the session", lambda timeout: closing.Close(timeout=timeout))
    print(f"control: keyring answers {time.monotonic() - started:.2f} s after its default collection", file=sys.stderr)


def write_and_delete_a_probe_item(bus, session):
    properties = dbus.Dictionary(
        {
            "org.freedesktop.Secret.Item.Label": dbus.String("start probe", variant_level=1),
            "org.freedesktop.Secret.Item.Attributes": dbus.Dictionary(
                {"service": PROBE_SERVICE}, signature="ss", variant_level=1
            ),
        },
        signature="sv",
    )
    login = probe_proxy(bus, LOGIN_PATH, COLLECTION_INTERFACE)
    secret = secret_of(session, b"probe")
    item, prompt = bounded(
        "the write of the probe item", lambda timeout: login.CreateItem(properties, secret, False, timeout=timeout)
    )
    if str(prompt) != "/" or str(item) == "/":
        raise RuntimeError("the start probe asked for a prompt")
    planted = probe_proxy(bus, item, ITEM_INTERFACE)
    prompt = bounded("the delete of the probe item", lambda timeout: planted.Delete(timeout=timeout))
    if str(prompt) != "/":
        raise RuntimeError("deleting the start probe asked for a prompt")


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
