# SPDX-License-Identifier: AGPL-3.0-only
# Derived image for the wasm test stage (`just wasm`, a stage of `just ci`; card
# PS-068, ADR 0005 section 2.2 gate G1). On top of the pinned ./dev toolchain
# image it adds what `cargo test --target wasm32-unknown-unknown` needs to run:
# Node 22 (copied from the official image, pinned by digest), headless Chromium
# with its driver, and `wasm-bindgen-test-runner` at the version Cargo.lock
# names. The main image is not edited, so nobody rebuilds the main image (the
# whole image chain builds cold in 8.1 minutes, measured 2026-11-11: main image
# 251 s, keylint 70 s, this one 62 s, refactor 71 to 103 s; AGENTS.md, Toolchain).
# Built only by tools/dev/wasm/image.sh, which
# passes BASE (the ./dev image tag, itself built from a digest-pinned Rust image)
# and WASM_BINDGEN_VERSION (read from Cargo.lock: the runner must equal the
# `wasm-bindgen` crate, or the test fails with a schema mismatch).
#
# Node: node:22-bookworm
#   index digest sha256:63538dfe497cc29dfafdda25ada09b46db68a3f4cc205abf1f5d6bf0913f3384
#   (resolved 2026-10-22, Node 22.23.4; Debian's own nodejs 18 crashes V8 on the
#   libsignal wasm module, spike S1 section "Failures found outside libsignal").
# Chromium and chromedriver come from Debian bookworm's own packages (version
# printed at the start of every run). They are the one input that is not pinned
# by hash: bookworm-security replaces the old package, so an exact version pin
# would stop building within weeks.
# To bump Node: docker buildx imagetools inspect node:22-bookworm, then change
# NODE_IMAGE; the image tag changes with the file hash.
# No tag on purpose: building without --build-arg BASE fails (there is no such image).
ARG BASE=pigeon-dev
ARG NODE_IMAGE=node:22-bookworm@sha256:63538dfe497cc29dfafdda25ada09b46db68a3f4cc205abf1f5d6bf0913f3384
FROM ${NODE_IMAGE} AS node

FROM ${BASE}
ARG WASM_BINDGEN_VERSION
USER root
# The keylint base, when selected, carries the pinned analysis nightly whose toolchain
# stage requires wasm32-unknown-unknown. Install the target for every toolchain of the
# base, so a base rebuilt under an unchanged tag cannot leave this image without it.
RUN set -eu; \
    for toolchain in $(rustup toolchain list | awk '{print $1}'); do \
      rustup "+$toolchain" target add wasm32-unknown-unknown; \
      rustup "+$toolchain" target list --installed | grep -qx 'wasm32-unknown-unknown' \
        || { echo "dev: the $toolchain toolchain lacks the wasm32-unknown-unknown target" >&2; exit 1; }; \
    done \
 && chmod -R a+rX /usr/local/rustup
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium chromium-driver \
 && rm -rf /var/lib/apt/lists/*
# `wasm-bindgen-test-runner` is in this package. The cache mounts keep downloaded
# crates between builds; the build output goes to a throwaway directory, because
# the base image sets CARGO_TARGET_DIR=/target and a layer must not carry it.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    test -n "${WASM_BINDGEN_VERSION}" \
 && CARGO_TARGET_DIR=/tmp/wasm-bindgen-cli-build \
    cargo install --locked "wasm-bindgen-cli@${WASM_BINDGEN_VERSION}" \
 && rm -rf /tmp/wasm-bindgen-cli-build \
 && wasm-bindgen --version && wasm-bindgen-test-runner --version
# The stage `secret-service` (PS-839, ADR 0008 section 2.3 rule 5 (d)): `dbus` and `gnome-keyring` are test
# daemons of this image only, never a dependency of a product or of the main image; `python3-dbus` is the
# oracle of tools/dev/secret-service/control.py. The Debian package can leave gnome-keyring-daemon with
# `cap_ipc_lock+ep`, and `no-new-privileges` of ./dev makes such a file refuse to execute (EPERM), so a capability
# comes off when it is there, and the check after it holds either way.
RUN apt-get update \
 && apt-get install -y --no-install-recommends dbus gnome-keyring python3-dbus libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && { test -z "$(getcap /usr/bin/gnome-keyring-daemon)" || setcap -r /usr/bin/gnome-keyring-daemon; } \
 && test -z "$(getcap /usr/bin/gnome-keyring-daemon)" \
 && gnome-keyring-daemon --version \
 && dbus-run-session -- true \
 && python3 -I -c 'import dbus'
# A listener of another uid for the case `a_socket_of_another_uid_gets_no_bytes` (holder case D27): a socket
# file and an abstract name that any process can reach, and a world-readable count of the bytes received. It
# serves one connection at a time, reading to the end, so a byte sent after a closed connection is counted
# after everything that connection sent. Inline, so that the image tag, a hash of this file, covers it.
COPY <<'EOF' /usr/local/bin/pigeon-foreign-uid-listener.py
import os
import select
import socket

DIRECTORY = "/tmp/pigeon-foreign-uid"
ABSTRACT_NAME = "pigeon-foreign-uid-bus"


def publish(count):
    temporary = f"{DIRECTORY}/bytes.new"
    with open(temporary, "w", encoding="ascii") as file:
        file.write(str(count))
    os.chmod(temporary, 0o644)
    os.replace(temporary, f"{DIRECTORY}/bytes")


def listening(address):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(address)
    listener.listen(16)
    return listener


os.makedirs(DIRECTORY, mode=0o755, exist_ok=True)
at_path = listening(f"{DIRECTORY}/bus")
os.chmod(f"{DIRECTORY}/bus", 0o777)
at_name = listening("\0" + ABSTRACT_NAME)
total = 0
publish(total)
while True:
    ready, _, _ = select.select([at_path, at_name], [], [])
    for listener in ready:
        connection, _ = listener.accept()
        with connection:
            while True:
                received = connection.recv(65536)
                if not received:
                    break
                total += len(received)
                publish(total)
EOF
# The entrypoint is the base image's: it starts as root and drops to the caller's
# uid/gid (DEV_UID/DEV_GID), so Node and Chromium never run as root. This one first
# names the caller's uid in the container's /etc/passwd (dbus-daemon answers no client
# of a uid it cannot look up, and the host uid has no entry here), then starts the
# listener above under a uid of its own, and waits until it is up.
COPY <<'EOF' /usr/local/bin/pigeon-test-entrypoint
#!/bin/sh
set -eu
foreign_uid=64999
if [ "${DEV_UID:-0}" != 0 ] && ! getent passwd "$DEV_UID" >/dev/null; then
  echo "pigeon-dev:x:$DEV_UID:${DEV_GID:-$DEV_UID}::/tmp/dev-home:/bin/sh" >>/etc/passwd
fi
if [ "${DEV_UID:-0}" != "$foreign_uid" ]; then
  setpriv --reuid="$foreign_uid" --regid="$foreign_uid" --clear-groups \
    python3 -I /usr/local/bin/pigeon-foreign-uid-listener.py </dev/null >/dev/null 2>&1 &
  waited=0
  until [ -e /tmp/pigeon-foreign-uid/bytes ] || [ "$waited" -ge 100 ]; do
    sleep 0.05
    waited=$((waited + 1))
  done
fi
exec /usr/local/bin/dev-entrypoint "$@"
EOF
RUN chmod 0755 /usr/local/bin/pigeon-test-entrypoint \
 && chmod 0644 /usr/local/bin/pigeon-foreign-uid-listener.py
ENTRYPOINT ["/usr/local/bin/pigeon-test-entrypoint"]
