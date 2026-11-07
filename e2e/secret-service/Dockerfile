# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-only
# The Secret Service sidecar of the F04 flow (card PS-023; holder SL-HOLD-PS959 S1 to S7, ADR 0008
# section 2.3 rule 5 (d)): `dbus-daemon` and `gnome-keyring-daemon` as uid 65532, the uid of the
# distroless CLI image, so the T1 adapter's peer check (the bus peer must be the CLI's own uid) accepts
# the bus. A TEST IMAGE: it is never published and nothing in it is a product artifact; the CLI image
# stays distroless and unchanged. There is no fake keyring: the daemons are the Debian packages.
#
# The build context is this directory; the oracle (`tools/dev/secret-service/control.py`, which plants,
# reads, overwrites and locks items past the adapter) comes in as the named context `oracle`:
#
#   docker build --build-context oracle=tools/dev/secret-service \
#     -f e2e/secret-service/Dockerfile -t pigeon-e2e-secret-service:e2e e2e/secret-service
#
# e2e/flows/f04_unlock_with_factor/ does exactly that. The base is pinned by digest (debian:bookworm-slim).
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

ENV DEBIAN_FRONTEND=noninteractive
# The Debian package can leave gnome-keyring-daemon with `cap_ipc_lock+ep`; the sidecar runs with every
# capability dropped and `no-new-privileges`, which makes such a file refuse to execute (EPERM), so a
# capability comes off when it is there, and the check after it holds either way (as in
# tools/dev/wasm/Dockerfile).
RUN apt-get update \
 && apt-get install -y --no-install-recommends dbus gnome-keyring python3 python3-dbus libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && { test -z "$(getcap /usr/bin/gnome-keyring-daemon)" || setcap -r /usr/bin/gnome-keyring-daemon; } \
 && test -z "$(getcap /usr/bin/gnome-keyring-daemon)" \
 && gnome-keyring-daemon --version \
 && dbus-daemon --version \
 && python3 -I -c 'import dbus'

# uid 65532 needs a password entry: dbus-daemon answers no client whose uid it cannot look up. The
# runtime directory of the bus and the keyring home are owned by that uid, so a fresh named volume
# mounted on either inherits the ownership (the same trick as /profile in e2e/cli/Dockerfile).
RUN groupadd --gid 65532 keyring \
 && useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp/keyring-home --shell /usr/sbin/nologin keyring \
 && install -d -m 0700 -o 65532 -g 65532 /run/user/65532 /keyring-home

COPY --from=oracle control.py /opt/oracle/control.py
COPY session.conf /etc/pigeon-secret-service/session.conf
COPY sidecar.py /opt/sidecar/sidecar.py
RUN chmod 0644 /opt/oracle/control.py /etc/pigeon-secret-service/session.conf /opt/sidecar/sidecar.py

USER 65532:65532
VOLUME ["/run/user/65532", "/keyring-home"]
# Ready when the sidecar wrote its ready file (python3 reads it; the image has no shell tools to spare).
HEALTHCHECK --interval=2s --timeout=3s --retries=30 --start-period=2s \
  CMD ["python3", "-I", "-c", "import os, sys; sys.exit(0 if os.path.exists('/tmp/sidecar-ready') else 1)"]
ENTRYPOINT ["python3", "-I", "/opt/sidecar/sidecar.py"]
