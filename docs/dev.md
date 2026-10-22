<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Developing without installing anything: `./dev`

The host has no Rust, no `just`, no `protoc`. Every build, test and lint runs
inside one pinned Docker image through the `./dev` script at the repo root.
Only Docker is needed on the host (arm64 and amd64 both work).

## Use

```sh
./dev cargo --version            # run any command in the container
./dev just --version
./dev cargo build --locked
./dev cargo nextest run
./dev just ci                    # from PS-010 onward
./dev reuse lint
./dev bash                       # interactive shell (TTY allocated automatically)
```

What `./dev <cmd...>` does:

- Builds the image if missing. The tag is `pigeon-dev:<first 12 hex of sha256
  over tools/dev/Dockerfile + tools/dev/entrypoint.sh>`, so editing either
  file builds a new image on the next call (old ones stay until cleaned).
- Mounts the repo at `/w` and starts in the matching subdirectory:
  `cd crates/core && ../../dev cargo test` runs in `/w/crates/core`.
- Persistent named volumes (shared by every run, survive container exit):

  | Volume | Mounted at | Holds |
  | --- | --- | --- |
  | `pigeon-cargo-registry` | `/usr/local/cargo/registry` | downloaded crates and index |
  | `pigeon-cargo-git` | `/usr/local/cargo/git` | git dependencies (libsignal) |
  | `pigeon-target` | `/target` (`CARGO_TARGET_DIR`) | build artifacts |

- Runs as your uid/gid, so files created in the repo are not root-owned. (The
  container starts as root only to re-own the three volumes, then drops
  privileges with `setpriv`.)
- Starts the container with `--security-opt no-new-privileges`: setuid/setgid
  binaries inside cannot regain privileges (`NoNewPrivs: 1` in
  `/proc/self/status`). Dropping root still works, since it only gives up
  privileges.
- Sets git's `safe.directory` to `/w` only (via `GIT_CONFIG_*` env vars), not
  `*`. Git in the container trusts the mounted repo and nothing else.
- Allocates a TTY only when stdin and stdout are terminals; pipes and CI work.
  The exit code of the command is the exit code of `./dev`.
- Sets `CARGO_BUILD_JOBS=4` by default: the Docker VM has only about 3.9 GiB of
  RAM and more parallel rustc jobs (libsignal, cargo-deny) get OOM-killed.
  Override per call: `CARGO_BUILD_JOBS=2 ./dev cargo build`, or raise it if you
  gave Docker Desktop more memory.
- Sets `CARGO_PROFILE_DEV_DEBUG` and `CARGO_PROFILE_TEST_DEBUG` to
  `line-tables-only` by default (full debuginfo made libp2p builds get
  OOM-killed in the small Docker VM; backtraces still show file and line).
  Override per call when you need a debugger with variables:
  `CARGO_PROFILE_DEV_DEBUG=2 ./dev cargo build`.
- Slow cargo builds (cold libsignal/libp2p, cargo-deny): run them in the
  background and poll, instead of blocking a terminal or tool call with a
  timeout: `./dev cargo build --locked > /tmp/build.log 2>&1 &`, then
  `tail /tmp/build.log` (with the Bash tool, use `run_in_background`). Use a
  per-card `DEV_VOL_TARGET` so parallel builds do not wait on one lock.
- `PATH` includes `/usr/local/cargo/bin` in plain and login shells
  (`./dev bash -lc 'cargo --version'` works).
- Passes through `RUST_BACKTRACE`, `RUST_LOG`, `CARGO_TERM_COLOR` when set.

Because `CARGO_TARGET_DIR` is a volume, build output is **not** in `./target`
on the host. To get a binary out, copy it: `./dev cp /target/debug/x ./x`, or
use `cargo install --path ... --root .`.

Volume names (override per call, for parallel work or throwaway tests):

| Variable | Default | Volume for |
| --- | --- | --- |
| `DEV_VOL_TARGET` | `pigeon-target` | `/target` (build artifacts) |
| `DEV_VOL_REGISTRY` | `pigeon-cargo-registry` | `/usr/local/cargo/registry` |
| `DEV_VOL_GIT` | `pigeon-cargo-git` | `/usr/local/cargo/git` |
| `DEV_IMAGE_REPO` | `pigeon-dev` | image repository name (not a volume) |

Convention: one target volume per card, so parallel builds do not fight over
one `/target` lock: `DEV_VOL_TARGET=pigeon-target-ps071 ./dev cargo build`.
Share the registry and git volumes (they only cache downloads). The overrides
also apply to `@clean`, so `DEV_VOL_TARGET=pigeon-target-ps071 ./dev @clean`
removes only that card's volume.

Options (environment variables):

- `DEV_PLATFORM=linux/amd64 ./dev ...` forces a platform (default: host native;
  uses emulation on arm64, slow). It gets its own image tag.
- `DEV_DOCKER_ARGS="-p 8080:8080"` appends extra `docker run` arguments. For
  tasks that need Docker itself (node image, e2e), add
  `-v /var/run/docker.sock:/var/run/docker.sock`; this is not on by default.

- `DEV_SCRATCH=<host dir> ./dev ...` mounts that directory **read-only** at
  `/scratch` in the container, so reviewers can hand probe files to the
  toolchain without base64-ing them into `sh -c` and without writing into the
  repo. It is never mounted read-write (there is no option for it), and needs
  no image rebuild. `./dev` exits non-zero with a `dev: DEV_SCRATCH ...` error
  when the value is empty, missing, not a directory, inside the repo (symlinks
  are resolved), or contains `:` or `,`. Unset, nothing changes.
  Example: `DEV_SCRATCH=$PWD/../probes ./dev sh /scratch/probe.sh`. Output goes
  to `/target` or `/tmp`, not `/scratch`. Self-test:
  `bash tools/dev/scratch-mount-selftest.sh` (docker-free; add
  `SCRATCH_SELFTEST_DOCKER=1` for one real run proving write is refused).

## CI recipes

`./dev just ci` runs every stage and prints one PASS/FAIL line each. Run a
stage alone while iterating:

| Recipe | Checks |
| --- | --- |
| `./dev just guards` | Architecture rules of spec section 2.2 (crate graph, ADR 0004): the guard tool's own tests, then the real workspace |
| `./dev just deny` | `cargo deny`: licences compatible with AGPL-3.0-only, RustSec advisories, duplicate versions, sources (`deny.toml`) |
| `./dev just reuse` | REUSE 3.3 compliance of the repository (`tools/guards/reuse-lint.sh`: scope list, negative controls; `e2e/artifacts` and `e2e/.cache` are left out) |
| `./dev just flows` | Flow registry `docs/flows.yaml` against `e2e/` (spec section 7.4), no generated output in the tree, Markdown and HTML links resolve (`site/*.html`: local `href`/`src` targets exist, `#fragments` match an `id`; external `<a href="https://...">` links are allowed, never fetched), no Spanish or unknown file types in README, docs and `site/` (`site/` is a required scope), `site/check_site.py` static checks; the checkers' unit tests run first |
| `just clean-clone-ci` | Host only (needs git and Docker): copies the files `git ls-files --cached --others --exclude-standard` lists (tracked plus untracked-not-ignored, so it works before the first commit) into `/tmp/pigeon-clean-clone.XXXXXX`, runs `./dev just ci` there, removes the clone and exits with the CI exit code. Catches a CI that only passes because of ignored or studio-only files. Without `just` on the host: `bash tools/dev/clean-clone-ci.sh`. Inside `./dev` git cannot see the worktree, so the script stops with an explicit message instead of copying everything. `CLEAN_CLONE_KEEP=1` keeps the clone; the cargo volumes are shared with the working tree unless `DEV_VOL_TARGET` says otherwise. Its self-test (host, git only): `bash tools/dev/clean-clone-ci-selftest.sh` |
| `just public-api <package>` | Host only (needs Docker). Prints the public API of one crate, one item per line, sorted, for a before/after diff of a refactor: `just public-api pigeon-crypto > before.txt`, refactor, `just public-api pigeon-crypto > after.txt`, `diff before.txt after.txt` (empty = same API). Uses `cargo-public-api` 0.52.0 and `nightly-2026-10-01` (rustdoc JSON is nightly-only), both pinned in `tools/refactor/Dockerfile`, a derived image built on first use on top of the `./dev` image (main image untouched; first build takes several minutes). Build output goes to its own volume `pigeon-target-refactor`. Without `just`: `bash tools/refactor/public-api.sh <package>`. `PUBLIC_API_ARGS` overrides the default `--omit blanket-impls,auto-trait-impls` |
| `just loc [--strict] [--limit N] [dir ...]` | Non-test lines per Rust file under `crates/` and `apps/`, largest first; files over 400 are marked `OVER 400` (`--strict` exits 1 on them). Blank lines and test code (`#[cfg(test)]` items, files they declare, `tests/` and `benches/` directories) are not counted; comments are. A parse problem or an empty scan is an error, never a zero. Tests run in `just flows` (`tools/refactor/test_loc.py`) |
| `just flows-board` | Studio-only (needs `./kw` and the board). Same registry check with the live board. Host only: the board server (http://127.0.0.1:4748) is not reachable from `./dev`. Without `just` on the host: `./kw list --json \| python3 -B tools/flows/check_flows.py --kw-json -` |

## Studio-only folders (not in git)

The project is built by an agent studio whose working material lives next to the
product code on disk but is not part of the repository. `.gitignore` excludes it:

| Path | What it is |
| --- | --- |
| `.studio/`, `.claude/`, `AGENTS.md`, `CLAUDE.md` | Role definitions, exported agent files and the studio handbook |
| `planning/` | Task backlog and the live board state |
| `kw`, `kw.cmd`, `studio`, `studio.cmd`, `tools/kanban/`, `tools/studio/` | Board command line, launcher and the board server |
| `internal/` | Spike reports, retrospectives, gates, plans |
| `spikes/` | Throwaway spike code; never imported by product crates |

A clean clone has none of them and `./dev just ci` passes there. The checks that
look at studio material adapt:

- `tools/flows/check_studio_paths.py` prints `SKIP` and passes when none of its
  studio files exist. If some exist and others are missing, or any is broken, it fails.
- `check_links.py` and `check_language.py` skip `internal/` with a printed note when
  it is absent, and scan it in full when it is present.
- `tools/guards/reuse-lint.sh` leaves `internal/` and `spikes/` out of the REUSE
  scope, as it does the other studio entries.

Product documentation under `docs/` must stand alone: it never links to
`internal/` or `spikes/`. Where an ADR cites a spike, it names the spike and says
the report is studio-internal.

## What is in the image

Base `rust:1.99.1-bookworm` pinned by digest (see the header of
`tools/dev/Dockerfile`), plus: clippy, rustfmt, llvm-tools, target
`wasm32-unknown-unknown`, protoc (Debian 3.21.12), clang, cmake, lld, golang,
pkg-config (for libsignal's native builds), and:

| Tool | Version |
| --- | --- |
| just | 1.59.0 |
| cargo-nextest | 0.9.149 |
| cargo-deny | 0.20.2 |
| cargo-llvm-cov | 0.9.1 |
| reuse | 6.2.0 (Python venv at `/opt/reuse`) |

The toolchain in the image is the only one installed, and
`RUSTUP_AUTO_INSTALL=0` is set. If a `rust-toolchain.toml` names a different
version, cargo fails fast with "toolchain ... is not installed" instead of
silently downloading it on every run. Fix it by bumping the image (below) and
keeping `rust-toolchain.toml` equal to the Dockerfile version.

## Rebuild / bump versions

```sh
./dev @image     # print the tag the current Dockerfile maps to
./dev @build     # force a (re)build of that tag
```

To bump Rust or a tool: edit `tools/dev/Dockerfile` (new base digest from
`docker buildx imagetools inspect rust:<ver>-bookworm`, new `cargo install`
versions), then run any `./dev` command; the new hash builds a new image.
The cargo tools compile from source: a cold build takes several minutes;
later builds reuse BuildKit cache mounts and unchanged layers.

## Clean

```sh
./dev @clean          # drop the build-artifact volume ($DEV_VOL_TARGET, default pigeon-target)
./dev @clean --volumes  # also the registry and git volumes ($DEV_VOL_REGISTRY, $DEV_VOL_GIT); no image is touched
./dev @clean --all      # --volumes plus old pigeon-dev images
```

`@clean --volumes` removes exactly the three volumes named by `DEV_VOL_TARGET`,
`DEV_VOL_REGISTRY` and `DEV_VOL_GIT` (defaults or overrides) and never an
image. It is the safe form for throwaway names. An unknown option is an error.

`@clean --all` never removes the active image (`./dev @image`): the next
`./dev ...` does not rebuild. It removes only other `pigeon-dev:*` tags (older
Dockerfile/entrypoint hashes, other platforms), and docker refuses to remove
one a container is using. It refuses to remove a volume that a running
container uses (docker reports it in use). The registry/git volumes are shared
with anything else that mounts them; cleaning them only costs a re-download.
While other agents work, do not run `@clean --volumes` or `@clean --all`
against the default volumes; use the cold-start recipe below with throwaway
names.

### Cold-start recipe (QA, no impact on shared volumes)

Runs the whole flow from empty volumes, with names nobody else uses. The image
is shared and stays.

```sh
export DEV_VOL_TARGET=qa-tmp-target DEV_VOL_REGISTRY=qa-tmp-reg DEV_VOL_GIT=qa-tmp-git
./dev cargo --version                       # volumes are created empty on first use
(cd tools/dev/selftest && time ../../../dev cargo build --locked)   # cold: downloads + compiles
(cd tools/dev/selftest && time ../../../dev cargo build --locked)   # warm: much faster
./dev @clean --volumes                      # removes only the three qa-tmp-* volumes, no image
docker volume ls | grep qa-tmp || echo "no qa-tmp volumes left"
docker image inspect "$(./dev @image)" >/dev/null && echo "image kept"
./dev cargo --version                       # prints at once, no "building ..."
./dev @clean --volumes                      # that run recreated the empty volumes: drop them
unset DEV_VOL_TARGET DEV_VOL_REGISTRY DEV_VOL_GIT
```

Pass: the second build is much faster than the first, `no qa-tmp volumes left`
and `image kept` print, and `cargo --version` shows no `dev: building` line.
Any `./dev` call, even `cargo --version`, creates the named volumes again, so
the final `@clean --volumes` is part of the recipe. If a step fails midway, remove
leftovers with `docker volume rm qa-tmp-target qa-tmp-reg qa-tmp-git`.

## Self-test (cache check)

`tools/dev/selftest/` is a throwaway crate (one dependency). Time it twice:

```sh
cd tools/dev/selftest
time ../../../dev cargo build --locked   # cold: downloads and compiles
time ../../../dev cargo build --locked   # warm: must be much faster
```

## Docker from ./dev, node image and e2e (PS-013)

The `./dev` image has no Docker CLI and, by default, no Docker socket. The node
image and the multi-node e2e harness need Docker (`Dockerfile`, `.dockerignore`,
`e2e/`; details in `e2e/README.md`).

**Recommended: run them from the host shell.** Docker is already on the host
and nothing is mounted into a container:

```sh
docker build -t pigeon-node:dev .      # node image (multi-stage, pinned bases, uid 65532, read-only except /data)
e2e/harness/run.sh                     # build, up (4 nodes + DHT + tcpdump), check, pcap, down
E2E_NODES=6 e2e/harness/run.sh         # 1..6 nodes; E2E_KEEP=1 leaves the stack up
e2e/harness/selftest.sh                # docker-free check of the harness matchers (run.sh runs it first)
e2e/harness/selftest.sh --control      # planted-bug control: must FAIL (exit 1); run.sh requires that too
```

**Opt-in: Docker inside `./dev`** (`DEV_DOCKER_ARGS`), so `just e2e` works:

```sh
DEV_DOCKER_ARGS="$(e2e/harness/dev-docker.sh args)" ./dev just e2e
DEV_DOCKER_ARGS="$(e2e/harness/dev-docker.sh args)" ./dev docker ps
```

`dev-docker.sh args` extracts a Linux `docker` CLI plus the `compose` and
`buildx` plugins from the pinned image `docker:29-cli@sha256:5e6baf67...` into
`e2e/.cache/docker-cli/` (the host binary may not be Linux code), and prints
the arguments: the host socket at `/var/run/docker.sock`, the three binaries
read-only, and `-e DEV_GID=<socket group>`. The group matters because `./dev`
drops to your uid with `--clear-groups` and the socket is `root:root 0660`
inside Docker Desktop's VM; the later `-e DEV_GID` wins over `./dev`'s own.
Consequences: files created in the repo by that run have that group (no visible
change on macOS); the `/w` repo path must not contain spaces (`./dev` splits
`DEV_DOCKER_ARGS` on spaces). `tools/dev/Dockerfile` and `entrypoint.sh` (the
image hash) are untouched.

**Risk: the Docker socket is root-equivalent.** Any process in that `./dev`
container can start privileged containers, mount any host path and read every
volume of the Docker VM. Use the passthrough only for `just e2e` on your own
machine, never with untrusted code or in a shared agent session; the compile,
lint and test recipes need none of it. The e2e `tcpdump` sidecar also runs in
the VM's network namespace with `NET_RAW` (+ `SETUID`/`SETGID`; no `NET_ADMIN`).

`just e2e` is the last recipe of the `justfile` and calls `e2e/harness/run.sh`;
it works from a clean checkout with one command (the harness builds the node
image first). Outputs land in `e2e/artifacts/<run>/` (pcap, logs, the full
`docker build --progress=plain` log, and the stderr of every guarded
command; `E2E_ARTIFACTS=<dir>` moves them). Only one e2e run at a time (fixed
project, network and subnet).
