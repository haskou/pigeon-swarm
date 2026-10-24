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
./dev just ci                    # the full local gate
./dev just reuse                 # license headers (do not run plain `reuse lint`)
./dev bash                       # interactive shell (TTY allocated automatically)
```

What `./dev <cmd...>` does:

- Builds the image if missing. The tag is `pigeon-dev:<first 12 hex of sha256
  over tools/dev/Dockerfile + tools/dev/entrypoint.sh + tools/dev/requirements.txt
  + tools/dev/requirements-build.txt>`, so editing any of them builds a new
  image on the next call (old ones stay until cleaned).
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
  separate `DEV_VOL_TARGET` per task so parallel builds do not wait on one lock.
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

Convention: one target volume per task or branch, so parallel builds do not fight over
one `/target` lock: `DEV_VOL_TARGET=pigeon-target-feature-x ./dev cargo build`.
Share the registry and git volumes (they only cache downloads). The overrides
also apply to `@clean`, so `DEV_VOL_TARGET=pigeon-target-feature-x ./dev @clean`
removes only that task's volume.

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

- **Free-disk guard.** The Docker VM has one disk (about 80 GiB) shared by the
  target volumes, the cargo volumes, images and the build cache. When it fills
  up, a build dies in the middle with `No space left on device` or
  `tar: No space left on device`. Before any command that has `cargo` or `just`
  in it (`./dev cargo test`, `./dev just ci`, `./dev env X=1 cargo ...`,
  `./dev sh -c "cargo ..."`), `./dev` runs `df -Pk` on the filesystem that holds
  the target volume (one throwaway container from the dev image, no pull, the
  volume mounted read-only, about 0.3 s) and stops with exit 1 when less than
  **`DEV_MIN_FREE_GB` GiB** (default **10**) are free. Other commands are not
  checked. 10 GiB is one cold workspace build (3 to 6 GiB in the target volume,
  plus linker temporaries) with room for a second build that is already
  running. The message shows the free figure and what to do: list the target
  volumes (`docker volume ls -q --filter name=pigeon-target`), list the Done
  cards (`./kw list --status done`), and remove only the volumes of your own
  finished cards (`docker volume rm pigeon-target-<card>`). Never use
  `./dev @clean --all` or `docker system prune` on the shared daemon.
  `DEV_MIN_FREE_GB=<n>` changes the threshold for one run; `0` switches the
  check off. A value that is not a whole number, or `df` output that cannot be
  parsed, or a Docker that cannot run the probe, also stops the command with a
  message (a broken check never passes silently). Code: `tools/dev/disk-guard.sh`.
  Self-test with a planted-bug control (fake `df` output, docker-free):
  `bash tools/dev/disk-guard-selftest.sh`.

## CI recipes

`./dev just ci` runs every stage and prints one PASS/FAIL line each. Run a
stage alone while iterating:

| Recipe | Checks |
| --- | --- |
| `./dev just guards` | Architecture rules of spec section 2.2 (crate graph, ADR 0004): the guard tool's own tests, then the real workspace |
| `./dev just deny` | `cargo deny`: licences compatible with AGPL-3.0-only, RustSec advisories, duplicate versions, sources (`deny.toml`) |
| `./dev just shellcheck` | Shell lint: the pinned `shellcheck` over `dev` and every shell script under `e2e/` and `tools/` (see "Shell lint" below); the stage's own tests, with planted bad scripts, run first |
| `./dev just reuse` | REUSE 3.3 compliance of the repository (`tools/guards/reuse-lint.sh`: scope list, negative controls; `e2e/artifacts` and `e2e/.cache` are left out) |
| `./dev just wasm` | Crypto on the web target (ADR 0005 gate G1): `cargo test --target wasm32-unknown-unknown -p pigeon-crypto` on Node 22 or later and in headless Chromium, with real libsignal cryptography. Runs in a derived image that `./dev` selects by itself (see "The wasm stage" below); the checks' own tests run first |
| `./dev just flows` | Flow registry `docs/flows.yaml` against `e2e/` (spec section 7.4), no generated output in the tree, Markdown and HTML links resolve (`site/*.html`: local `href`/`src` targets exist, `#fragments` match an `id`; external `<a href="https://...">` links are allowed, never fetched), no Spanish or unknown file types in README, CONTRIBUTING, SECURITY, docs, `design/` and `site/` (`site/` is a required scope; `.figcraft` and images are binary), no internal card ids in README, CONTRIBUTING, SECURITY and the top-level `docs/*.md` (`check_card_ids.py`), `site/check_site.py` static checks; the checkers' unit tests run first |
| `just clean-clone-ci` | Host only (needs git and Docker): copies the files `git ls-files --cached --others --exclude-standard` lists (tracked plus untracked-not-ignored, so it works before the first commit) into `/tmp/pigeon-clean-clone.XXXXXX`, runs `./dev just ci` there, removes the clone and exits with the CI exit code. Catches a CI that only passes because of ignored or untracked files. Without `just` on the host: `bash tools/dev/clean-clone-ci.sh`. Inside `./dev` git cannot see the worktree, so the script stops with an explicit message instead of copying everything. `CLEAN_CLONE_KEEP=1` keeps the clone; the cargo volumes are shared with the working tree unless `DEV_VOL_TARGET` says otherwise. Its self-test (host, git only): `bash tools/dev/clean-clone-ci-selftest.sh` |
| `just public-api <package>` | Host only (needs Docker). Prints the public API of one crate, one item per line, sorted, for a before/after diff of a refactor: `just public-api pigeon-crypto > before.txt`, refactor, `just public-api pigeon-crypto > after.txt`, `diff before.txt after.txt` (empty = same API). Uses `cargo-public-api` 0.52.0 and `nightly-2026-10-01` (rustdoc JSON is nightly-only), both pinned in `tools/refactor/Dockerfile`, a derived image built on first use on top of the `./dev` image (main image untouched; first build takes several minutes). Build output goes to its own volume `pigeon-target-refactor`. Without `just`: `bash tools/refactor/public-api.sh <package>`. `PUBLIC_API_ARGS` overrides the default `--omit blanket-impls,auto-trait-impls` |
| `just loc [--strict] [--limit N] [dir ...]` | Non-test lines per Rust file under `crates/` and `apps/`, largest first; files over 400 are marked `OVER 400` (`--strict` exits 1 on them). Blank lines and test code (`#[cfg(test)]` items, files they declare, `tests/` and `benches/` directories) are not counted; comments are. A parse problem or an empty scan is an error, never a zero. Tests run in `just flows` (`tools/refactor/test_loc.py`) |

## The wasm stage

`just ci` ends with the stage `wasm` (`./dev just wasm` runs it alone). It checks
that `pigeon-crypto` works on `wasm32-unknown-unknown`, the target of the web
client (ADR 0005 section 2.2, gate G1): `tools/dev/wasm/wasm-test.sh` runs
`cargo test --locked --target wasm32-unknown-unknown -p pigeon-crypto --test
wasm_node` (Node 22 or later) and `--test wasm_browser` (headless Chromium through
`chromedriver`). Both files include the same three cases from
`crates/crypto/tests/wasm_cases/mod.rs`: a known-answer seed-to-identity vector, a
PQXDH session with messages both ways, and two prekey bundles that must differ
(the random source works). The stage fails when a run reports fewer passed cases
than the case file declares (one exact result line per run), so a runner that finds nothing cannot pass.
Each run's log must also prove where it ran: the browser run must print the runner's `Running headless tests in Chrome` line and the Node run must not, so a browser file whose `run_in_browser` call was commented out cannot report Chromium (BUG-001). Before the runs it checks the wiring: `wasm` is in `ci_stages`, and the browser file asks for the browser while the Node file does not. The self-test fails when `wasm-test.sh` stops calling any check of `checks.sh`.

The main image has neither Node nor Chromium, and editing it would rebuild
everyone's image, so these recipes run in a derived image,
`tools/dev/wasm/Dockerfile`, built on top of the main one:

- `./dev` switches to it by itself when the command is `just` followed by `ci` or
  `wasm` (`tools/dev/wasm/image.sh`, sourced by `./dev`); every other command keeps
  the main image. `DEV_WASM=1 ./dev <cmd>` forces it, `DEV_WASM=0` forbids it (the
  stage then stops with a message instead of skipping).
- First use builds it (about 4 minutes on top of the main image, because
  `wasm-bindgen-cli` compiles from source; the image is about 1.2 GB larger).
  The tag is `pigeon-dev-wasm:<12 hex>`, a hash of the Dockerfile, the main image
  tag and the wasm-bindgen version, so any of the three changing builds a new one.
  `DEV_WASM_IMAGE_REPO` renames the repository (throwaway tests).
- Pins: Node 22 is copied from `node:22-bookworm` by digest (22.23.4; Debian's
  Node 18 crashes V8 on the libsignal module, spike S1). The test runner is
  `wasm-bindgen-cli` at **the `wasm-bindgen` version in `Cargo.lock`**, read at build
  time, so a lockfile bump rebuilds the runner by itself and the two can never
  differ (a different runner fails with a schema mismatch); the stage also checks
  the equality. Chromium and `chromedriver` are Debian bookworm's packages and
  float with bookworm-security (an exact version would stop building within weeks);
  every run prints their versions.
- Non-root: the entrypoint is the main image's, so Node, Chromium and cargo run as
  your uid. Chromium runs with `--no-sandbox` (a container has no user namespace
  for its sandbox; the container is the sandbox). The browser options are written to a
  temp file and passed through `WASM_BINDGEN_TEST_WEBDRIVER_JSON`, so nothing is
  written into the repository.
- `getrandom` has no random source on `wasm32-unknown-unknown` by default. The
  entries in `crates/crypto/Cargo.toml` (`getrandom02` with `js`, `getrandom03` and
  `getrandom04` with `wasm_js`) are plain dependencies, no `[target]` table; without
  one of them the wasm build stops with a compile error. They are inert on native
  targets (the wasm-only crates they pull in are target-gated). After a libsignal
  bump check which versions the wasm graph has:
  `./dev cargo tree --target wasm32-unknown-unknown -p pigeon-crypto -i getrandom@<version>`.
- Docker-free self-test of the checks, with planted-bug controls:
  `bash tools/dev/wasm/selftest.sh` (also run by `just wasm` and `just ci-selftest`).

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
| reuse | 6.2.0 (Python venv at `/opt/reuse`, packages pinned by hash, see "Python modules") |
| shellcheck | 0.11.0 (upstream release binary, sha256 checked while the image builds) |

The toolchain in the image is the only one installed, and
`RUSTUP_AUTO_INSTALL=0` is set. If a `rust-toolchain.toml` names a different
version, cargo fails fast with "toolchain ... is not installed" instead of
silently downloading it on every run. Fix it by bumping the image (below) and
keeping `rust-toolchain.toml` equal to the Dockerfile version.

## Python modules

The image has two Python environments and nothing else: the system
interpreter has no `pip`, and `/usr/bin` is not writable for the caller, so a
module cannot be installed at run time.

| Environment | Python | Modules |
| --- | --- | --- |
| System `python3` (Debian 12) | 3.11.2 | The standard library only. This is what `just flows`, `tools/refactor/` and `site/check_site.py` run on, so those scripts must not import anything else (there is no PyYAML, for example) |
| `/opt/reuse` (venv, only for the `reuse` command, which is also linked into `/usr/local/bin`) | 3.11.2 | `attrs` 26.1.0, `boolean.py` 5.0, `click` 8.5.0, `Jinja2` 3.1.6, `license-expression` 30.4.4, `MarkupSafe` 3.0.4, `python-debian` 1.1.1, `python-magic` 0.4.27, `reuse` 6.2.0, `tomlkit` 0.15.2, and the venv's own `pip` 23.0.1 and `setuptools` 66.1.1 (from Debian's `python3-venv`, not from PyPI) |

`./dev /opt/reuse/bin/pip list` prints the second list. The venv is not on the
system interpreter's path: `import reuse` in `python3` fails.

How they are pinned: `tools/dev/requirements.txt` lists every package of the
venv, the transitive ones too, with the `sha256` of every release file
(`--generate-hashes`). The Dockerfile installs it with `pip install
--require-hashes --no-deps`, so a file that changed upstream, or a package
nobody listed, stops the image build. Two details:

- `reuse` 6.2.0 has no wheel for arm64 or for Python 3.11 (its only wheel is
  `cp310`, x86_64), so it is built from the hashed source archive. The build
  backend `poetry-core` is pinned the same way in its own file,
  `tools/dev/requirements-build.txt`, installed first and used without build
  isolation (an isolated build would download its backend with no hash check).
  `poetry-core` is removed from the venv afterwards.
- `requirements.in` and `requirements-build.in` are the human-edited inputs
  (one line each). The `.txt` files are generated and never edited by hand.

To bump a module, edit the `.in` file and regenerate (network needed; pip-tools
is used in a throwaway venv and is not part of the image). Regenerate into a
copy and move the files into place in one step, because `./dev` hashes them:

```sh
./dev sh -c 'python3 -m venv /tmp/pt && /tmp/pt/bin/pip install pip-tools==7.5.2 &&
  cd tools/dev &&
  /tmp/pt/bin/pip-compile --allow-unsafe --generate-hashes --strip-extras --output-file=requirements.txt requirements.in &&
  /tmp/pt/bin/pip-compile --generate-hashes --strip-extras --output-file=requirements-build.txt requirements-build.in'
```

Then run `./dev @build`: the image tag changes with the files, and the build
fails if any hash does not match. Update the table above.

## Shell lint

`just shellcheck` (a stage of `just ci`) runs `shellcheck` 0.11.0, installed in
the image from the upstream release archive with its `sha256` checked for both
`x86_64` and `aarch64` (the checksums are in `tools/dev/Dockerfile`; change the
version and both together). It scans `dev` and every script under `e2e/` and
`tools/` that is named `*.sh` or `*.bash` or starts with a shell shebang, at the
default severity (style and up). Sourced files are followed
(`--external-sources --source-path=SCRIPTDIR`); a library without a shebang
carries `# shellcheck shell=sh` (or `bash`) on line 2.

- A finding is fixed, or silenced on the line above the command it concerns:
  `# shellcheck disable=SC2086 # why`. A `disable=` before the first command of a
  file would silence the whole file, so the stage refuses it.
- Not scanned, by exact path: `tools/flows/fixtures`, `tools/guards/fixtures`
  (test data for other checkers), the maintainer-only tool folders that are not shipped in this repository (the list
  of `tools/guards/reuse-lint.sh`), `e2e/artifacts`, `e2e/.cache`
  (generated), and `node_modules` and `target` anywhere. A script anywhere else
  is scanned and fails the stage.
- An empty scan fails (no script found is not a pass), and so does a missing
  `shellcheck`.
- Negative controls: `tools/dev/shellcheck-selftest.sh` plants bad scripts (an
  unquoted variable in a `.sh` file, in an extensionless script, in `dev`, in an
  unlisted fixtures directory, a file-wide `disable`) and requires the stage to
  fail on each; then it runs the same assertions on four planted-bug copies of
  the stage (always passes, trusts names only, scans the exclusions, skips the
  file-wide check) and requires each copy to be caught. Run it alone with
  `./dev bash tools/dev/shellcheck-selftest.sh`.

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
While other builds are running, do not run `@clean --volumes` or `@clean --all`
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

## Mutation copy (negative controls on a copy, one command)

A negative control that mutates source must never touch the shared tree or a
warm shared target volume (a mutant left there makes the next person test the
mutant). `tools/dev/mutate.sh` runs on the host, next to `./dev`, and does the
whole dance with the image `./dev` already built (nothing is pulled):

```sh
tools/dev/mutate.sh --prefix ps123 --volume pigeon-target-ps123 \
    --patch /path/to/mutant.diff -- cargo nextest run -p pigeon-platform --locked
```

1. Creates the throwaway volumes `pigeon-ps123-src` and `pigeon-ps123-target`.
   It refuses to start if either exists, so it never adopts, and later
   deletes, a volume that is not its own.
2. Copies the whole workspace into the first (the repo is mounted read-only,
   so `node_modules`, `apps/`, `spikes/`, `e2e/`, `site/` and `.git` all come
   along) and clones `--volume` into the second (mounted read-only; default
   `$DEV_VOL_TARGET`, else `pigeon-target`). Do not clone a volume while its
   owner is building into it. The clone needs as much free Docker disk as the
   volume holds, and the src volume costs the repo size on top (`node_modules`
   and `.git` included); check `./dev` disk guard output or `docker system df -v`.
3. Applies each `--patch` to the copy: a `*.py` file runs with `python3 -I` in
   the copy (current directory = workspace root); any other file is a unified
   diff applied with `patch -p1 --fuzz=0`. A patch that does not apply, or
   patches that change no file, stop the run with exit 70 before the command
   starts and print `mutate: mutated <file>` for every changed file otherwise.
   `--patch` may be repeated or left out (a plain scratch copy, for example
   for a full `just ci`).
4. Runs the command in the dev image with the copy at `/w` and the clone at
   `/target` (`CARGO_TARGET_DIR=/target`), with the same cargo environment as
   `./dev`. The cargo registry and git volumes are the shared ones, as in
   `./dev` (`DEV_VOL_REGISTRY`, `DEV_VOL_GIT`) and mounted read-write, like
   `./dev`; the run is not offline, so a mutant should change workspace code
   only and keep `--locked`.
5. Prints `mutate: command exit=N` on stderr and exits with `N`, so the red
   proof is `exit` non-zero plus the failing test name in the output.
6. On exit, including a failed patch, a failed command, Ctrl-C and `kill`, a
   trap removes its containers and both volumes. If something cannot be
   removed it says which and exits 72 (remove that name by hand).

Exit codes besides the command's own: 2 usage, 70 patch, 71 setup (the source
volume is missing, a name is taken, the copy failed), 72 cleanup left
something. `--dry-run` prints the docker commands and runs nothing.
`MUTATE_IMAGE` and `MUTATE_DOCKER` replace the image tag and the docker binary
(the self-test uses them). The helper always uses the plain `./dev` image; the
derived wasm image of `just ci` and `just wasm` is not selected. Runs with
different `--prefix` values are independent of each other.

Self-test, docker-free (a fake docker that keeps volumes and containers as
files): `bash tools/dev/mutate-selftest.sh`, also part of `just ci-selftest`.
It checks success, a failing command, a failed patch (the command must not
run), a leaked container, a taken volume or container name (must survive), usage errors and
`--dry-run`, then runs the same assertions on seven planted-bug copies of the
helper (cleanup trap skipped, volume removal skipped, container removal
skipped, a foreign volume adopted, a failed patch ignored, the repo mounted
read-write, the cloned volume mounted read-write) and requires each to be caught.

## Self-test (cache check)

`tools/dev/selftest/` is a throwaway crate (one dependency). Time it twice:

```sh
cd tools/dev/selftest
time ../../../dev cargo build --locked   # cold: downloads and compiles
time ../../../dev cargo build --locked   # warm: must be much faster
```

## Docker from ./dev, node image and e2e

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
machine, never with untrusted code or in a shared session; the compile,
lint and test recipes need none of it. The e2e `tcpdump` sidecar also runs in
the VM's network namespace with `NET_RAW` (+ `SETUID`/`SETGID`; no `NET_ADMIN`).

`just e2e` is the last recipe of the `justfile` and calls `e2e/harness/run.sh`;
it works from a clean checkout with one command (the harness builds the node
image first). Outputs land in `e2e/artifacts/<run>/` (pcap, logs, the full
`docker build --progress=plain` log, and the stderr of every guarded
command; `E2E_ARTIFACTS=<dir>` moves them). Only one e2e run at a time (fixed
project, network and subnet).
