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
  | `pigeon-sccache` | `/sccache` (`SCCACHE_DIR`) | compiler cache shared by every card, see "Compiler cache" |

- Runs as your uid/gid, so files created in the repo are not root-owned. (The
  container starts as root only to re-own the four volumes, then drops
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
- Dependencies are built with `opt-level = 2` in the dev profile
  (`[profile.dev.package."*"]` in `Cargo.toml`; `argon2` and `blake2`
  stay at 3); workspace crates stay unoptimized. Trade-off: a cold build of the
  dependencies is slower, tests that run many signature checks are faster (one
  check is about six times cheaper), the tests that start a nested `cargo` get
  no faster, and stepping through a dependency in a debugger shows optimized
  code (debuginfo of dependencies is off anyway). A crate of the workspace is
  debugged as before.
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
| `DEV_VOL_SCCACHE` | `pigeon-sccache` | `/sccache` (compiler cache; throwaway tests only, never per card) |
| `DEV_IMAGE_REPO` | `pigeon-dev` | image repository name (not a volume) |

Convention: one target volume per task or branch, so parallel builds do not fight over
one `/target` lock: `DEV_VOL_TARGET=pigeon-target-feature-x ./dev cargo build`.
Share the registry and git volumes (they only cache downloads). The overrides
also apply to `@clean`, so `DEV_VOL_TARGET=pigeon-target-feature-x ./dev @clean`
removes only that task's volume.

Options (environment variables):

- `DEV_PLATFORM=linux/amd64 ./dev ...` forces a platform (default: host native;
  uses emulation on arm64, slow). It gets its own image tag.
- `DEV_SCCACHE=0 ./dev ...` runs without the compiler cache (no wrapper, no
  `/sccache` mount, incremental builds as before). Mutation and negative
  controls use it, see "Compiler cache".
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
  `bash tools/dev/disk-guard-selftest.sh` (it also runs the self-test of
  `tools/dev/warm-target.sh`, see "Warm volume").

## Warm volume

`pigeon-target` is the warm build volume that every card clones (handbook,
"Warm volumes"; command in `.studio/guides/docker-resources.md`). Cargo never
removes the artifacts of an older build, so the volume only grows: a
measurement (2026-11-08) found 17.9 GB, of which 5.9 GB (30 percent) were not produced by a build of
the current tree (stale `debug/deps` test binaries and dependency copies, an
older `tests/trybuild`, the `wasm32` folder that only `just wasm` writes). The
same tree built on an empty volume is 12.7 to 13.1 GB after the card tier of
`pigeon-sdk` and `pigeon-node`, and the card tier is as fast on it (sdk 735 s
against 747 s, node 314 s against 311 s). A clone of the clean volume is 13 GB
at peak, so two code cards build at once beside it and the 10 GiB guard;
mutation clones run one at a time.

The rebuild ends with a sweep of the new volume (step 3b below). A clone can
hold workspace output that cargo takes for fresh: every worktree is mounted at `/w`
and cargo decides that a unit is fresh from file times alone, so output built from
the main tree can be newer than the sources of the card worktree, and a green card
tier would then judge code of another tree. The review run deletes the workspace
output first (`cargo clean -p` and a fingerprint sweep), and the group runner does
the same on every run before its card tier (`bash tools/dev/ci-crate.sh --clean-only
/target`, "Group-run mutants in place"). Measured on 2026-11-11 before the sweep:
13.28 GB, of which about 4.1 GB were workspace units (3.06 GB in `debug/deps`,
0.13 GB `build`, 0.02 GB `release`), orphan test executables (0.53 GB), and
workspace output of `tests/trybuild` (0.22 GB) and `keylint-ws` (0.14 GB). Size
after one real rebuild, `du` of `pigeon-target` (not a sum of parts; the sweep
removes only the fingerprints under `tests/trybuild` and `keylint-ws`, and
`cargo clean -p` reaches only the main dev profile folder, so what is freed
there is whatever the `du` shows): 9.7 GB, measured on 2026-11-11 by `--status`
after the rebuild (`du -sk` 9.00 GiB), against 12.9 GB for the old volume in the
same run: 3.2 GB less (25 percent; 3.6 GB less than the 13.28 GB above). In that
rebuild `cargo clean -p` ran for the 13 workspace packages and freed 2.65 GB,
the fingerprint sweep removed 204 entries, and the orphan sweep found 0 orphan
executables: a volume built from empty holds none (the 0.53 GB above came from
builds of older trees), so the orphan step stays as a postcondition. The A/B
proof that the removed bytes are never reused (two clones, one swept and one
not, `./dev just ci-crate pigeon-crypto` on each with `DEV_SCCACHE=0` and the
same image, tier seconds within 10 percent): measured on 2026-11-11: A (swept)
709 s, B (not swept) 932 s. B ran while a host-only self-test loaded the CPU,
and stages that barely touch the target were slower in B too (reuse 6 s against
3 s, flows 3 s against 2 s, members 10 s against 7 s, product 40 s against 29
s), so the seconds are not comparable within 10 percent. The proof is the unit
set: A, which held no workspace output, compiled the 66 workspace units, and B
compiled the same 66 (B compiled 4 more units, all libp2p crates, and nothing A
compiled was missing from B), so B reused none of the bytes the sweep removes.
The swept size holds only until the first `./dev` cargo run in the main tree:
its default volume is `pigeon-target`, so that run rebuilds the workspace output
into it (measured on 2026-11-11: the first main-tree
`./dev just ci-crate pigeon-crypto` after the rebuild compiled the 66 workspace
units again; the tier took 562 s, and its cargo builds took at most 247 s, the
sum of every Finished line with sccache), and `WARM_TARGET_DUE_GB` (16) stays
above the regrown size: 14.4 GB by `--status` after that run (`du -sk` 13.41
GiB). `WARM_TARGET_BUILD_GB` (16) stays as well: it reserves the peak of the
build before step 3b, about 13.3 GB.

Options measured and not applied in the same measurement: `debug = "line-tables-only"` in
`[profile.dev]` (`./dev` and `mutate.sh` already pass it, 0 bytes), a clone
without `tests/`, `keylint*` and `release` (the first tier run rebuilds them:
same size, sdk +33 percent), `CARGO_INCREMENTAL=0` (already set with sccache,
every `incremental` folder is 4 KB) and `debug = false` (loses file and line in
backtraces).

```sh
bash tools/dev/warm-target.sh --status       # size of pigeon-target, rebuild due above 16 GB
bash tools/dev/warm-target.sh --plan         # the steps, runs nothing
bash tools/dev/warm-target.sh                # the rebuild (20 to 30 min, run it in the background)
bash tools/dev/warm-target.sh --swap-only    # step 4 again from a pigeon-target-next whose build finished
```

The rebuild is a producer step, taken at each milestone gate and whenever
`--status` says `rebuild due`, from a tree that holds the state the cards
start from. The script:

1. refuses while a studio container runs: one named `pigeon-*` or one that
   mounts a volume named `pigeon-*` (every `./dev` container does); containers
   of other projects are not looked at, and an unreadable container list
   refuses too;
2. refuses when the free Docker disk is below `WARM_TARGET_BUILD_GB` (default
   16) plus the `DEV_MIN_FREE_GB` guard; it never lowers that guard;
3. builds `./dev just ci-crate pigeon-sdk pigeon-node` into the new, empty
   volume `pigeon-target-next` (sccache makes the dependencies cheap); a failed
   build removes `pigeon-target-next` and leaves `pigeon-target` as it was;
3b. sweeps `pigeon-target-next` in one `./dev` container that sources
   `tools/dev/ci-crate.sh` (`cargo metadata --locked`): the review sweep of that
   script, reused and not copied (`cargo clean -p` of every workspace package,
   the fingerprint sweep over `debug`, `release`, `tests/trybuild` and
   `keylint-ws`, and its post-check), then the orphan predicate and its
   post-check. A failing sweep removes `pigeon-target-next` like a failed build
   and leaves `pigeon-target` as it was;
4. checks again that nothing runs, checks that the new volume holds a build,
   empties `pigeon-target` and copies the new volume into it in one container
   (about 30 s: the volume is half filled in that window, which is why step 1
   is repeated), then removes `pigeon-target-next`.

An `INT` or `TERM` during the wipe or the copy stops the script with one line
saying that `pigeon-target` is incomplete and to run
`tools/dev/warm-target.sh --swap-only`. After the build and step 3b succeed,
with their post-checks, the script
writes `.warm-target-complete` into `pigeon-target-next`, and `--swap-only`
refuses a volume without it (message: the build did not finish, rerun without
`--swap-only`).

The orphan predicate is new code (`tools/dev` held no orphan logic before), a
postcondition of the rebuild script like the fingerprint post-check, and not a
guard. It removes only a regular, executable file of `debug/deps` of the target
directory, never through a link, whose name is letters, digits and underscores
followed by `-` and 16 lowercase hex digits, when no `debug/.fingerprint/*-<those digits>` folder
exists (a hash that is live only under `tests/trybuild` does not count), and
the matching `<name>-<hash>.d` beside it. `.so`, `.rlib` and `.rmeta` files,
files with a dot and files of other folders are never removed. It refuses and
removes nothing when `debug`, `deps` or `.fingerprint` is a link or missing, or
when no fingerprint exists at all (an empty set would make every executable an
orphan).

Only `pigeon-target`, `pigeon-target-next` and the container
`pigeon-warm-target-swap` are created or removed. A card volume cloned before
the rebuild keeps its own content; it is not touched. Self-test, docker-free,
with planted-bug controls (a busy check, a room check or a completion-marker
check that never refuses, a build that does not fail the run, a sweep failure
that does not stop the run before the marker, a workspace fingerprint left under
`debug`, `tests/trybuild` or `keylint-ws`, an orphan left behind, a live
executable or a proc-macro `.so` deleted; the sweep runs for real on a fixture
target folder with a fake `cargo`):
`bash tools/dev/warm-target-selftest.sh`.

## CI recipes

`./dev just ci` runs every stage and prints one PASS/FAIL line each. Run a
stage alone while iterating:

| Recipe | Checks |
| --- | --- |
| `./dev just guards` | The gate: architecture rules of spec section 2.2 (crate graph, ADR 0004) as the three families below, always all of them, in this order, with no selector, variable or environment read on the path: `guards-self-tests` (the guard tool's own fmt, clippy and tests), `guards-scan` (the guard tool over the real workspace), `guards-keylint` (the key-type lint, below). `just ci` keeps it as its `guards` stage |
| `./dev just guards-card` | The same families on the card tier (`ci-crate`, stage `guards`; no parameters): the selector's own self-test first, then `guards-scan` always and the other two families only when the changed files can turn them red ("Guard families on the card tier" below). The gate is `guards`, never this |
| `./dev just clippy` | `-D warnings`, nine plain rows, each reading code the others cannot reach (see "Clippy rows" under "Per-target checks"): the workspace with `--all-targets`; `pigeon-platform` on `wasm32-unknown-unknown`; `pigeon-node` and `pigeon-cli` each alone (no dev targets, so no dev-dependency feature is switched on), in the dev and in the `--release` profile; `pigeon-platform` on `x86_64-pc-windows-msvc` and `aarch64-apple-darwin` (`--no-deps`); `pigeon-win32` on `x86_64-pc-windows-msvc` with `--all-targets`. It depends on `lint-oracle`, which runs first: no row starts when the oracle is red |
| `./dev just lint-oracle` | The compiler oracle of the clippy rows (`tools/dev/lint-oracle.sh`, "The compiler oracle" under "Clippy rows"): five planted crates per (target, profile, all-targets) tuple of the rows, run with real cargo in the environment it inherited, and the exact text of the `clippy` and `lint-oracle` recipes. `just clippy` runs it first |
| `./dev just deny` | `cargo deny`: licences compatible with AGPL-3.0-only, RustSec advisories, duplicate versions, sources (`deny.toml`) |
| `./dev just product` | The product binaries (`pigeon-node`, `pigeon-cli`) are built without tests, benches, examples or `--all-features`, so the `test-support` features of `pigeon-crypto` and `pigeon-platform` (switched on by dev-dependencies) cannot be unified into them. `tools/dev/product-artifact-check.sh` has five subcommands. `build` runs `cargo build --locked` with the JSON message format and fails when a workspace artifact was built with `test-support`, when `pigeon-crypto` or `pigeon-platform` was not built at all (an empty log never passes), when a `compiler-artifact` line lacks `package_id` or a parsable `features` array, or when a built library or binary contains the mangled name (`<length><name>`) of a `test-support` item (`PAC_MARKERS`). `scan` refuses a `cargo` line that builds (`b`, `build`, `install`, `rustc`, `r`, `run`, after any `+toolchain` or `-option`) with `--tests`, `--test`, `--all-targets`, `--all-features`, `--benches`, `--examples` or the feature. `wiring` checks that the `product` recipe body runs the checker `build`, `scan` and `sync`, each alone on its line with plain arguments (no `\|\|`, `;`, `&`, `$`) and with no other line in the body, and that each product Dockerfile is a closed list: only the instructions in `PAC_DOCKERFILE_INSTRUCTIONS`, no exec-form `RUN`, no `cargo` word in a `RUN`, and every `RUN` has a shape in `PAC_DOCKERFILE_RUN_PATTERNS` or `PAC_DOCKERFILE_RUN_EXACT` (the build `RUN` is `bash tools/dev/product-artifact-check.sh build --release -p <package> && install ...` and nothing else; a new `RUN` needs its shape added there in a reviewed change). Comments never count. `sync` lists the items gated by `feature = "test-support"` in `crates/crypto/src` and `crates/platform/src` and fails when one is neither in `PAC_MARKERS` nor in the reviewed exclusion list (`PAC_SYNC_EXCLUDED`, with a reason each): add the name of every new `test-support` item to one of them. Negative control: `bash tools/dev/product-artifact-check.sh build --all-targets -p pigeon-node` must exit 1 naming the feature. The checker's own tests with planted bugs (every marker, malformed logs, scan and wiring escapes, sync) run first (docker-free: `bash tools/dev/product-artifact-check-selftest.sh`) After that, every workspace member is checked ALONE with `bash tools/dev/product-member-check.sh`: one `cargo check -p <member> --locked --lib --bins` per member (`--lib` or `--bins` only when the member has that target; a member with neither is skipped with a reason), no dev targets and no feature switch. Cargo unifies features per invocation, so `cargo check -p a -p b` or a workspace clippy would compile a name gated behind a feature that only `b`, or a dev-dependency of `b`, enables into `a`; a product crate calling a test-support-only constructor would stay green. The member check reports every failing member and fails when no member was checked; its own tests (stub cargo, docker-free: `bash tools/dev/product-member-check-selftest.sh`) run before the build, and `wiring` requires both lines in the `product` recipe. Negative control: a call of `TemporaryIdentity::generate_with_registration_id` planted in `crates/node/src` fails this stage (E0599 for `pigeon-node`) while `cargo clippy --workspace --all-targets` passes. |
| `./dev just test` | `just node-prebuild` (the node the node-spawn tests run, below), `just test-split-check`, then `cargo nextest run --workspace` twice: `-E 'not group(nested-cargo)'` (`ci`) and `-E 'group(nested-cargo)'` (`ui`), see "Prebuilt node and the two passes". Capped for the 7.5 GiB VM: 4 tests at a time, at most 2 real-Argon2id tests and 1 nested-cargo test among them (see "Test memory: nextest threads and groups"). `tools/dev/nextest-groups-check.py` runs first and fails when a nested-cargo test is not in its group; its own tests with planted heavy tests run in `just ci-selftest` (docker-free: `bash tools/dev/nextest-groups-selftest.sh`) |
| `./dev just shellcheck` | Shell lint: the pinned `shellcheck` over `dev` and every shell script under `e2e/` and `tools/` (see "Shell lint" below); the stage's own tests, with planted bad scripts, run first |
| `./dev just reuse` | REUSE 3.3 compliance of the repository (`tools/guards/reuse-lint.sh`: scope list, negative controls; `e2e/artifacts` and `e2e/.cache` are left out) |
| `./dev just wasm` | Crypto on the web target (ADR 0005 gate G1): `cargo test --target wasm32-unknown-unknown -p pigeon-crypto` on Node 22 or later and in headless Chromium, with real libsignal cryptography. Runs in a derived image that `./dev` selects by itself (see "The wasm stage" below); the checks' own tests run first |
| `./dev just flows` | Flow registry `docs/flows.yaml` against `e2e/` (spec section 7.4), no generated output in the tree, Markdown and HTML links resolve (`site/*.html`: local `href`/`src` targets exist, `#fragments` match an `id`; external `<a href="https://...">` links are allowed, never fetched), no Spanish or unknown file types in README, CONTRIBUTING, SECURITY, docs, `design/` and `site/` (`site/` is a required scope; `.figcraft` and images are binary), no internal card ids in README, CONTRIBUTING, SECURITY and the top-level `docs/*.md` (`check_card_ids.py`), `site/check_site.py` static checks; the checkers' unit tests run first |
| `just clean-clone-ci` | Host only (needs git and Docker): copies the files `git ls-files --cached --others --exclude-standard` lists (tracked plus untracked-not-ignored, so it works before the first commit) into `/tmp/pigeon-clean-clone.XXXXXX`, runs `./dev just ci` there, removes the clone and exits with the CI exit code. Catches a CI that only passes because of ignored or untracked files. Without `just` on the host: `bash tools/dev/clean-clone-ci.sh`. Inside `./dev` git cannot see the worktree, so the script stops with an explicit message instead of copying everything. `CLEAN_CLONE_KEEP=1` keeps the clone; the cargo volumes are shared with the working tree unless `DEV_VOL_TARGET` says otherwise. Its self-test (host, git only): `bash tools/dev/clean-clone-ci-selftest.sh` |
| `bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card>` | Host only (needs Docker and the caller's `./dev` image; it starts containers, so it cannot run inside `./dev`): the Secret Service adapter against a bus in another pid namespace. A step of every slice end and every gate, and of the card tier of a card that touches `zbus`, `rustix`, `nix` or the bus adapter ("The cross-namespace test" and "Host steps at the slice end and the gate" below). Not part of `just ci` |
| `just public-api <package>` | Host only (needs Docker). Prints the public API of one crate, one item per line, sorted, for a before/after diff of a refactor: `just public-api pigeon-crypto > before.txt`, refactor, `just public-api pigeon-crypto > after.txt`, `diff before.txt after.txt` (empty = same API). Uses `cargo-public-api` 0.52.0 and `nightly-2026-10-01` (rustdoc JSON is nightly-only), both pinned in `tools/refactor/Dockerfile`, a derived image built on first use on top of the `./dev` image (main image untouched; first build takes several minutes). The nightly is the `minimal` profile for the host triple only (no `rust-docs-json` component, no cross-target rust-std), and `cargo-public-api` builds in its own folder that the same layer removes, so `/target` of the image stays empty. Build output goes to its own volume `pigeon-target-refactor`. Without `just`: `bash tools/refactor/public-api.sh <package>`. `PUBLIC_API_ARGS` overrides the default `--omit blanket-impls,auto-trait-impls` |
| Generated clippy sets (removed 2026-11-02) | Gone: `just clippy-sets-check`, `just clippy-sets-regenerate`, the `clippy-sets*.sh` scripts, the `[[generated]]`, `[[generated-closure]]` and `[[generated-stamp]]` tables of `tools/guards/clippy-bans.toml`, the `pigeon-guards clippy-sets` command and their tests. All 51 generated blocks were staged (`applies-to = "none"`) and none was applied, so they banned nothing, while every `Cargo.lock` change turned `just guards` red. Every `clippy.toml` of the repository was byte-identical before and after the removal. The `[[ban]]` entries and the reviewed pin table are unchanged, and the list reader still refuses a table it does not know, so a leftover `[[generated]]` fails `just guards`. The pinned nightly of `tools/refactor/Dockerfile` stays for `just public-api` and the key-type lint |
| `just loc [--strict] [--limit N] [dir ...]` | Non-test lines per Rust file under `crates/` and `apps/`, largest first; files over 400 are marked `OVER 400` (`--strict` exits 1 on them). Blank lines and test code (`#[cfg(test)]` items, files they declare, `tests/` and `benches/` directories) are not counted; comments are. A parse problem or an empty scan is an error, never a zero. Tests run in `just flows` (`tools/refactor/test_loc.py`) |

## Residual outside the repository

The guards and the gate scripts hold against a careless or check-gaming contributor: an input shape such a contributor can produce is an escape, it fails the gate and is closed in code. They cannot hold what runs before or beneath them, or a deliberate writer to the repository, and they are not read as a proof about these. Three things sit outside the repository, and a change in one of them changes what every row runs: the host shell that starts the wrapper (`./dev` forwards into the container the names of its own list, and it appends `DEV_DOCKER_ARGS` raw to `docker run`, so `-e RUSTFLAGS=...` set there reaches the container; a shell function or alias on the host that replaces the wrapper or `docker` itself runs before any file of the repository), the Docker daemon (its configuration, a registry mirror, an image tag that is rebuilt under the same name), and the base images that the Dockerfiles pin by digest (trust in a base image is trust in its publisher at that digest). Four more are named in ADR 0004 section 10: the fetches of an image build (the rustup components, targets and toolchain installs, `cargo install` and the apt mirrors in the four Dockerfiles `tools/dev/Dockerfile`, `tools/guards/keylint/Dockerfile`, `tools/refactor/Dockerfile` and `tools/dev/wasm/Dockerfile` are not pinned by digest, and a digest-pinned base image does not cover them), the named volumes (the extracted registry source is not re-verified), an edit of a gate file (the `justfile` stage list and recipe bodies, `deny.toml`, `clippy.toml`, a script no self-test reads: no test pins them, so one edit turns nothing red, in the working tree or in a clean clone; review holds it, and the two-step lane has one reviewer), and a `--cap-lints` flag in the environment of the build (`--cap-lints allow` or `warn` in `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` or `CARGO_TARGET_<host>_RUSTFLAGS` lifts `forbid(unsafe_code)` for every member, `deny` does so for a source that carries `allow(unsafe_code)`, and only code or configuration on the gate can set it; the lint-suppression rule refuses a `cap-lints` word not followed by `forbid` in a build file it reads, so the repository route is closed in code (constant text in a read file is a spelling and a finding: the scan reads quotes, numeric escapes, continuations and redirections; any shell expansion, a variable, command substitution, brace expansion, glob or `eval`, is row 6, the "edit of a gate file" row, and so is a quoted redirection target that holds a blank); every other route of the environment, a flag held in a file that an exported variable names, and a configuration file in `CARGO_HOME` or `.cargo`, is refused at the clippy stage by the compiler oracle `tools/dev/lint-oracle.sh`, a dependency of the `clippy` recipe: a flag that reaches `CARGO_ENCODED_RUSTFLAGS` of a build script is refused whatever its kind, a profile flag needs a cargo that accepts unstable features and the `stable` case refuses such a cargo, and every stage starts with no `JUST_` variable, so no variable can skip the oracle (code that a shell of the gate runs from a file or a variable is the "edit of a gate file" row); a compiler wrapper is held there for caps and lint lowering only, and its other flags are the "edit of a gate file" row; what sets the environment of the outer `just ci` process itself (the host shell, `DEV_DOCKER_ARGS`, for example `JUST_DRY_RUN` or `JUST_JUSTFILE` on that one process) is the host shell row; ADR 0004 section 10, rows 1, 6 and 7, names the closing card of each). They are accepted as residual only by a decision recorded in that ADR with the user's sign-off on each row, not by a guard; the milestone gate runs from a clean clone with a new target volume (`bash tools/dev/clean-clone-ci.sh` on the host, the recipe `just clean-clone-ci` above) so that it does not rely on the state of the working tree or of an earlier build.

## Key-type lint: libsignal key types only inside `crates/crypto/src/keys`

`just guards` ends with `tools/guards/keylint/run.sh`, a rustc driver (spec section 2.2, ADR 0001 section 2.9, plan decision D8 A6). It reads the type-check results of every body and item of every workspace member and refuses any type that reaches a libsignal key type outside `crates/crypto/src/keys`. A text scan or a clippy `disallowed-types` row cannot hold this: `bytes.try_into()?` names no type, and clippy sees only the types a line spells.

**What it checks.** The key types are the libsignal rows of `disallowed-types` in `crates/crypto/clippy.toml` (`PublicKey`, `PrivateKey`, `KeyPair`, `IdentityKey`, `IdentityKeyPair`, `kem::Key` with any arguments, `kem::KeyPair`); there is no second list. Per body (typeck results of the root owner, so closures, `async` blocks, constants, statics and inline constants are included): the type of every expression, pattern, binding and local, the generic arguments of every path and method call (`check::<PublicKey>(bytes)`), the adjusted types (auto-deref and overloaded deref targets) and the pattern adjustments (on the pinned nightly every peeled type lies inside the type of the pattern itself, so this channel is a guard for a later compiler and no fixture reaches it alone), and the types a coroutine holds across an `.await`. Per item: fields, aliases, constants, statics, associated types, function signatures, `impl` headers, generic defaults, where-clauses and the bounds of `impl Trait`. Every type is walked (`Ty::walk`: generic arguments, references, tuples, arrays, function pointers, trait objects, closure arguments, so `Option<KeyPair>` and `Result<PublicKey, _>` count) as the compiler recorded it and again after normalization, with an opaque `impl Trait` revealed to its hidden type. Inside or outside is decided by the module and the source file of the item that owns the body, never by the span of an expression. The adapter is the library of the package `pigeon-crypto` (entry `src/lib.rs`, a normal build or `--test`) at `crates/crypto/src/lib.rs` below `KEYLINT_ROOT`, and its folder is the `src/keys` next to that file; every other unit is outside, whatever its crate or folders are called (an integration test named `pigeon_crypto` with a `keys` folder, or another package whose library is called `pigeon_crypto`, is checked like any other code). A key row that no longer resolves, or that names an alias, a function or anything but a struct, enum or union (with modules on the way), fails the run. Macros and files: a macro written in the adapter but invoked elsewhere is outside; a file pulled into the adapter with `#[path]` or `include!` from outside `src/keys` is outside; there is no exemption for tests, file names, `#[allow]` or `cfg(test)`. Findings are errors of the driver diagnostic context, not lints, so `#[allow]`, `#[expect]` and the suppression of lints in external macros cannot hide them. It does not claim: the contents of the adapter newtypes (a field is not walked), libsignal containers as values (their key getters are bans in `clippy-bans.toml` and their results are caught here), dyn-erased values, code inside libsignal, and edits inside `src/keys` (the digest test of `crates/crypto/tests/it/keys_digest.rs`).

**How to run it.** The driver needs the pinned analysis nightly with `rustc-dev`, `llvm-tools` and `clippy`, which the `./dev` image does not carry (and must not gain: editing `tools/dev/Dockerfile` rebuilds everyone's image). It runs in a derived image, built on the host from the `./dev` image and the recipe in `tools/guards/keylint/Dockerfile` and `pin.env`:

```sh
bash tools/guards/keylint/image.sh   # on the host; prints pigeon-ps796-nightly:<./dev image tag>; first build takes minutes
./dev just guards                    # ./dev selects the image by itself
DEV_WASM=1 ./dev just ci             # the wasm image is built on top of it
```

`./dev` uses the derived image for `just guards`, `just guards-keylint`, `just guards-card`, `just ci`, `just ci-crate` and `bash tools/guards/keylint/run.sh` (`DEV_KEYLINT=1` forces it, `DEV_KEYLINT=0` forbids it; `KEYLINT_IMAGE_REPO` renames the repository). It never builds it: when the image is missing, or was built from an older recipe (`Dockerfile` or `pin.env` changed), `./dev` stops and prints `bash tools/guards/keylint/image.sh`, so the lint cannot pass in an image that lacks the driver. The selection is `tools/dev/keylint-image.sh`; its docker-free test is `tools/dev/keylint-image-selftest.sh` (`just ci-selftest`). Products never use the image: they build on the stable toolchain. In any other image `run.sh` fails with the reason, because a lint that cannot run never passes. `KEYLINT_STAGES="build"` (a subset of `selftest toolchain cargo-config build workspace release-clippy audit doctests currency`) runs part of it while iterating (an unknown stage name is refused with exit 2, and a subset run ends with a `PARTIAL` line naming the skipped stages and exit 3, so it never reads as a pass of the lint); `./dev` passes `KEYLINT_STAGES`, `KEYLINT_TARGET` and `KEYLINT_WS_TARGET` into the container; `KEYLINT_TARGET` and `KEYLINT_WS_TARGET` move the two build folders (default `/target/keylint` and `/target/keylint-ws`, in the card volume). The first run builds libsignal and the other dependencies for the nightly (`check` for `--all-features` and for default features, plus the build the doctests need): expect many minutes, then a warm volume makes it fast.

**Stages.** `selftest` (docker-free checks of `lib.sh` and `image.sh` with planted bad input, and the scan of the shell scripts under `tools/guards/keylint`, `tools/dev` and, when present, `tools/studio` by `shell_pipes.py`: every grep that stops at its first match (`-q`, `-l`, `-L`, `-m` and their long forms) must name its input (a file, `<` or `<<<`), because under `pipefail` a reader that stops early kills the writer of a pipe and a match reads as no match; every function that reads a pipe (after a `|`, or in the body of a group, loop, `if` or `case` that follows one, unless the call has a `<` redirect of its own) must be on the reviewed list in `lib.sh` with a drain proof in `selftest.sh`, and a listed function that is no longer piped into is refused; a text the scan cannot read to its end (an unterminated quote or substitution, a nesting deeper than the limit, a shell that reads its script from input) is a problem, never a pass; `tools/studio` is no part of a clean checkout, so it is scanned only when the folder is there and a link that does not resolve is refused) then `toolchain` (the pin equals the nightly of `tools/refactor/Dockerfile`; `rustc -vV` reports the pinned commit; the three components are installed) then `cargo-config` (cargo decodes the configuration of the repository root, with the stable and with the pinned cargo, and must print `{}`; planted configurations must each be refused; below) then `build` (`cargo fmt --check` on stable, build and `clippy -D warnings --all-targets` on the nightly under `held_cargo`, the driver's `--keylint-pin` equals the pinned commit, the planted crates of the unstable gates, and the driver's own tests, in their own target folder: fixture workspaces with a planted violation for every escape, and a control for each fail-closed condition below) then `workspace` (`cargo check --workspace --all-targets` with the driver as `RUSTC_WORKSPACE_WRAPPER`, for all features and for default features, each in the dev profile and in the release profile; before each run the members are cleaned so cargo cannot skip a fresh unit, and every unit of every member (library, library with `--test`, binaries, tests, benches, examples, build scripts) must have filed a report) then `release-clippy` (the clippy rows of `just clippy`, workspace and the wasm run of `pigeon-platform`, in the release profile, and the canary of the stable gates) then `audit` (the audit clippy pass, below) then `doctests` (`cargo test --doc` with the driver as rustdoc's `--test-builder`; every library whose doctests ran must have a report) then `currency`.

**The adapter rules (ADR 0001, the typed key funnel).** Two checks hold what the digest of `crates/crypto/tests/it/keys_digest.rs` cannot, in place of the Rust-source rules that `tests/keys_inputs/` and `tests/keys_clippy_rows.rs` used to carry.
- *Definition-site check.* In the `workspace` stage the driver enumerates every macro expansion of the crate (bang, attribute and derive; every link of a chain) and every item owned by the `keys` module. An expansion whose call site is in `src/keys` must resolve to a macro of a trusted origin (the adapter defines none, see below): `std`, `core` and `alloc` (crate name and source path under the sysroot) and the registry crates of `tools/guards/keylint/trusted-macro-crates.toml` (the macro is defined in the locked crates.io source under `$CARGO_HOME/registry/src`, with the same name and version in the root `Cargo.lock`). The name of a macro never decides. **The adapter defines no macro** (criterion 16): the parser pass refuses every `macro_rules!` and `macro` item in every `cfg` branch of every file of `src/keys`, and the tokens `macro_rules` and `macro` in any token stream (macro arguments, attribute arguments, the bodies of other macros), because a macro of the adapter can split a `cfg` identifier from its group in a matcher and rebuild the attribute in its body (`#[cfg_attr(all(), $name $predicate)]` called with `cfg (test), (not(debug_assertions))`, or `$pound [$name $predicate]` called with `#`), which no reading of the body or of the call can see. A macro written anywhere in the crate, a sibling `#[macro_export]` or a `#[macro_use]` module included, is not an origin either; only `std`, `core`, `alloc` and the reviewed registry crates are. The review of a new entry of `trusted-macro-crates.toml` checks that the crate's macros never split and rejoin an ident with a tt. The `probes` of the key newtypes (`implements!`) live in the `cfg(test)` module `crates/crypto/src/key_probes.rs`, outside `src/keys`. `include!`, `include_str!` and `include_bytes!` in `src/keys`, an item of the `keys` module defined in a file outside `src/keys` (a `path` attribute), and a `cfg`, `cfg_attr` or `cfg!` predicate outside the closed set (`test`, `feature = "test-support"`, `pigeon_keys_audit`) are errors; `pigeon_keys_audit` is accepted only in the one `cfg_attr` of `src/keys/mod.rs`. The rule is positive: every `cfg` and `cfg_attr` identifier in any token stream of `src/keys` (attribute arguments, macro arguments, the matchers and bodies of `macro_rules!`) must be directly followed by a parenthesis group (`cfg!` may have a `!` first), and an attribute inside a `macro_rules!` body must not start with `$`. A predicate forwarded through a macro (`#[cfg $p]`, `#[$name(..)]` with the name `cfg` passed by the call, `cfg! $p`) is therefore an error, not an unread branch. A parser pass over every `.rs` file of `src/keys` records each macro invocation as `file:offset`, and `pigeon-keylint adapter-sites` requires the parsed invocations and the expansion call sites to match over both feature runs. Findings are driver errors; any condition the driver cannot decide fails the run.
- *Audit clippy pass.* The `audit` stage runs `cargo clippy` a second time on `pigeon-crypto` four times (`audit::PASSES`: the default features and `--features test-support`, each in the dev and in the release profile, and always `--no-deps`, so a workspace dependency such as `pigeon-platform` keeps its own rows while the adapter and the macros expanded in it stay judged; the default-feature runs lint the library alone (`--lib`) and the test-support runs every target (`--all-targets`), because `pigeon-crypto` has a dev-dependency on itself with `test-support` and cargo unifies that feature into any run that builds a dev unit: only the `--lib` runs compile `cfg(not(feature = "test-support"))`, the product itself, and the release runs are the only ones that compile `cfg(not(debug_assertions))`; `--features test-support` and not `--all-features`, because `lint-negative-controls` compiles deliberate violations of every row; a test of the support crate fails when the crate gains a feature nobody classified) with `--cfg pigeon_keys_audit` (which removes the one `cfg_attr(not(pigeon_keys_audit), allow(...))` of `src/keys/mod.rs`) and a generated `clippy.toml`: the committed one without the rows whose `reason` carries the adapter tag (the key bans). The generator reads its output back and fails unless it is exactly the committed file minus those rows, and it refuses a tagged row whose path does not start with `libsignal_` (a free-text edit of a `reason` must not switch a non-key ban off inside `src/keys`). The adapter therefore has to satisfy every other row of `crates/crypto/clippy.toml` (the `argon2`, `password_hash` and `ml_dsa` rows, for instance) without a suppression. `tools/dev/clippy-conf-dir-selftest.sh` names the Rust helper that sets `CLIPPY_CONF_DIR` for this pass as its one exception. The cfg is declared in the `unexpected_cfgs` check-cfg of the root `Cargo.toml`.
- Adding a trusted registry crate or changing the closed cfg set is a reviewed change: the security lead reads the macros that would then run inside the adapter.

**Release-profile code (criterion 15).** Code under `cfg(not(debug_assertions))` is compiled by no dev-profile run, so the type lint, the clippy rows and the audit pass would never see it. `run.sh` therefore also runs the workspace check with the driver in the release profile (all features and default features; the macro coverage of the adapter is judged over all four runs), `release-clippy` runs the clippy rows of `just clippy` with `--release` (the same two commands as the `clippy` recipe), and the audit pass has the release runs above. The mechanism is the compiler, not a spelling rule: a build script or a proc macro can switch a cfg on the profile without writing `debug_assertions`, and the release profile compiles that too. `lib.sh` pins the four release runs in the text of `run.sh` (`selftest.sh` refuses a `run.sh` without one). Cost: two more workspace checks, one more workspace clippy and three more crypto clippy runs per `just guards`.

**Macro origin: every macro that expands in a member comes from a reviewed crate (holder H-MO).** The text rule for the `clippy` cfg atom reads files, and a procedural macro of a dependency writes none: it can join an identifier from pieces (`paste`), build a `cfg(not(clippy))` from input, or tell a nightly from a stable compiler (`rustversion`), so the code clippy reads would differ from the code the product builds. The driver therefore judges, in every unit of every member (libraries, binaries, build scripts, tests, examples and benches), every local expansion: bang, attribute and derive macros, and every link of an expansion chain. An expansion whose definition is local to the unit (a `macro_rules!` of the unit's own crate) or lies in `core`, `alloc` or `std` of the sysroot is not judged. Any other must resolve by origin to a row of `tools/guards/keylint/expanded-macro-crates.toml`. Origin is not the macro's name or the crate name it prints: it is the definition file, which must be under the package directory of a crates.io source package in `$CARGO_HOME/registry/src`, and the package must be an entry of the root `Cargo.lock` with the registry source of the row and the checksum of the row. A path package (also one with the name and version of a row), a macro defined in a build-generated file, a proc macro of another member, a re-export under another name, a glob or an absolute path to the macro, and a chain whose outer macro is reviewed and whose inner one is not, are each refused (fixtures `f1` to `f10`, `tools/guards/keylint/fixtures/macro-origin/`, run by `driver/tests/macro_origin.rs`; `f1` to `f5` and `f10` also compile under plain stable `clippy -D warnings`, which is what proves the gap is real). `f11` is the set of tests of `support/src/macro_origin/tests.rs` that plant a changed, stale, duplicate, malformed and unlisted row against a locked package; `f12` is the tests of `tools/guards/src/clippycfg/tests.rs` that plant a tooling lock with a new dependency edge, an unlisted lock, a stale row and a joiner.

**String literals (the string channel of H-MO).** A reviewed macro can still turn text of a member into tokens: it can parse a string of its input (`syn::parse_str`, `.parse::<T>()`, `meta.value()?.parse`, `LitStr::parse`, `Ident::new`, `TokenStream::from_str`, `format_ident!`) and print the result into a type, path, const-generic or attribute position. libp2p-swarm-derive does it with the `to_swarm` string of a `#[behaviour]` attribute (`syn::parse_str` into `type ToSwarm = ...`), so `cfg(not(clippy))` can be spelled inside a string where no identifier of the file names it, and stable clippy passes the file. The clippy-cfg rule therefore refuses the word `clippy` in every string literal of every member and tooling file (plain, raw, byte and C strings, every escape decoded, `concat!` joined), with a positive list of reviewed files, `REVIEWED_ATOM_STRINGS` in `tools/guards/src/clippycfg/atomstrings.rs`: crate, file, the exact number of literals that name the word, the SHA-256 of their decoded texts in file order (length-prefixed, `concat!` joined), and a reason. A different count or digest (so an edited literal as well as an added one: a count alone would let a reviewed literal be swapped for another), a file without a row and a row whose file the run did not scan are findings (the message prints the new count and digest to put in the row after the literals have been read); rows are by file and never by position, so a macro of the file's own cannot widen a position rule, and a build script is never excused. Reading a row: after a reviewer has read every literal of the file, none stands in an argument of a macro that parses it into tokens or in an attribute whose macro does so (the four literals in attributes are the `reason =` of a lint attribute and three `thiserror` format strings). Doc comments are not string literals; none of the six procedural-macro crates reads a `doc` attribute (they only write them), and an explicit `#[doc = "..."]` is a literal like any other. With this rule no member string literal can carry the atom, member token paths are visible to the atom rule, and the macros a member invokes are judged records of their own, which is why a row of `expanded-macro-crates.toml` states what its macros convert and where the output goes. The fixture `fixtures/adversarial/string-channel-type-position` (test `a_string_a_macro_parses_into_a_type_is_refused_though_stable_clippy_passes` in `tools/guards/tests/adversarial.rs`) keeps the escape: a macro parses `[u8; if cfg!(...) { 4 } else { 8 }]` from a string into a type, stable `clippy -D warnings` passes, the product build fails its size assertion, the guard names the string, and a control crate with a string that does not name the word is silent.

A row is `package`, exact `version`, registry `source`, lock `checksum`, `class`, `reason` and `evidence`; the file is parsed strictly (an unknown key or class, a second row for the same package and version, a non-registry source, a malformed checksum, an empty reason or evidence, and a row for `paste`, `pastey` or `rustversion` are refused, and so is an empty file). The classes are `proc-macro` (a procedural-macro crate whose macros expand in member code), `declarative` (a library whose `macro_rules!` macros expand in member code) and `expansion-closure` (a crate in the lock closure of a reviewed procedural-macro crate: it is loaded when the macro runs, so a procedural-macro row brings a row for every package of its closure). The `reason` states what the macros can and cannot do and the `evidence` names the hits of the fixed risky-pattern list (`clippy`, `format_ident`, `Ident::new`, `parse_str`, `from_str`, parsing into a token stream, `env::`, `env!`, `option_env!`, `std::fs`, `include_`, `current_exe`, `args(`, `SystemTime`, `Instant`, `RUSTC_WORKSPACE_WRAPPER`, `CLIPPY`, `rustc_version`, `version_check`, `autocfg`) read at their lines, with the build script and its directives named; a grep that finds nothing is not evidence. The judgement of the union of every run is made by `pigeon-keylint macro-origin` at the end of the `workspace` stage: an expansion without a row, a row whose version, source or checksum differs from the lock (changed), a row nothing expanded (stale), a duplicate or malformed row, a closure package without a row, a run that expanded nothing locally, and rows that differ between runs all fail the run itself, not only a test.

The driver runs in the dev and release profiles of the workspace (all and default features), on `pigeon-platform` for wasm32, in the doctests and, as built, in every product and wasm row: the new `workspace` step `product and wasm build rows` runs `cargo check --locked` for the artifact build of the justfile `product` recipe (dev and release), each member alone as `tools/dev/product-member-check.sh` does (`pmc_plan`: `--lib` and `--bins`, no feature switch) and the two wasm test targets of `tools/dev/wasm/wasm-test.sh`, each with a clean slate of the members and a report required. Cargo unifies features per invocation, so these builds expand macros that no workspace run does (fixture `f10`). The list of rows is `tools/guards/keylint/macro-origin-runs.tsv`, compared with the recipes by `keylint_macro_runs_verdict` in `lib.sh` before anything runs (a row without a recipe and a recipe without a row both fail; `selftest.sh` plants each), and `keylint_macro_origin_wired` requires `KEYLINT_MACRO_ORIGIN=judge` on every driver run of `run.sh` except the one of the product rows. The driver refuses to start without the variable: `judge` fails on an unlisted expansion, `collect` only records (the driver's tests use it; the helper refuses to pass a `collect` run). The product and wasm rows use `judge-product`: the macro-origin rule and the key-type rule, without the suppression-site rule, because a product feature set is another set of nodes than the workspace runs compile and the pinned digests of the suppression rule describe those, while the key rule has no pins. The key rule must run on the rows: every workspace run (default features included) builds the dev units, where the dependency of `pigeon-crypto` on itself with `test-support` switches that feature on, so the default workspace runs do not compile `cfg(not(feature = "test-support"))` and a key type held only there (by inference, in a generic argument or across an await) outside the adapter would pass them; the rows, which build each library alone, and the audit pass (`--lib`), compile that shipped branch. Exactly one driver line of `run.sh` may use `judge-product`, and `keylint_macro_origin_wired` refuses it anywhere else. The key rule on the rows does not feed the adapter macro-site comparison of the workspace runs, which stays fail-closed for an adapter macro call that only a shipped-only branch holds.

*Update procedure for a row.* A new macro crate (or a version bump of one) fails the run with the name, version and where it expanded. Read the release for the same claims the existing rows make (no identifier, path or cfg built from input pieces that reaches an attribute, a cfg predicate or a macro call; no output that depends on the environment, the command line, files, time or the compiler; no cfg written that names clippy; the build script read and its outputs named), apply the risky-pattern list to the source in `$CARGO_HOME/registry/src` (the environment and identity words, and the text-to-token API classes: `parse_str`, `.parse::<T>()` and a typed `.parse()?`, `meta.value()?.parse`, `LitStr` with `.value()`, `.parse` and `parse_with`, `require_str_lit`-style helpers, `from_str` on a token stream, `parse2`, `parse_quote`, `Ident::new`, `format_ident!`, and `stringify!`), read every hit at its line and name it in `evidence` with the position its output reaches (attribute, cfg predicate, macro path, path, type, expression or binding name), write the row with the lock's version, source and checksum, and have the security lead review the diff. Do not add a row to make a run pass without that reading. `paste`, `pastey` and `rustversion` stay without a row: replace the dependency.

*Tooling workspaces (tool lock digests).* The tooling workspaces (`tools/guards`, `tools/guards/keylint`, `tools/dev/selftest`) are not members of the run above. Their holder is `REVIEWED_TOOLING_LOCKS` in `tools/guards/src/clippycfg/locks.rs`, the same family as `REVIEWED_BUILD_SCRIPTS`: the SHA-256 of every `Cargo.lock` that the walk of `tools/` finds (outside the exempt fixture trees), each row naming the procedural-macro crates of its lock (`serde_derive` and `thiserror-impl` for the two real workspaces) and stating that the lock holds no joiner and no discriminator. A lock whose bytes changed (a new package, a new dependency edge, another version or checksum), a lock without a row and a row without a lock fail `just guards`, and so does a tooling lock that names `paste`, `pastey` or `rustversion`, whatever its digest. To update: run the tooling build, read what changed in the lock (every new procedural-macro crate with the risky-pattern list above), compute `shasum -a 256 <lock>`, and replace the digest and, if the macro crates changed, the list and the reason in the row. No `cargo metadata` of a tooling workspace is needed for it.

**The unstable gates.** The text rule for the `clippy` cfg atom (`tools/guards/src/clippycfg`) allows `#[allow(clippy::x)]`, and on a compiler that accepts `#![feature(macro_attr)]` or `#![feature(macro_derive)]` a `macro_rules!` attribute or derive receives the item it wraps together with that allowed attribute and can split the atom out of it (`#[cfg(not($head))]` with `$head` bound to `clippy`): the code clippy reads then differs from the code the product builds. Cargo and the environment can open that channel in more ways than any text rule reads (a configuration key in any spelling, an `@argfile`, an `include`, a wrapper, an `[alias]`), so the holders are mechanisms, each with planted crates that fail without every element, and not lists of spellings. Four of them, one per place:

- *The cargo configuration is empty (the `cargo-config` stage of `run.sh`, between `toolchain` and `build`).* Cargo reads `.cargo/config.toml` (and the older `.cargo/config`) from the directory it runs in and from every ancestor, plus `$CARGO_HOME/config.toml`, and almost any key changes what a build or a clippy run does: `[alias] clippy = ["run", "-q", "--manifest-path", "<no-op>/Cargo.toml", "--"]` turns every `cargo clippy` into a program that exits 0 (a planted `unwrap` then passes `clippy -D warnings`), `[env] RUSTC_BOOTSTRAP` (plain, forced or crate-scoped `___,pigeon_platform`) lets stable code enable `#![feature]`, `rustflags` (inline, per target, in an `@argfile`), `build.rustc-wrapper`, `build.rustc` and `include` reach the compiler another way. The stage asks cargo what it decodes: from the repository root, in the environment of the run, `RUSTC_BOOTSTRAP=1 cargo -Zunstable-options config get --format json` with the stable cargo of `rust-toolchain.toml` and again with the pinned nightly cargo must print exactly `{}` on stdout and exit 0 (the variable is the command's own requirement, and it opens nothing else). Cargo's stderr is passed through, never swallowed; a failure prints the offending key paths and the files they come from with every value stripped (`keylint_config_offenders` keeps what stands before the first ` = ` and after the last ` # `). Every cargo command of `run.sh` runs from the repository root (one top-level `cd "$root"`, pinned by `selftest.sh`: cargo takes its configuration from the working directory). The stage ends with `check_cargo_config_controls`: planted roots in a temporary folder (`fixtures/cargo-config/cases.tsv`) each judged by the same `check_cargo_config`: an `[alias]` no-op, an `include` of a file with a forced crate-scoped `[env] RUSTC_BOOTSTRAP`, an `@argfile` in `build.rustflags`, rustflags under `[target.wasm32-unknown-unknown]`, `build.rustc-wrapper`, `build.rustc`, an escaped key (`["build"]`), the legacy `.cargo/config` file name, a configuration in the parent of the root, and `CARGO_HOME` pointing at a folder with a `config.toml` each fail with their key named and print no value (every planted value carries the text `PLANTED_VALUE_MARKER`, which must not appear in the output); the clean root passes. The files themselves are a closed list: the clippy-cfg rule (`tools/guards/src/clippycfg/cargoconfig.rs`) walks the whole repository and refuses every file named `config` or `config.toml` in a directory named `.cargo` unless it is the exact path of `LISTED_CARGO_CONFIGS` (today only `spikes/s1/.cargo/config.toml`, a stand-alone spike that no gate builds) or lies in an exempt fixture tree; a `.cargo` that is a symbolic link, or a config that is, and a listed path that no longer exists are findings. Fixtures `bad-clippy-cfg` (an unlisted config at the root, in a member, in a tooling crate, the legacy name, a `.cargo` link) and `pass-clippy-cfg` (the listed path), and unit tests in `tools/guards/src/clippycfg/tests.rs`, cover each.
- *The nightly keylint workspace* (`tools/guards/keylint`, built and linted by `run.sh`). Every nightly compile of it goes through one function, `held_cargo` in `run.sh`: `build` and `clippy --all-targets` (a gate in an integration test or an example is compiled by that run only). Every unit it compiles, build scripts and procedural macros included, gets `-Zallow-features=rustc_private` (the `allowed_features` row of `run.sh`: the one gate the driver uses) as the last compiler argument, which no flag source can widen because rustc keeps the last `-Zallow-features` it is given: `rustc-held.sh` is the `RUSTC_WRAPPER` and appends it, outermost in the chain wrapper, workspace wrapper, compiler. The ablation of this function (every element removed in turn, each run over every row of `cases.tsv` in both modes; table below) decided the element list: an element that no row needs is not in it. The driver binary that the later stages run is the one built under `held_cargo`; the driver's own tests (`nightly_cargo test`) run in a target folder of their own, `KEYLINT_TEST_TARGET` (default `/target/keylint-test`, in the card volume; `./dev` does not forward the variable, so the default applies unless it is set inside the container; `selftest.sh` refuses a `run.sh` whose default equals the held one), because their fixture tests start child cargos that inherit the environment and a test build relinks the driver. `build` ends with `check_unstable_features`: every crate of `tools/guards/keylint/fixtures/unstable-features/cases.tsv` is copied to a temporary folder (`@HOST@` becomes the host triple) and run under `held_cargo` as `cargo build` and as `cargo-clippy clippy --all-targets` (a row names one or both), and each must be refused with the exact text of its row (`error[E0725]: the feature `macro_attr` is not in the list of allowed features`, with the name of the gate in backticks as rustc prints it; the `-Zcrate-attr` row ends in E0658 because its feature line is not there): N2 and N3 (`macro_attr`, `macro_derive`), `cfg_attr`-wrapped, an integration test, every rustflags source (`build.rustflags`, `[target.'cfg(all())'] rustflags`, `[profile.dev] rustflags` under `profile-rustflags`, `[unstable] allow-features`, `cargo-features` in the manifest with and without `-Zcrate-attr`, `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`), a config `build.rustc-wrapper`, `build.rustc-workspace-wrapper` and `build.rustc` and the same through the environment (`RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTC`), a `build.rs` with a feature under `[unstable] host-config` and `target-applies-to-host = false` without and with `[host] rustflags` widening the list, under `CARGO_BUILD_TARGET=<host triple>` and under a config `build.target`, a procedural-macro crate with a feature under `CARGO_BUILD_TARGET` and under `target-applies-to-host = false`, and a planted clippy-warning crate that the held clippy must still fail with `CARGO_ALIAS_CLIPPY=<no-op>` and with `CARGO=<no-op script>` in the environment; the `ok` crate with `rustc_private` alone must build. `selftest.sh` (docker-free) pins the text of `run.sh`: every element of `held_cargo`, every keylint compile through it with `--all-targets` on the clippy line, a test target folder that differs from the held one, and the verdict function, each with a planted bad text.
- *Stable code: the clippy runs hold the channel itself.* The `release-clippy` stage runs the workspace row and the wasm row of `just clippy` in the release profile (the workspace with `--all-targets`; `pigeon-platform` on `wasm32-unknown-unknown`) through `held_stable_clippy` in `run.sh`. `held_stable_clippy` runs from the repository root (cargo reads its configuration from the working directory), sets `RUSTC_BOOTSTRAP=-1` (rustc then refuses every `#![feature]` and every `-Z` flag of every unit, build scripts and procedural macros included, on a stable compiler and on a nightly reached by a toolchain switch; a forced `[env] RUSTC_BOOTSTRAP` in a configuration would beat it, which is why the `cargo-config` stage must hold), empties `RUSTC_WRAPPER` (a wrapper could open the channel for the compiler it starts; the image itself sets `sccache` there), runs the program `cargo-clippy clippy` (`cargo clippy` runs any program that an `[alias] clippy` or the variable `CARGO_ALIAS_CLIPPY` names) with `CARGO` set to the toolchain's own cargo (`cargo-clippy` runs the cargo that `CARGO` names, so a planted one would be started), and first removes every package of the workspace from the target folder, for the host and for the `--target` of the run (cargo's fingerprint ignores `RUSTC_BOOTSTRAP`, so a unit that an earlier run built with the channel open would be reported fresh and never recompiled under the pin; cargo refuses to clean a folder without its `CACHEDIR.TAG`, so the function writes the tag into a folder that lacks it). The two real rows and the canary share the function, and `selftest.sh` refuses a `run.sh` with any clippy call outside `held_cargo`, `held_stable_clippy` and the canary's plain run, or with one element of the function missing. `check_stable_canary` then judges the matrix `fixtures/stable-canary/cells.tsv` (54 cells): three planted crates (`canary-feature` has `#![feature(macro_attr)]` in the crate, `canary-macro-attr` uses a `macro_rules!` attribute and has no feature line, so it needs `-Zcrate-attr` from the environment, `canary-build-script` has the feature in its `build.rs`) on the host and on `wasm32-unknown-unknown`, each under one hostile condition: none (the baseline, refused with no proof), a plain `RUSTC_BOOTSTRAP=1`, a crate-scoped `RUSTC_BOOTSTRAP=___,<crate>`, `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` with the crate attribute, an `RUSTC_WRAPPER` script that opens the channel, `CARGO_ALIAS_CLIPPY` naming a no-op package, `CARGO` naming a no-op script, a `rust-toolchain.toml` in the crate that switches to the pinned nightly, a target folder primed by an unpinned compile, and a run that starts in a subfolder whose `.cargo/config.toml` forces `RUSTC_BOOTSTRAP`. Every cell runs twice: the held clippy, which must be refused with the exact text of the cell (`error[E0554]: `#![feature]` may not be used on the stable release channel`, the nightly variant for the toolchain row, `error[E0658]: `macro_rules!` attributes are unstable`, or cargo's `failed to run `rustc` to learn about target-specific information` when the `-Zcrate-attr` flag is refused while cargo probes the compiler). and the plain clippy of the run with the same environment (the proof column: it must compile, or the no-op must exit 0, so that the condition really opens the channel or empties the lint without the holder; a primed cell is proved before the held run, because the clean slate removes its primed units). A cell whose proof fails is a dead cell and fails the stage. Two rows that one might expect are not cells, and the reason is probed: there is no plain `RUSTFLAGS` row for `canary-feature` and `canary-build-script` (they carry their own feature line, so the flag enables the feature twice and the plain run fails with `the feature has already been enabled`, which proves nothing; every `canary-macro-attr` cell carries `RUSTFLAGS=-Zcrate-attr=feature(macro_attr)` because it cannot compile without), and `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` is a row for `canary-macro-attr` only for the same reason. A `RUSTC=<script>` is not a row: clippy-driver compiles in its own process and never runs the script, so a probe with one fails without any holder. The ablation (every element removed in turn, over all 54 cells; table below) decided the list.
- *Source: a closed allowlist of feature gates.* The clippy-cfg rule has a closed allowlist of feature gates (`ALLOWED_FEATURE_GATES` in `tools/guards/src/clippycfg/features.rs`): every `feature(..)` inside an attribute of any member or tooling file (direct, inside `cfg_attr` at any depth, or as `r#feature`) is refused, except the one row `rustc_private` in `tools/guards/keylint/driver/src/main.rs`; a test compares that row with the `allowed_features` line of `run.sh`, and a row whose file no longer enables its gate fails as stale. A backslash is refused in every TOML basic string of a manifest or cargo config the rule reads (key, header or value, single-line or multi-line), so no cfg name is spelled by an escape; no manifest or config of the repository has one.

Ablation of `held_cargo` (29 planted rows, build and clippy each):

| Element removed | Rows it alone refuses (compiled when removed) |
| --- | --- |
| `RUSTC_WRAPPER=rustc-held.sh` (the appender) | `env-RUSTC_WRAPPER`, `host-build-script-nohost-widened` (`[host] rustflags` under `target-applies-to-host = false` beats every other flag source) |
| `RUSTC_WORKSPACE_WRAPPER=` (empty) | `config-workspace-wrapper`, `env-RUSTC_WORKSPACE_WRAPPER` (build) |
| `RUSTC=rustc` | `config-rustc`, `env-RUSTC` |
| `RUSTUP_TOOLCHAIN=<nightly>` | all 29 rows (the stable cargo would run) |
| `cargo-clippy clippy` (the program) | `env-CARGO_ALIAS_CLIPPY` |
| `CARGO=<pinned nightly cargo>` | `env-CARGO` |
| `CARGO_ENCODED_RUSTFLAGS` and the CLI `-Zallow-features` (the card's list) | none of the 29 rows: with the appender last, no flag source can widen the list, so neither is in the function |

Ablation of `held_stable_clippy` (54 canary cells):

| Element removed | Rows it alone refuses (compiled when removed) |
| --- | --- |
| `cd` to the root | `subdir-*` (6) |
| `RUSTC_BOOTSTRAP=-1` | `bootstrap-1-*`, `bootstrap-scoped-*`, `target-rustflags-*`, `toolchain-*` (20) |
| `RUSTC_WRAPPER=` | `wrapper-*` (6) |
| `cargo-clippy clippy` (the program) | `alias-*` (6) |
| `CARGO=<own cargo>` | `cargo-noop-*` (6) |
| clean slate (host and target) | `primed-*` (4) |

Not covered here, and each a separate guard: an environment that only a `justfile` or CI recipe sets for the product build (that is the invocation, not a file the rule reads or a stage that runs from the repository root: `CARGO_ALIAS_CLIPPY`, `RUSTC_BOOTSTRAP` in a recipe).

**Currency of the key list.** `key-type-exclusions.toml` is the reviewed, closed list of the public types of the libsignal key modules that are not key types (algorithm tags, errors, markers, aliases that resolve to `kem::Key`), stamped with the libsignal revision. `currency` reads the rustdoc JSON of `libsignal-core` and `libsignal-protocol` at the revision in `Cargo.lock` and requires the key rows plus the exclusions to equal the public types of `libsignal_core::curve`, `libsignal_protocol::kem` and `libsignal_protocol::identity_key`. A new public type nobody classified, a renamed or removed key type, and a libsignal bump whose stamp was not regenerated and reviewed all fail. After a bump: read the new public types, classify each one as a key row (in `crates/crypto/clippy.toml` and the ban list) or as an exclusion, set the stamp to the new revision, and have the security lead review the diff.

**Fails closed** (each has a control in `tools/guards/keylint/driver/tests/fail_closed.rs` or `doctests.rs`): the driver binary missing or not started by `run.sh` (no `KEYLINT_ROOT` or `KEYLINT_REPORT_DIR`); the nightly of `pin.env` differing from `tools/refactor/Dockerfile`, a different `rustc -vV` commit, or a missing component; an unreadable, malformed or empty key list; a key path that a dependency no longer defines; an adapter crate that does not declare the module `keys` exactly once; a type that cannot be normalized; a unit that never reported (cargo skipped it as fresh); a doctest run that never started the driver; a libsignal revision that differs from the stamp.

**Bumping the nightly.** Change `NIGHTLY` and `RUSTC_COMMIT` in `tools/guards/keylint/pin.env` together with `ARG NIGHTLY` in `tools/refactor/Dockerfile` (the pin shared by `just public-api` and the key-type lint), rebuild the image with `image.sh`, and fix whatever rustc changed in `tools/guards/keylint/driver` (`#![feature(rustc_private)]` has no stability promise). The structure is one driver crate with one module per rule, so a later rule (the planned `cfg` witness check) is a sibling module that reuses the unit, report and coverage code.

## Card tier: `just ci-crate`

`./dev just ci` is the release tier: every stage over the whole workspace. A card
that touches one crate does not need all of it. The card tier has two modes (handbook,
Definition of Done, step 2):

- **Owner mode**, `./dev just ci-crate <package>...` (package names as `cargo -p` takes
  them, for example `pigeon-sdk`): fmt, clippy on the packages you name and everything
  that depends on them (`--all-targets`, which covers the `cargo check --all-targets` of
  the dependents, so an API break costs no round), and the tests of the packages you
  name plus the workspace-scanning tests. It does **not** run the tests of the
  dependents: its output says so, and it is not review evidence.
- **Review mode**, `./dev just ci-crate-review <package>...` (below): the dependents'
  tests, once, by the reviewer, on a forced rebuild.

Owner mode checks the packages you name and everything that depends on them:

1. **The set.** `tools/dev/ci-crate.sh` reads `cargo metadata` and takes the named
   packages plus every workspace member that reaches one of them through a normal,
   build or dev dependency (a reverse-dependency closure). The metadata is read with
   `--all-features`, so the set is a superset of the crates nextest's `rdeps()`
   selects (closure ⊇ rdeps): an optional internal dependency that is switched off,
   or a `cfg(windows)` or `cfg(wasm32)` edge, still counts here, while nextest may
   skip those crates. fmt, clippy and doc therefore always cover every crate whose
   tests run. A name that is not a workspace member, no name, or metadata it cannot
   parse stops with exit 2; `pigeon-guards` stops with "tools/guards is its own
   workspace: use just guards".
2. **Self-test first.** A real run starts with `bash tools/dev/ci-crate-selftest.sh`
   (docker-free, about 15 s, printed as `ci-crate: selftest passed in N s`) and stops
   with exit 1 and the self-test's own output when it fails; no stage runs after a red
   self-test. The self-test reads the repository (the scan completeness guard and the
   anchors of `cc_scan`), so a card that deletes a marker file, or adds one without its
   row in `tools/dev/ci-crate.sh` or the self-test, fails its own card tier instead of
   leaving the drift red on `main` for a later card. `ci-crate-plan` does not run it.
   The self-test's own end-to-end runs set `CI_CRATE_SELFTEST_RUNNING` to skip this step
   (no endless recursion); a real run that sets it prints a loud warning, like the other
   test overrides, and `./dev` does not forward it.
3. **Stages**, in this order, all of them run even after a red one and the run ends
   with one PASS/FAIL line each (the runner of `just ci`, `tools/dev/ci-stages.sh`):

   | Stage | Runs |
   | --- | --- |
   | `fmt` | `cargo fmt -p <set> --check` |
   | `clippy` | `cargo clippy --locked --all-targets -p <set> -- -D warnings`; with `pigeon-platform` in the set also its `wasm32-unknown-unknown` run, as in `just clippy` |
   | `members` | `bash tools/dev/product-member-check.sh <set>`: each crate of the set checked ALONE, one `cargo check -p <crate> --locked --lib --bins` each (`--lib` or `--bins` only when the crate has that target), no dev targets and no feature switch, so a name gated behind a feature that only another crate enables cannot compile in a crate that never enables it. Always runs, after `clippy`, whatever the set |
   | `test` | `nextest-groups-check.py`, `just node-prebuild`, then one `cargo nextest run --workspace -E 'package(<package>) \| ... \| <scan terms>'` with one term per package you named (not their dependents, which are the reviewer's run), plus the workspace-scanning tests (below) |
   | `doc` | `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps -p <set>` |
   | `guards` | `just guards-card`: the selector's self-test, then the guard families the changed files can turn red (below); `guards-scan` on every card |
   | `reuse`, `flows` | the recipes of the same name, whole repository (they are cheap) |
   | `product` | `just product` (the build check of the product binaries, then every workspace member checked alone, as in `members` but for all of them), only when `pigeon-crypto`, `pigeon-platform`, `pigeon-node` or `pigeon-cli` is in the set |
   | `wasm` | `just wasm`, only when `pigeon-crypto` or `pigeon-platform` is in the set |

   There is no `deny` and no `shellcheck` stage: a card that changes a crate's
   `Cargo.toml` runs `./dev just deny` too (and `./dev just shellcheck` if it touches a
   shell script, which already puts it on the full tier, item 6). There is no timing
   stage.
   **Tests that depend on files outside their crate always run.** The `test` stage
   adds them to every run, whatever the packages, because `rdeps()` alone skips them
   when their crate is not a dependent of the one you named. They are the `cc_scan`
   entries of `tools/dev/ci-crate.sh`, whose header says why:
   - Walk the whole workspace: `pigeon-proto` `signing_domains::` (the registry of
     `pigeon.` literals scans every `.rs` file of `crates/` and `apps/`) and
     `pigeon-crypto` `trusted_revocations` (only the allowed product files may name
     the unsigned revocation function).
   - Run another crate's binary: `pigeon-sdk` `node_wire` starts the real
     `pigeon-node` (the sdk cannot depend on node, ADR 0004).
   - Read a guide: `pigeon-cli` and `pigeon-node` `guide_tests::` compare
     `docs/guide/cli.md` and `docs/guide/node.md` with the program.

   Each entry names an anchor file that must exist, and the module entries
   (`signing_domains`, the two `guide_tests`) also a `mod <name>;` declaration in it;
   if either is gone the `test` stage fails with "scan anchor missing" or "no longer
   contains" instead of selecting nothing. A new test of these kinds goes into
   `cc_scan` in the same card: the completeness guard in `ci-crate-selftest.sh` fails
   for any `.rs` file under `crates/` or `apps/` that carries a marker (a `"../..`
   literal, `ancestors()`, two `parent()` calls in one statement,
   `var("CARGO")`, `CARGO_MANIFEST_DIR`, `ParentDir`, `current_dir()`, `current_exe()`,
   `file!()`, another crate's `CARGO_BIN_EXE_`, `cargo build -p`) and is neither
   covered nor on its reviewed exclusion list (the guard is a closed allowlist: a
   file that names where it lives is a marker file, whatever the shape of the walk;
   a new file of that kind needs a reasoned row). Every marker is planted in a
   scratch copy by the self-test.
   **Guard families on the card tier.** The key-type lint alone took 236 s of
   the 305 s that `just guards` cost on a warm card volume (the guard tool's own tests 38 s,
   the scan 6 s), and every card paid it. The card tier now runs the families that the
   changed files can turn red: `tools/dev/guards-select.sh`, run by `just guards-card`
   (no parameters), after its own docker-free self-test
   (`tools/dev/guards-select-selftest.sh`, also a step of `just ci-selftest`). It prints the
   base commit, the number of changed files, one `RAN` or `SKIP` line per family (paths
   only, never git configuration, remote URLs or git's own messages) and the seconds each
   family took, and the cross-namespace reminder when a changed path asks for it (item 7). The gate does not select: `just guards`, and with it `just ci` and the
   clean-clone run, runs all three families whatever changed, so a skip on a card is a
   deferral to the gate and never an exemption.

   The selection is a closed table over the changed paths, first row wins, and a path that
   matches no row selects every family (a new kind of file costs time, never coverage):

   | Changed path | Families that run |
   | --- | --- |
   | anywhere outside `tools/guards`: a file called `Cargo.toml`, `build.rs`, `.gitignore` or `rust-toolchain*`, or any path through a `.cargo` folder (checked before the rows) | all three |
   | `tools/guards/keylint/**` | scan, self-tests, keylint |
   | `tools/guards/**` | scan, self-tests |
   | `docs/adr/0004-crate-graph.md`, `deny.toml` | scan, self-tests |
   | `Cargo.lock`, any `clippy.toml` or `.clippy.toml` outside `tools/guards` | all three |
   | `docs/**`, `design/**`, `site/**`, `.config/nextest.toml` | scan |
   | `crates/core`, `crates/crypto`, `crates/platform`, `crates/store` under `src`, `tests`, `benches`, `examples` | all three |
   | any other member (`crates/<x>`, `apps/<x>`, a closed list compared with the root `Cargo.toml`) under `src`, `tests`, `benches`, `examples` | scan, keylint |
   | `justfile`, `dev`, `tools/dev`, `tools/refactor`, Dockerfiles, `e2e`, every other path | all three |

   The four crates of the owner row are the owners of every `pigeon_<x>::` item that a
   member `clippy.toml` bans: renaming one of them leaves the ban unreachable, which clippy
   reports as a warning that `-D warnings` does not turn into an error, and only the
   guard tool's own tests see it (`clippy_bans`). The selector's self-test compares that
   list with the `clippy.toml` files in both directions, and the member list with the root
   `Cargo.toml`.

   The changed set is `git diff` against the merge base of `HEAD` and `refs/heads/main`
   plus the untracked files that `.gitignore` files do not hide (`.git/info/exclude` and
   `core.excludesFile` are not read, so they cannot hide a change), listed by git in a
   closed environment with the configuration it depends on switched off. Every family runs
   when that set cannot be trusted: no git, any git call that fails, not a repository, another
   repository around the tree, no `refs/heads/main`, no merge base, a shallow clone, an
   unborn `HEAD`, an empty set, an assume-unchanged or skip-worktree entry, a gitlink, a path
   ending in `/`, one of `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`,
   `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES` or `GIT_COMMON_DIR` set, or an
   ignored file under `crates`, `apps` or `tools/guards` other than `target`,
   `node_modules`, `__pycache__` and `.DS_Store`. No argument, environment variable or
   `just` variable changes the selection (an argument is exit 2) and nothing is cached
   between runs. In a card worktree `./dev` mounts the main tree's `.git` read-only at its
   host path, because the `.git` file of the worktree names it there; a main tree gets no
   extra mount, and no environment variable is added. The studio links of a card worktree
   are hidden by anchored patterns in the root `.gitignore` (`/.claude`, `/.studio`,
   `/planning`, `/tools/kanban`, `/tools/studio`: a folder pattern with a trailing slash does
   not match a symlink), so they are not part of the changed set and no table row names them.
   A tracked file at one of those names, or a path below one, is an unknown path and selects
   every family.

   What a skip defers to the gate (`just guards`, or the clean-clone run):
   - Self-tests skipped (a source change under a member other than `core`, `crypto`,
     `platform`; a change under `docs`, `design`, `site` or `.config/nextest.toml`): the guard
     tool's own `cargo fmt`, `clippy` and tests are not run, including its tests of the
     real workspace (the ban rows of `deny.toml` and the reachability of the ban rows in
     the member `clippy.toml` files, the crate graph of ADR 0004, the workspace lint and
     `unsafe` configuration, the file-size rule). Most of them read files that a card of that
     kind does not change, but not all: some rows of the guard tool name source items of other
     crates, and a stale one is found only by the guard tool's own tests (the draw-site list
     `DRAW_SITES`, the random-source implementation list `RNG_IMPL_SITES`, and the used checks
     of the approved-list rules). The owner row above covers the clippy ban rows only. A skip
     defers these stale rows to the gate, and a card that renames or moves such an item is
     named in its brief with `just guards-self-tests` to run.
   - Key-type lint skipped (a change under `docs`, `design`, `site`, `.config/nextest.toml`,
     `tools/guards` outside `keylint`, `docs/adr/0004-crate-graph.md` or `deny.toml`): the type
     rule for libsignal key types, the suppression-site and macro-origin rules, the release
     profile clippy rows and the audit clippy pass of `tools/guards/keylint` are not run.
     Every card that changes member source runs them.
   - The scan always runs.

4. **`wasm` needs the wasm image.** `./dev` picks it only for `just ci` and `just
   wasm`; for the card tier write `DEV_WASM=1 ./dev just ci-crate pigeon-crypto`.
   Without the image the stage fails with that hint, it never skips. The same holds for the
   `secret-service` stage, which needs `dbus-run-session` from the same image. A real owner
   run checks both tools for the stages it selected before its first stage (and before the
   self-test): when `node` is missing for a selected `wasm`, or `dbus-run-session` for a
   selected `secret-service`, it prints the hint of each such stage, runs and marks no stage
   and exits 2, so a card tier that would fail at its last stage does not spend the minutes of
   the stages before it. The check reads the stage list of the plan, never a second copy; it
   does not run for `--plan`, `--review` or `--clean-only`; the check inside each stage stays.
   `./dev` does not pick the image for the card tier: the caller does. A producer group
   script sets `DEV_WASM=1` when `./dev just ci-crate-plan <crates>` lists `wasm` or
   `secret-service`.
5. **Dry run.** `./dev just ci-crate-plan <package>...` prints the set, the stages
   and the exact commands, and runs nothing.
6. **When the card tier is enough (closed list).** Only when every file the card
   changes is under `crates/<x>/`, `apps/<x>/`, `docs/`, `internal/` or `design/`,
   plus group entries in `.config/nextest.toml`. A change to a crate's `Cargo.toml`
   also runs `./dev just deny`. **Anything else runs the full `./dev just ci`**: the
   root `Cargo.toml`, `Cargo.lock`, `justfile`, `dev`, `clippy.toml`, `rustfmt.toml`,
   `rust-toolchain.toml`, `deny.toml`, `REUSE.toml`, Dockerfiles, `e2e/`, `tools/`,
   `.studio/`, the workspace guards, or a change to every crate (handbook, Definition
   of Done). The list is closed on purpose: a file that is not on it is a shared
   input that other crates' fmt, clippy, deny or shellcheck read, and the card tier
   would not see them go red. Use a warm volume (handbook, "Warm volumes"): on a cold
   volume the first run compiles everything.

   A card that changes a file under `docs/` or `internal/` still names the crate whose
   tests read it (the `cc_scan` guide tests run in every call, but the `fmt`, `clippy`
   and `doc` stages cover only the crates you name):

   | File | Crate to name |
   | --- | --- |
   | `docs/guide/cli.md` | `pigeon-cli` |
   | `docs/guide/node.md` | `pigeon-node` |
   | `docs/adr/` (ADR text and `docs/adr/vectors/`) | `pigeon-crypto` and `pigeon-proto` |

7. **The cross-namespace host step.** A card whose diff touches `zbus`, `rustix` or `nix` (a row of `Cargo.toml` or
   `Cargo.lock`), the bus adapter `crates/platform/**/bus.rs`, the test `crates/platform/**/cross_namespace.rs` or the
   runner (`tools/dev/secret-service/cross-ns.sh`, `cross-ns-daemons.sh`, `count-check.sh`) also runs
   `bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card>` on the host ("The cross-namespace test"), once on
   the final tree, and its hand-back and its review carry the result. A card on the full tier for these paths (a lock
   change always is, item 6) runs it by hand too: `just ci` does not. The stage `guards` prints the reminder: a line
   `guards-card: REMIND cross-ns (<path>)`, at the start and again at the end of a green run, for each of these changed
   paths: the root `Cargo.toml` and `Cargo.lock`, `crates/<x>/Cargo.toml`, `apps/<x>/Cargo.toml`,
   `crates/platform/**/bus.rs`, `crates/platform/**/cross_namespace.rs` and the three scripts above, and also when the changed set cannot be read (the cases where every family runs).
   The list is wider than the rule on purpose: a path match cannot see which package of the `zbus`, `rustix` or `nix`
   closure an edit moved (a `zvariant`-only lock bump changes the bus without naming `zbus`), so every card that gets
   the reminder runs the host step.
   The reminder changes no selection and no exit code, and the gate (`just guards`) has none: the gate runs the host step
   from the section "Host steps at the slice end and the gate". `tools/dev/guards-select-selftest.sh` holds the table (cases 51-54) with a mutation control
   for every row.

### Review mode: `just ci-crate-review`

`./dev just ci-crate-review <package>...` (name every crate the diff changes; the reviewer
reads no changed-file list and the script calls no git) is the reviewer's run of the
dependents' tests (user decision 2026-11-01). `./dev just ci-crate-review-plan` prints
its commands. In this order, stopping at the first failure of steps 1 to 3:

1. The docker-free self-test (as in owner mode).
2. The target root gets cargo's `CACHEDIR.TAG` if it has none (the root of a docker volume has
   none, and `cargo clean -p` refuses it).
3. `cargo clean -p` of every package of the metadata whose source is null: the workspace
   members and any path dependency outside the workspace, not only the closure of the named
   packages. Then a sweep that removes `<package>-*` from every `.fingerprint` folder below the
   metadata `target_directory`: the debug and release folders, the wasm and other triple
   folders, and the nested builds of trybuild (`tests/trybuild/debug` and
   `tests/trybuild/<triple>/debug`, which `cargo clean -p` never reaches, and which include
   the generated `<member>-tests` packages). Then a check that no such entry is left; if one is,
   the run fails with exit 1 and names the path. The exit status of `cargo clean` proves
   nothing (a clean of the wrong folder removes nothing and exits 0), so the check is the
   post-condition. A new workspace member or path dependency needs no edit of the script; metadata
   it must not sweep on (no members, no `source` key, a relative or empty target directory, the
   filesystem root, a `..` part, a package name outside `[a-z0-9_-]`) stops with exit 2.
4. `nextest-groups-check.py`, `just node-prebuild` (after the clean, so the node is built from
   the cleaned tree), then `cargo nextest run --locked --workspace --no-fail-fast
   --no-tests=fail -E 'rdeps(<package>) | ... | <scan terms>'`: the tests of the named packages
   and of every dependent, and the workspace-scanning ones. A test that runs after a failed
   clean is never started.
5. `cargo clippy --locked --all-targets -p <packages> -- -D warnings`, through the same stage
   as owner mode (so it runs with the clippy configuration directory variable removed); with
   `pigeon-platform` named, also its wasm row.

Steps 4 and 5 are stages with a PASS/FAIL line each (`review_test`, `review_clippy`), and
the run exits 1 when one fails. A run with a test override (`CI_CRATE_METADATA`,
`CI_CRATE_JUST`) prints "not a review result". The approve table of a reviewer names
`ci-crate-review`. The result binds one tree: a source edit after the run means a rerun.

**Why a clean is needed.** Cargo decides that a unit is fresh from the mtime of its sources
against the build time it recorded. A source edit with an old mtime (`rsync -a` copy-back,
`touch -d`, a restored copy) therefore leaves a stale green on a reused target volume (probe
SL-ASK-RERUN F1: `touch -d 2020` returned exit 0, a plain `touch` exit 101). A clean of the
members alone is not enough: a `#[derive(Debug)]` added to a secret type with an old mtime
stayed green in a trybuild compile-fail case, because trybuild keeps its own build output under
`<target>/tests/trybuild` (finding S1 of SL-HOLD-PS953). The live self-test
(`./dev just ci-crate-live-selftest`) plants an old-mtime edit in a crate under test, in a
compile-fail case, in a pass case, in an included file and in the input of a build script, shows
each green without the recipe or with the member clean alone, and red at the broken test, by name,
with it.

**What stays owner-tier on a reused volume.** The doc, members, product and wasm stages are not
in review mode: an old-mtime edit can leave them stale on a reused volume, and the gate from a new
volume holds them, failing loud (ADR 0004 section 10, row 5). Two reviewer duties no script holds:
name every crate the diff changes, and look for a new nested `cargo` whose target directory is
outside the target root (none today: `clippy_disallowed`, the sdk `node_process` and the cli
`notice_support` helpers use the outer target, and the three trybuild users are swept).

**The same hole in the other targets.** The key-type lint and the guard tool write into
reused target folders too, and each now cleans first:

- `tools/guards/keylint/run.sh`, stage `build`: `cargo clean --package` of the packages of the
  keylint workspace in the driver folder and in the folder of the driver's own tests, before the
  build, the clippy run and the tests; a refused clean ends the run (`keylint_clean_members`
  and `keylint_build_cleans_first` in `lib.sh`, self-tested in `selftest.sh`).
- Stage `audit`: `support/src/audit.rs` runs `cargo clean -p pigeon-crypto` (with `--release` in
  the release profile) before each of its four clippy runs, and ends the pass when a clean fails;
  `run.sh` tags the target root first.
- `just guards-self-tests` and `just guards-scan` depend on a private recipe, `_guards-clean`,
  that runs `tools/dev/guards-clean.sh`: it tags the target root and cleans `pigeon-guards` (one package,
  no nested build). The recipe is that one variable-free line so the dry-run pin of the guards path
  (`tools/dev/guards-select-selftest.sh`, case 40: the clean line, then the five command lines) holds.
- Checked and without a hole: the keylint workspace rows (they clean the members of each profile
  and target first), the doctests (members cleaned by the same runs) and the release clippy rows
  (`held_stable_clippy` removes every package first).

**R0**, the cost of the review run: measured once on one card (2026-11-04), `./dev just ci-crate-review pigeon-store pigeon-core`, on the card volume (a clone of the warm `pigeon-target`), sccache on, two other containers running on the host: 1103 s in all, of which `review_test` 1039 s (the rebuild of the 13 workspace packages after the clean, then 2123 tests: `pigeon-core` has dependents in sdk, node, cli and sdk-node) and `review_clippy` 43 s. The sweep found one `.fingerprint` folder (`target/debug`): the volume held no nested trybuild build, so any trybuild case built cold inside `review_test`. The earlier 62 s (SL-PS952) predates the sweep and the forced rebuild. The cost is the price of a result that an old-mtime edit cannot make stale; a leaf crate has fewer dependents and costs less. Run it once, on the final tree.

**Clean only**: `bash tools/dev/ci-crate.sh --clean-only <target> [--prebuilt <package>...]` runs steps 2 and 3
of the review mode on their own, for the group runner (`gm_workspace_sweep`, "Group-run mutants in place"): the
`cargo clean -p` of every package whose source is null (every workspace member and path dependency, whatever the
`--prebuilt` names), the fingerprint sweep of every `.fingerprint` folder below the target and its post-check, and with
`--prebuilt` the removal of `<target>/prebuilt` (the prebuilt node), checked afterwards. It runs no self-test and no
stage, prints the loud override line when a test override is set, and removes nothing else: the third-party output of
the volume stays. It refuses with exit 3, before removing anything, when `cargo metadata` fails or is unsafe, when
`<target>` is not the target directory of the metadata, or when a `--prebuilt` name is not a package to clean. Exit 0
swept and checked, 1 a step failed (a clean, a surviving fingerprint, a prebuilt node still there), 2 usage. Its sweep
line is the one the runner reads: `ci-crate: sweep: <folders> .fingerprint folders under <target>, <n> entries removed`.
`tools/dev/warm-target.sh` sources the script, which defines functions only.

Self-tests: `bash tools/dev/ci-crate-selftest.sh` (docker-free; fake metadata with
dev, build and target-specific edges, planted bugs in the set computation, the golden
plan of every command line, and `cc_main` run end to end with a fake command runner:
each command prefix failing in turn must turn its own stage red, exit codes 0, 1
and 2, and the review mode with a fake cargo: the golden plan, the clean of every member and of a
path dependency outside the closure, the sweep over every kind of `.fingerprint` folder, a surviving
fingerprint, a failed clean, the unsafe metadata refusals and the exit codes, and the clean-only entry
(every package cleaned, every kind of folder swept, the prebuilt node removed only on request and checked, the
refusals with exit 3 before anything is removed, the failures with exit 1, the usage errors with exit 2), and the
stage preconditions (a plan that lists `wasm` stops before its first stage without `node`, one that lists `secret-service` without
`dbus-run-session`, each with the stage hint and exit 2, and both go on to their first stage when the tool is there; a plan without
those stages needs neither; `--plan`, `--review` and `--clean-only` never check; the "without" runs use a PATH of their own that is
proven to hold neither tool); part of
`just ci-selftest`), `bash tools/dev/ci-crate-mutants.sh` (docker-free;
mutates a copy of `ci-crate.sh` in 59 ways and a copy of the self-test in 10 (69 mutants in all; a
dropped guard marker or anchor control), for example a masked clippy
status, `fmt` without `--check`, dropped build or target edges, dropped scan terms; the self-test must
fail for every one, and the runner exits 1 listing any survivor; the copies sit in the layout
`<scratch>/<id>/tools/dev` plus `<scratch>/<id>/justfile` (the self-test reads `../../justfile` when `just`
is installed, as inside `./dev`), and a first no-op row M0 (old text = new text) must report `SURVIVED`,
else the runner exits 2 before any mutant is judged; `just ci-crate-mutants`) and `./dev just ci-crate-live-selftest` (a scratch workspace
with the real toolchain: a planted failing dependent test, a planted clippy warning,
an unformatted file and a broken doc link in a dependent are caught; nextest's
`rdeps()` set is inside the closure for the scratch workspace, with an optional
dependent that only `--all-features` finds, and for `pigeon-crypto`, `pigeon-sdk` and
`pigeon-node` of this repository; a planted unregistered `pigeon.` literal in a
crate outside `rdeps(pigeon-proto)` turns the `test` stage red, while `rdeps()` alone
stays green; the owner mode leaves the failing dependent test unseen; and the review cases on a
reused target directory described above).

## Test memory: nextest threads and groups

nextest starts one process per test and, by default, as many at once as the VM
has CPUs. A test that runs the production Argon2id allocates 256 MiB or more
(`RamPolicy::Checked` refuses to start when the free RAM is too low, so too many
at once fail as `NotEnoughMemory` or are OOM-killed), and a test that starts a
nested `cargo` (clippy, trybuild, `cargo build`) holds the compiler's memory and
the target directory lock. `.config/nextest.toml` therefore sets:

| Setting | Value | Applies to |
| --- | --- | --- |
| `test-threads` | 4 | every test of the default profile |
| `slow-timeout` (default profile) | `period = "30s"`, `terminate-after = 4` (120 s) | every test: nextest kills a test that runs 120 s and reports it as TIMEOUT (a failed run, `nextest` exit 100), so a mutant that loops for ever ends the run |
| `slow-timeout` (override of `nested-cargo`) | `period = "60s"`, `terminate-after = 12` (720 s) | the nested-cargo tests: 2.2 times the slowest cold test measured (`linking_gate_ui` 323 s on an empty target volume; warm 114 s under load) |
| test group `argon2-heavy` (label `argon2-production`) | `max-threads = 2` | the named production set that derives at the production tuple: the `pigeon-crypto` binaries and unit-test modules with real root keys, the `pigeon-store` `production_cost` module (one open), the `pigeon-sdk` raise, environment and end-to-end open tests (`argon2id_raise_on_open`, `node_wire`, `os_keychain_profile_daemon`, the linking and recovery modules of `tests/it`, `profile::environment::tests`, `profile::tests::raise`, `profile::tests::key_protection::raise`) and the `pigeon-cli` profile and `kdf_slots` tests. Every other `pigeon-sdk` and `pigeon-store` test runs at the test-cost policy and is in no group |
| test group `nested-cargo` | `max-threads = 1` | the tests that start a nested `cargo`: `clippy_disallowed` and `secret_types_ui` of `pigeon-crypto`, `linking_gate_ui` of `pigeon-node`, and the other trybuild and clippy-in-test binaries of `pigeon-sdk`, `pigeon-platform` and `pigeon-cli`. The binaries that only start a node (`node_wire`, `messenger`, `recovery`, `notices`, ...) are not in it since the prebuilt-node change (below) |

A test is in one group only (the first override that matches wins). A test that
is both goes to `nested-cargo`, so the override of that group comes first.
No test is skipped and no retry is added. The only time bounds are the two
`slow-timeout` rows above, with the measurements in the comment of
`.config/nextest.toml`; they end a hung test, they never widen a run. Nothing
else may set a time bound or a retry: the checker refuses an override without a
group, any other key in a group override (`retries`, a `slow-timeout` on
`argon2-heavy`), a changed value, and a `slow-timeout`, `retries`,
`global-timeout`, `leak-timeout` or `flaky-result` in another profile. A test
that needs more time is a change to the checker and its self-test with a new
measurement. nextest exit codes: 100 is a failed test run (a TIMEOUT included),
101 a build failure.

### Prebuilt node and the two passes

The tests that put a client on the real wire start the `pigeon-node` binary as a
child process (`crates/sdk/tests/support/node_process.rs`,
`crates/cli/tests/notice_support/node_process.rs`). They read its path from
`PIGEON_NODE_BIN` and never start a build. Either variable unset (`CARGO_TARGET_DIR`
too), a missing file, a path that is not a file, or any path other than
`$CARGO_TARGET_DIR/prebuilt/pigeon-node` stops the test with a message that names the
reason. The comparison is exact on the canonical paths, so `..`, a link, a sibling
directory and `$CARGO_TARGET_DIR/debug/pigeon-node` (which the test build relinks with the
`test-support` features) are all refused. There is no fallback.

`just node-prebuild` builds the node with `cargo build --locked -p pigeon-node` and
copies it to `$CARGO_TARGET_DIR/prebuilt/pigeon-node`, the path the `justfile`
exports as `PIGEON_NODE_BIN`. The build is a cargo invocation of its own, never the
one that builds the tests: the test build switches on the `test-support` features of
`pigeon-crypto` and `pigeon-platform`, and a node built beside it would carry them
(cargo unifies the features of one invocation). The copy sits outside cargo's output folders so that a later test build,
which links the same package with those features, cannot replace it. `just test`,
`ci-crate` (both modes; the review mode builds after its clean) and
`tools/dev/mutate.sh` (before the baseline and before every patch, so a mutant of
the node is tested against its own node) run it first. The in-place group mutant runner
(below, "Group-run mutants in place") builds it only for the rows whose tests can reach it, and runs the
other rows with `PIGEON_NODE_BIN` unset. Other commands that run these
tests, for example `./dev cargo nextest run -p pigeon-sdk -E 'binary(node_wire)'`,
need `./dev just node-prebuild` once and `./dev env PIGEON_NODE_BIN=/target/prebuilt/pigeon-node cargo nextest run ...`.

Without the build inside them, those binaries are plain tests, so they left the
`nested-cargo` group. `just test` runs two passes on one build: `ci` is
`-E 'not group(nested-cargo)'`, `ui` is `-E 'group(nested-cargo)'` (the trybuild
harnesses and the clippy-in-test binaries). They are filtersets on the command line
and not nextest profiles: nextest 0.9.149 refuses `group()` in a profile's
`default-filter`, and a copy of the group's filter there would be a second list. One
expression and its negation are exact complements, and `just test-split-check` asserts
from `nextest list` that the count of `ci` plus the count of `ui` is the count of every
test and that neither is empty.

A `trybuild` test with many compile-fail files is cheap only if the compile-fail
files have a `TestCases` of their own. trybuild checks all the compile-fail files of a
run with one `cargo check --keep-going` when that run has no `pass` file; a run
that mixes both kinds starts one nested `cargo` per file (191 calls, 27 s warm,
for `secret_types_ui`; with two `TestCases`, one per kind, 4 s warm and the same
200 files compiled and compared). Every file is still compiled and its `.stderr`
compared. For a handful of files (`linking_gate_ui`, 5) do not split: the
compile-fail run is a `check` of the whole dependency graph, which a cold target
volume pays once (about 12 s more for `pigeon-node`) and saves less than that.
The nested builds cannot share the artifacts of the outer build: trybuild fixes
`CARGO_TARGET_DIR` to `<target>/tests/trybuild` (one directory for all crates)
and its own rustflags.

Add a new nested-cargo test to a group in the same change. `just test` runs
`python3 tools/dev/nextest-groups-check.py` first. It finds the nested-cargo tests by
their source: a test binary (`tests/*.rs`, `tests/*/main.rs`, with the helper
modules it declares) or a unit-test module (`src/**`: modules and files gated by
any `#[cfg(..)]` that names `test` and can hold in the test build, such as
`cfg(test)`, `cfg(all(test, unix))` or `cfg(any(test, feature = "x"))`, but not
`cfg(not(test))` or `feature = "test-support"`; a cfg that names `test` and does
not parse fails the check) that starts a compiler: `trybuild`, `env!("CARGO")` or
`var_os("CARGO")` (also `RUSTC`), or any string literal that is exactly
`"cargo"`, `"rustc"`, `"cargo-clippy"` or `"clippy-driver"` (`Command::new("cargo")`,
a `"cargo".into()` fallback, a `const`), and fails when it is in no group, or in the wrong one. The
checker no longer reads Argon2id call names: membership of `argon2-heavy` is the
named production set in `.config/nextest.toml` (label `argon2-production`), and
the tests of `pigeon-sdk` and `pigeon-store` use the test-cost policy
(`kdf::cost::test_cost`, 64 MiB, one pass, no lock). The runtime holder
`argon2_group` fails loud when a derivation at the production tuple runs under
nextest outside the group, so a production test missing from the filter goes
red; an extra test in the filter is only slow. The check also
refuses a filter that names a package, binary or module that does not exist, a
`default-filter` (a hidden skip), a changed thread cap or group size, and a
`slow-timeout` or retry that is not one of the two above (closed list, see the
table), and it keeps the dev-dependency check.
`python3 tools/dev/nextest-groups-check.py --list` prints what it found.
The filters of the group overrides use a small subset of the nextest filterset
language (`package()`, `binary()`, `kind()`, `test(/^module::path::/)`, `&`, `|`
and parentheses); the check refuses the rest. To see what nextest itself puts in
a group: `./dev cargo nextest show-config test-groups -p <crate>`.

One integration-test binary per crate (measured on `pigeon-node`). Every
file of `tests/` is its own binary, and each one links `libp2p`, `libsignal` and
`SQLite` again. `pigeon-node` had 32 such binaries (881 MiB of executables); its
tests are now modules of `crates/node/tests/integration/main.rs` (2 binaries,
64 MiB, together with the compile-fail test, which keeps its own binary because
its nextest group is per binary). A test keeps its name behind the module of its
former file (`limits::a_test`; 1030 tests before, the same 1030 after, plus two
tests that fail when a file is not declared as a module). Build only, warm
volume, one comment line edited: a `src/` edit 58 s before, 13 s after (one link
instead of 32); a `tests/` edit 8 s before, 24 s after (the 11 000 lines of the
tests compile together). The card tier (`just ci-crate pigeon-node`) is
dominated by running the tests (about 100 s of 150 s) and did not change beyond
noise (`src/` edit 153 s before, 173 s after; `tests/` edit 174 s before, 108 s
after; other builders ran on the same VM). Merge the other crates the same way
only when they have many files and a long link phase.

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

## The secret-service stage

`just ci` runs the stage `secret-service` after `wasm` (`./dev just secret-service` runs it alone). It checks the
Linux T1 adapter of `pigeon-platform` against a real `dbus-daemon` and `gnome-keyring-daemon`
(ADR 0008 section 2.3 rule 5 (d)), and proves that every `zbus` ban of `crates/platform/clippy.toml` fires.

`./dev` picks the same derived image as for the wasm stage, `tools/dev/wasm/Dockerfile`, which also carries the two daemons
(test daemons only, in no product and not in the main image), `python3-dbus` and a listener under a second uid. `DEV_WASM=1
./dev just ci-crate ...` runs it on the card tier, when `pigeon-crypto`, `pigeon-platform`, `pigeon-sdk` or `pigeon-cli` is in the set.

The tests are `#[ignore]` so that `cargo test` never touches a keyring, and they panic outside the stage:
- `tools/dev/secret-service/run.sh` fails, with a hint, when a tool is missing. It never skips: a green stage that ran
  nothing would hide a broken T1 tier, which users would meet as a silent T2 or a false "restore from seed".
- Every test process runs in the session of `tools/dev/secret-service/session.sh`, the cargo target runner: its own home,
  runtime directory and session bus, so no test sees the keyring of another test or of a developer.
- `tools/dev/secret-service/control.py` plants, locks and reads items past the adapter, so the oracle shares no code with it.
  It writes the daemon's own output to a file in the session home, and `session.sh` prints its `WARNING`, `CRITICAL` and
  `ERROR` lines to stderr when the test process ends: a client that races the daemon makes it abort, and that stderr capture of the `gnome-keyring` daemon names it.
- `tools/dev/secret-service/count-check.sh` fails the stage unless nextest ran exactly the `ss_expected_tests` tests and each
  passed; a new daemon test raises that number in the same change. `tools/dev/secret-service/selftest.sh` plants the
  bugs of these checks, without Docker.

### The cross-namespace test

`just secret-service` runs the daemons in the pid namespace of the test, where the peer of the bus has a real pid. A client
under Flatpak, bubblewrap, firejail or in a container reaches the bus from another pid namespace, where the kernel reports
the peer as pid 0 (ADR 0008 section 2.7). `tools/dev/secret-service/cross-ns.sh` proves the adapter in that case: the
`dbus-daemon` and the `gnome-keyring-daemon` (`cross-ns-daemons.sh`) run in one container, the test runs in a second
container with its own pid namespace, the one test of `ss_cross_ns_module` asserts that the peer has pid 0 and that the
store is `Present` and round-trips a value, and `count-check.sh` fails the run unless exactly `ss_cross_ns_expected_tests`
tests ran and passed. A change to the peer-credential read, the bus adapter or the crates that make it (`zbus`, `rustix`,
`nix`) can break this case while `just secret-service` stays green.

It is a **host step** (review SL-PS982, finding F-B): one container has one pid namespace, `./dev` has no `CAP_SYS_ADMIN`
and no docker socket, so no recipe, stage or `just ci` runs it and nothing runs it for you. From the repository root, on
the host:

```sh
DEV_VOL_TARGET=pigeon-target-<card> bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card>
```

- `--prefix` is the studio form `pigeon-<card>` (for example `pigeon-ps988`) and names every container and the bus volume
  (`<prefix>-ss-daemons`, `<prefix>-ss-owner`, `<prefix>-ss-test`, `<prefix>-ss-bus`). A name that already exists stops the
  run before anything starts.
- `DEV_VOL_TARGET` is the card's target volume (a clone of the warm `pigeon-target`), so the test build is warm. The run
  builds the wasm image of `./dev` when it is missing and holds one build slot while the test compiles.
- It removes its containers and the volume on exit, also after a failure. It prints
  `cross-ns: 1 daemon test passed against a bus in another pid namespace` on success; any other last line is a failure.

### Host steps at the slice end and the gate

Two steps need the host and are in no recipe: they are done by hand, and their result goes into the gate report or the
card's hand-back.

1. `bash tools/dev/clean-clone-ci.sh` (`just clean-clone-ci`): the full `just ci` from a clean clone, on a new target volume.
2. `bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<name>` as above, with a target volume of the run.

Both run at **every slice end and at every gate** (milestone and release), after the last card of the slice or milestone is
integrated, whether or not a card of it touched the Secret Service. The report names the result of each.

## The fuzz stages

The harness of the Secret Service reply path lives in `fuzz/`, its own workspace with its own `Cargo.lock` and
`fuzz/deny.toml`, so `libfuzzer-sys` and the libFuzzer C++ runtime never enter the product workspace. What it fuzzes, its
oracles, its crash rule and its results are in `docs/security/fuzzing.md`.

- `./dev just fuzz-check` is the stage `fuzz-check` of `just ci` (after `shellcheck`): `cargo fmt --check`, clippy with
  `-D warnings` on every target, `cargo deny`, the parity check, then the harness tests under nextest
  (`tools/dev/fuzz/check.sh`). `./dev just fuzz-check build` compiles and links the tests without running them.
- `just fuzz-run <seconds> <target>...` runs on the host only. It builds `tools/dev/fuzz/Dockerfile` on the `./dev` image
  (adds `cargo-fuzz` 0.13.2), then runs the named targets one after the other in one container, `pigeon-fuzz-run`, which
  holds one build slot. Stable toolchain, `--sanitizer none --debug-assertions`, `-timeout=30`, `-rss_limit_mb=2048`. The
  build, the corpus and the artifacts stay on the volumes `pigeon-target-fuzz` and `pigeon-fuzz-out`, never in the
  repository, which is mounted read only. Inside the container the repository is first copied to a snapshot, the parity
  check runs on that snapshot, and every target is built from it; the lock the parity read is kept and each build is
  compared with it byte for byte, so a change of the shared tree during the run never mixes in. Before each target its
  output folder on `pigeon-fuzz-out` (corpus, artifacts, log) is emptied, and the seeds are written by the target itself
  into the empty corpus folder: a result is always one fresh run. `secret_service_reply` prints the executions and the
  time of each operation once a minute (`pigeon-fuzz: operations …`), the source of the per-operation rows of
  `docs/security/fuzzing.md`.
- The parity check (`tools/dev/fuzz/checks.sh`) runs before any fuzzing and in `just ci-selftest`: the zbus closure of
  `fuzz/Cargo.lock` must equal the product lock in version, source and checksum, zbus must resolve the same features in
  both workspaces, `pigeon-platform` must resolve no feature in the fuzz workspace, and no manifest may set a panic abort.
  A bump of zbus or of any package of its closure fails the parity until `fuzz/Cargo.lock` follows and the run is repeated.
- The output volume must be writable by the run user (your uid on the host). `run.sh` checks it first, inside the
  container and before the snapshot, the parity check or any build: it makes and removes a probe folder in
  `/fuzz-out`, and a run that cannot keep its output stops there with exit 1 and a message that names the volume, the
  uid and the fix. The fuzz image has `/fuzz-out` with mode 1777, which Docker copies into a volume only while the
  volume is empty when it is first mounted, so a volume the run creates is writable. A volume filled by another
  container, or created by root, keeps its root owner and is refused. The fix is `docker volume rm pigeon-fuzz-out` on
  the host (or the volume named in `FUZZ_VOL_OUT`), then run again: it holds fuzz output only, and every run empties
  its target folders anyway.
- `canary` panics on the prefix `canary`, and it matches the prefix one byte at a time, each byte behind its own
  branch (`black_box` on the loaded byte, an inlined helper per byte). A whole-prefix comparison (`starts_with`)
  compiles to one wide compare, so libFuzzer sees no coverage edge per matched byte and no comparison hint naming a
  byte: its seed `canar` has the features of a one-byte input, is reduced away at once, and the six bytes are never
  found, so the control would pass when it must fail. With one feature per matched byte the seed stays in the corpus,
  one byte from the panic. Keep that shape when you edit the target (`fuzz/fuzz_targets/canary.rs`).
- A run fails on a nonzero fuzzer exit, on a log without final stats, on fewer executed units than seeds and on an empty
  or missing seed folder; a missing status file is exit 125 and named on stderr. No check of these scripts hides a
  command's stderr. `just fuzz-run 30 canary` is the control: it must fail and name its artifact.
- `tools/dev/fuzz/selftest.sh` (in `just ci-selftest`) plants each failure of these checks, without Docker.

## What is in the image

Base `rust:1.99.1-bookworm` pinned by digest (see the header of
`tools/dev/Dockerfile`), plus: clippy, rustfmt, llvm-tools, the standard
library of four targets (the host triple of the image, `wasm32-unknown-unknown`,
`x86_64-pc-windows-msvc` and `aarch64-apple-darwin`; see "Per-target checks"),
protoc (Debian 3.21.12, for the prost builds of `pigeon-proto`, `libsignal-protocol`
and `spqr`), clang (the wasm32 C compiler of `sqlite-wasm-rs`, the only C dependency in the
wasm32 graph), cmake and pkg-config (the build scripts of `aws-lc-sys` and `libsqlite3-sys`),
lld and python3-venv (the host for `reuse`), and:

| Tool | Version |
| --- | --- |
| just | 1.59.0 |
| cargo-nextest | 0.9.149 |
| cargo-deny | 0.20.2 |
| cargo-llvm-cov | 0.9.1 |
| reuse | 6.2.0 (Python venv at `/opt/reuse`, packages pinned by hash, see "Python modules") |
| shellcheck | 0.11.0 (upstream release binary, sha256 checked while the image builds) |
| sccache | 0.18.0 (upstream release binary, sha256 checked while the image builds; wired by `./dev`, see "Compiler cache") |
| cargo-mutants | 27.1.0, MIT (`cargo install --locked --root /opt/cargo-mutants`; the `.crate` sha256 is `07072e7bcdeb425d5e5fdbfd9f15a2c749e23cb2edf5ef40aee5876760ae1cf9`, and the same `RUN` fails the build when the downloaded file differs; not on the `PATH`, so it is not a cargo subcommand and `./dev cargo mutants` fails; a patch generator only, see "Generated mutants") |

The toolchain in the image is the only one installed, and
`RUSTUP_AUTO_INSTALL=0` is set. If a `rust-toolchain.toml` names a different
version, cargo fails fast with "toolchain ... is not installed" instead of
silently downloading it on every run. Fix it by bumping the image (below) and
keeping `rust-toolchain.toml` equal to the Dockerfile version.

## Per-target checks

The image carries `rust-std` for four triples at the pinned toolchain: the host
triple of the image (`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`, which
ships with the base image), `wasm32-unknown-unknown`, `x86_64-pc-windows-msvc` and
`aarch64-apple-darwin`; the Dockerfile verifies the list while the image builds
(`rustup target list --installed` prints exactly these four). They are the targets that
the `just clippy` rows, `tools/dev/lint-oracle.sh`, `tools/guards/tests/unsafe_leaf_lints.rs`
and `tools/dev/ci-crate.sh` pass to `--target`. The android and ios std of the mobile
compile gate (ADR 0020 section 6, F2) go into a derived image of their own when that
gate exists. A platform-specific
(`cfg(windows)`, `cfg(target_os = "macos")`) edge of `pigeon-platform` is type-checked
and linted without network access:

```sh
./dev cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --locked --no-deps -- -D warnings
./dev cargo clippy -p pigeon-platform --target aarch64-apple-darwin --locked --no-deps -- -D warnings
```

Only the standard library is installed: these runs compile and lint, they do
not link or run a binary (`cargo build`, `cargo test` and C dependencies that
need a foreign C compiler are out of scope). Another target needs a line in
`tools/dev/Dockerfile` (a new image tag); never `rustup target add` in a run.

### Clippy rows

`just clippy` has nine plain `cargo clippy` rows (no wrapper, no parser, no digest) because one
cargo invocation reads only part of the code. `--workspace --all-targets` unifies the
dev-dependency features: a dev-dependency that switches `test-support` on makes code under
`cfg(not(feature = "test-support"))` compile out of it, so no workspace row would lint that code.
It also compiles the dev profile (`cfg(not(debug_assertions))` is never seen) and the host target
(`cfg(windows)` and `cfg(target_os = "macos")` are never seen). The rows that close this:

| Row | Code it alone reads |
| --- | --- |
| `-p pigeon-node`, `-p pigeon-cli` (no `--all-targets`) | what each product binary compiles with no dev-dependency feature, the way `just product` and the Dockerfiles build it |
| the same two with `--release` | `cfg(not(debug_assertions))` code of the product |
| `-p pigeon-platform --target x86_64-pc-windows-msvc`, `--target aarch64-apple-darwin` (`--no-deps`) | the Windows and macOS halves of `pigeon-platform` (the wasm row, already there, reads `cfg(not(unix))`) |
| `-p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets` | the Windows half of `pigeon-win32`: every `unsafe` block, with `undocumented_unsafe_blocks` and `multiple_unsafe_ops_per_block` (the `--no-deps` platform rows do not lint it) |

`tools/dev/clippy-conf-dir-selftest.sh` holds the reviewed list of the nine rows
(`CLIPPY_ROWS`): the recipe must run exactly those lines (a row deleted or weakened fails), and a
docker-free behaviour check runs `just clippy` with a fake cargo that exits 101 for one reviewed row at a
time and requires the recipe to turn red for each (the text of the rows cannot show that a shebang line or a
`[script(...)]` attribute, which run the body as one script without `-e`, hides a red row; both are
permanent plants). `just ci-selftest` runs the file as its last step (`./dev bash tools/dev/clippy-conf-dir-selftest.sh`
alone; it needs cargo and fails, never skips, when a tool is missing). Its probe workspace has
members named like the real ones (`pigeon-node` and `pigeon-cli` with a dev-dependency on themselves
that switches `test-support` on, `pigeon-platform`, and a copy of the real `pigeon-win32`), runs the
nine row texts in it and checks the whole matrix for each planted case: a banned call under
`cfg(not(feature = "test-support"))` is red on the product rows and green on the `--all-targets` row; a
banned call under `cfg(not(debug_assertions))` is red only on the release row; a banned call under
`cfg(windows)` (or `cfg(target_os = "macos")`) in `pigeon-platform` is red only on the Windows (or macOS)
row; an `unsafe` block without a `// SAFETY:` comment in `crates/win32/src/sys` is red only on the
`pigeon-win32` row. A red row must show the planted marker (a missing target or an unresolved
dependency is a failure, not a catch). The probe builds in its own target folder with no compiler
wrapper.

#### The compiler oracle (`lint-oracle`)

A text scan cannot see every way to lower a lint or to hide code from the rows: a file named by
`RUSTFLAGS=@file` holds `--cap-lints` or `-A clippy::disallowed_methods` without a word the scan reads,
and a file with `--cfg` hides a banned call from every row. The `clippy` recipe therefore depends on a
recipe of its own, `lint-oracle` (`bash tools/dev/lint-oracle.sh`, one line; a dependency and not a line of
`clippy`, because a shebang recipe would swallow the red of a first line). The oracle does not read text.
It runs real cargo with the whole environment it inherited (nothing is blanked and there is no skip switch),
from the repository root (so the repository's `.cargo` is seen), on five planted crates with no dependency
that resolve offline, each in its own target directory:

| Case | The compiler must |
| --- | --- |
| `flags` | report no flag at all: a build script requires `CARGO_ENCODED_RUSTFLAGS` to be present and empty, so any flag a variable or a config file puts there, whatever it holds, is refused: `lint oracle: effective compiler flags on target <t> are not empty` |
| `forbid` | refuse a source `allow(unsafe_code)` under the inherited `forbid` (E0453) |
| `ban` | refuse a disallowed method and a disallowed type of the crate's own `clippy.toml`, and print both reasons (a lint cap prints them with exit 0) |
| `leaf` | refuse an `unsafe` block with no safety comment where `undocumented_unsafe_blocks` is at deny |
| `stable` | refuse a manifest with `cargo-features = ["profile-rustflags"]`, with the marker `requires a nightly version of Cargo`: a profile flag needs a cargo that accepts unstable features (`RUSTC_BOOTSTRAP=1`, the cargo channel override), so such a cargo fails the stage, and a profile flag of any kind, a lint cap or a `--cfg` that hides code, cannot pass |

A case that fails without its marker (a missing target, an unusable wrapper, an alias that runs another
command) is not a refusal: `lint oracle: target <t>: case <name> did not refuse the planted code`. The cases
run once per distinct (target, profile, all-targets) tuple of the clippy rows, read from `CLIPPY_ROWS`
(seven passes today, one `lint oracle: ok <pass>` line each), because a variable can name one target
(`CARGO_TARGET_<triple>_RUSTFLAGS`) or one profile (`RUSTC_BOOTSTRAP=1`, `CARGO_UNSTABLE_PROFILE_RUSTFLAGS=true`
and `CARGO_PROFILE_RELEASE_RUSTFLAGS` cap the release rows only, and a build script does not see a profile
flag; the `stable` case closes that route). After the runs it compares `just --show` of `clippy` and `lint-oracle` with the reviewed text, which no
run can see (a prefix on a row, `--config`, an attribute, a parameter, a second dependency):
`lint oracle: recipe <name> is not the reviewed text`. A new option on a clippy row that the oracle does not
read is an error until it is read there. A compiler wrapper (`RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`) never
reaches `CARGO_ENCODED_RUSTFLAGS`: the oracle holds it for caps and lint lowering only, through the behaviour cases,
and any other flag a wrapper adds is row 6 of ADR 0004 section 10 (a program on the gate path), which names the
closing card. Every run that is not a usage error ends with exactly one closing line: `lint oracle: all <n> passes ok`,
or `lint oracle: FAILED, <n> check(s) did not hold` with <n> the number of named lines.

The stage runner removes the `JUST_` namespace. `just` reads `JUST_NO_DEPS`, `JUST_DRY_RUN`, `JUST_JUSTFILE` and more
from its environment, so a variable exported by the justfile (`export`, `set export`), prefixed to the `ci` recipe line
or set outside would make the child `just clippy` skip the oracle (a dependency), run dry or read another justfile.
`ci_stage_invoke` in `tools/dev/ci-stages.sh` therefore runs each stage in a subshell that does
`unset "${!JUST_@}" || exit 1`: the rule is the namespace, never a list of names, and a variable that cannot be unset (a read-only one from a `BASH_ENV` file) stops the stage. Code that a shell of the gate runs from a file or a variable (a `BASH_ENV` or `ENV` file, an exported function, a `set shell` program) can replace any command of the runner, `unset` included: that is the "edit of a gate file" row of ADR 0004 section 10, not a case of this oracle. What sets the environment of the outer
`just ci` process itself (the host shell, `DEV_DOCKER_ARGS`) is the host shell row of ADR 0004 section 10 (row 1).

`tools/dev/lint-oracle-selftest.sh` runs the oracle against every route (cases C1 to C24), through the real `ci`
and `clippy` recipes (J1 to J16: J10 to J15 the `JUST_` namespace, J16 a global `set working-directory`), against the
recipe shapes (R1 to R11) and against malformed input (K1 to K3: a cargo whose failing output is 300 KB); every case
also checks the closing line. The planted flag text is assembled at run time. A route that is inert on the pinned cargo and rustc has a case that asserts the planted code is still
refused and prints the route inert. `tools/dev/clippy-conf-dir-selftest.sh` holds what the oracle cannot judge
about itself: that `clippy` depends on `lint-oracle` and that a red oracle stops the recipe before any row (a
red stub, with a shebang, a script attribute and a second definition of the recipe as planted controls), and
that a clippy configuration directory exported to the oracle is named. `tools/dev/ci-stages-selftest.sh` pins
the text of the `ci` recipe, `ci_stage_invoke` and `ci_run_stages` (Q1 to Q3) and proves that a stage sees no `JUST_`
variable and that a read-only one stops it (Q4). All three run in `just ci-selftest`, and a missing `just` is a failure of each, never a skip.
The oracle takes about 3 s through `./dev`, container start included, with the compiler cache and without it. Not behind the oracle:
the card-tier clippy of `tools/dev/ci-crate.sh` (the gate rows still refuse) and the `guards-self-tests` row,
which lints the guard tool only (ADR 0004 section 10, row 7).

## Compiler cache (sccache)

Every `./dev` run compiles through `sccache` 0.18.0, so a new target volume
(a new card, a reviewer's or QA's own volume) reuses the compiled dependencies
(libsignal, libp2p, ...) that any earlier run already built instead of
compiling them again. The cache is on the local disk of the Docker VM only:
no remote or cloud backend is configured and nothing is sent anywhere.

- **Wiring.** The image only carries the binary (`/usr/local/bin/sccache`,
  installed from the upstream release archive with its `sha256` checked, both
  architectures, in `tools/dev/Dockerfile`). `./dev` turns it on per run
  (`tools/dev/sccache.sh`): `RUSTC_WRAPPER=sccache`, `SCCACHE_DIR=/sccache`,
  `SCCACHE_CACHE_SIZE`, `CARGO_INCREMENTAL=0` and the volume
  `pigeon-sccache` at `/sccache`. Cargo, clippy, nextest, llvm-cov, trybuild
  (it starts cargo with the same environment) and the `wasm32-unknown-unknown`
  builds all inherit them. A container that does not come from `./dev`, such as
  `tools/dev/mutate.sh` or an image derived from this one, has no wrapper and
  no cache.
- **Incremental builds are off while the cache is on.** `sccache` never caches
  an incremental compilation, and the image default (`CARGO_INCREMENTAL=1`)
  would make it skip every workspace crate. The price is that an edit to one
  workspace crate recompiles that whole crate (a cache hit when the same
  source was built before, a full compile otherwise) instead of an incremental
  step. Dependencies, the expensive part of a cold target volume, come from the
  cache. `DEV_SCCACHE=0` brings the old behaviour back for a run.
- **What is not cached.** Crates that call the linker are compiled every time:
  binaries, test executables, `proc-macro` and `cdylib` crates. Their
  dependencies are cached. Every rustc call the cache cannot serve is counted
  as non-cacheable in the statistics and compiled normally.
- **Shared by every card, the one exemption from the per-card Docker rule.**
  The studio rule is to name every volume with your card prefix and remove only
  your own. `pigeon-sccache` is the exception: owner, reviewer and QA of every
  card mount the same volume (a hit needs the same compiler, flags and source,
  never the same card), it is created by the first run, and no card removes it.
  `@clean`, `@clean --volumes` and `@clean --all` do not touch it, and a card's
  cleanup of `pigeon-*-<card>` volumes does not match it. The cache is keyed by
  content (compiler version, flags, every source file and dependency), so a
  hit can only return what the same inputs produced; a different source, such
  as a mutant, is a different key.
- **Size cap.** `SCCACHE_CACHE_SIZE` (default `6G`; a whole number with an
  optional `K`, `M`, `G` or `T`; `./dev` refuses anything else) is the least
  recently used eviction limit of the volume. It is the most this volume takes
  from the Docker disk, which the free-disk guard (`DEV_MIN_FREE_GB`) shares. Each
  container runs its own `sccache` server on the same directory, so with several
  builds at once the volume can overshoot the cap a little until the next
  eviction. Check the size with
  `docker run --rm --entrypoint du -v pigeon-sccache:/c:ro pigeon-dev:$(./dev @image | cut -d: -f2) -sh /c`
  (or `docker system df -v | grep pigeon-sccache`).
- **C code is cached too.** The `cc` crate hands C and assembler compilations
  (SQLCipher, libsignal's native parts) to `sccache` when it is the
  `RUSTC_WRAPPER`; the statistics count them with the Rust units.
- **Trust.** The cache is local to the machine and shared by everyone who can
  run `./dev` on it, like the cargo registry volume; a process in a `./dev`
  container can write any entry. Entries are checked by their key only, so this
  is a convenience cache for a developer machine, not a build-provenance
  store: a release or an audit build uses `DEV_SCCACHE=0`. The clean-clone gate
  (`tools/dev/clean-clone-ci.sh`, `just clean-clone-ci`) follows that rule: it
  defaults `DEV_SCCACHE=0` for the `./dev just ci` run in the clone, so the gate
  compiles from source. A `DEV_SCCACHE` set by the caller wins (for example
  `DEV_SCCACHE=1` to warm a throwaway run);
  `tools/dev/clean-clone-ci-selftest.sh` asserts both.
- **Statistics are per container.** The server dies with the container, so read
  the hit rate in the same run:
  `./dev sh -c 'cargo test -p pigeon-crypto; sccache --show-stats'`. A second
  `./dev sccache --show-stats` starts a new server and shows zeros.
- **Clear it** (it is only a cache; the next builds are slower once). While no
  `./dev` container is running (`docker ps --filter volume=pigeon-sccache` is
  empty; docker refuses the removal while one uses it):
  `docker volume rm pigeon-sccache`. The next `./dev` creates it again. A
  smaller cap, `SCCACHE_CACHE_SIZE=3G ./dev ...`, applies from the next run; the
  surplus is evicted on the next write.
- **Mutation and negative controls never use the cache.** `tools/dev/mutate.sh`
  builds without it (its container has no wrapper and no `/sccache` mount;
  `tools/dev/sccache-selftest.sh` fails when it gains either). A control that
  runs through `./dev` with a throwaway `DEV_VOL_TARGET` sets `DEV_SCCACHE=0`:
  `DEV_SCCACHE=0 DEV_VOL_TARGET=pigeon-<card>-mut ./dev cargo test ...`.
- **Measured (Docker VM with 6 CPUs, `cargo test --locked -p
  pigeon-crypto` into an empty target volume each time).** Empty cache, other
  builds running: 531 s. Empty cache, quiet: 187 s and 242 s; without the cache
  (`DEV_SCCACHE=0`): 260 s. Warm cache: 116 s and 182 s, with 840 of 840 Rust
  compile requests served from the cache (hit rate 100 %). What remains is
  linking the test executables and running the tests, including the nested
  `trybuild` and clippy builds, none of which the cache can skip. The compile-bound
  part alone, `cargo build --locked -p pigeon-crypto` with all dependencies: 23 s
  cold, 6 s warm (161 of 161). The cache held 479 MiB after the `pigeon-crypto`
  test run.
- **Self-test.** `bash tools/dev/sccache-selftest.sh` (docker-free, a stub
  `docker` records the calls) checks the flags of a default run, a custom
  volume and cap, `DEV_SCCACHE=0`, the refused values, that no `@clean` option
  removes the volume and that `mutate.sh --dry-run` has no cache, then runs
  the same assertions on six planted-bug copies (flags dropped, `@clean`
  removing the volume, `DEV_SCCACHE=0` ignored, incremental left on, an
  unchecked cap, a mutation helper with the wrapper) and requires each to be
  caught.
- **Bump.** Change `SCCACHE_VERSION` and both checksums in the Dockerfile
  together (checksums: the release's `.sha256` files, recomputed from the
  downloaded archives), run `./dev @build`, and update the table above. A
  compiler bump needs nothing: the cache key includes the rustc version.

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
image. It never removes the compiler cache `pigeon-sccache` either. It is the safe form for throwaway names. An unknown option is an error.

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

1. Checks the disk first. It measures the source volume (`du -sk` in the dev
   image, volume mounted read-only) and the free space of the Docker VM disk
   (`df -Pk`, the parser `./dev` uses, `tools/dev/disk-guard.sh`). If the free
   space minus the size of the clone would fall below `DEV_MIN_FREE_GB`
   (default 10, the same knob as the `./dev` guard; 0 switches the check off),
   it refuses with exit 71 and a message with both sizes, before it creates
   anything. A `df` or `du` reading it cannot parse also stops the run. The
   workspace copy (a few hundred MB) is not added to the clone size: the
   `DEV_MIN_FREE_GB` margin covers it. Never lower the threshold to get past
   the refusal: free space (only your own finished cards' volumes) or clone a
   smaller `--volume`.
2. Creates the throwaway volumes `pigeon-ps123-src` and `pigeon-ps123-target`.
   It refuses to start if either exists, so it never adopts, and later
   deletes, a volume that is not its own.
3. Copies the whole workspace into the first (the repo is mounted read-only,
   so `node_modules`, `apps/`, `spikes/`, `e2e/`, `site/` and `.git` all come
   along) and clones `--volume` into the second (mounted read-only; default
   `$DEV_VOL_TARGET`, else `pigeon-target`). Do not clone a volume while its
   owner is building into it. The src volume costs the repo size (`node_modules`
   and `.git` included); `docker system df -v` shows the disk.
4. Applies one `--patch` to the copy: a `*.py` file runs with `python3 -I` in
   the copy (current directory = workspace root); any other file is a unified
   diff applied with `patch -p1 --fuzz=0`. A patch that does not apply, or
   leaves the copy equal to the original tree, stops the run with exit 70 before
   the command starts; otherwise `mutate: mutated <path>` is printed for every
   changed entry. "Changed" is decided by `tools/dev/mutate-compare.sh`: the
   patch container records a snapshot of the copy itself just before the patch
   (every entry except `.git`: path, kind, symlink target, and `cksum` of each
   file) and compares the copy with it afterwards. The copy is the original
   tree, so this is the comparison with the original, and it does not depend on
   the live repo, which moves while the clone is made and during the patch (the
   board files change every few seconds). It does not look at modification
   times, so a patch that only renames or deletes files, or swaps a file for a
   symlink to an identical one, is accepted, and one that only touches mtimes is
   refused. The checksum is a CRC32 with the size, enough to see an edit, not a
   defence against a crafted collision.
5. Runs the command in the dev image with the copy at `/w` and the clone at
   `/target` (`CARGO_TARGET_DIR=/target`), with the same cargo environment as
   `./dev`. The cargo registry and git volumes are the shared ones, as in
   `./dev` (`DEV_VOL_REGISTRY`, `DEV_VOL_GIT`) and mounted read-write, like
   `./dev`; the run is not offline, so a mutant should change workspace code
   only and keep `--locked`.
6. Prints `mutate: command exit=N` on stderr. With zero or one patch it exits
   with `N`, so the red proof is `exit` non-zero plus the failing test name in
   the output.
7. On exit, including a failed patch, a failed command, Ctrl-C and `kill`, a
   trap removes its containers and its volumes (both, or the three with
   `--snapshot`). If something cannot be
   removed it says which and exits 72 (remove that name by hand).

### Editing the helper during a run

`mutate.sh` copies itself, `mutate-reset.sh`, `mutate-compare.sh` and
`disk-guard.sh` into a private directory (`$TMPDIR/mutate-self.XXXXXX`) at the
start and runs that copy, so rewriting the scripts in `tools/dev` while a run
takes its minutes (another agent's card, a rebase) cannot make bash run half of
the old file and half of the new. The container mounts come from the copy too.
The directory is removed on every exit, `--help` and usage errors included, and
when the copy cannot be started. The copy deletes that directory, so it first
checks that this very run made it (a directory of ours, not a link, owned by the
caller, with an `owner` file holding the process id, which `exec` keeps); a stale
or foreign `MUTATE_SELF_DIR` exits 2 and is never removed.

### Another agent's edit in the copy: `--snapshot` and `--baseline`

The workspace copy is taken from the shared tree, where another agent may be
half way through an edit that does not compile. A mutant "killed" by that
compile error proves nothing. Two options narrow the gap:

- `--snapshot` copies the workspace once into a third throwaway volume,
  `pigeon-<prefix>-snap`, makes the working copy from it and restores from it
  between mutants (never from the live repo), so every mutant sees the same
  tree. It does not make the tree good: an edit that is half done at the moment
  of that one copy is frozen into the snapshot and reaches every mutant.
- `--baseline` implies `--snapshot` and needs at least one `--patch`. It first
  runs the command on the unmutated copy and stops with exit 74 when that run
  fails, before any patch is applied. With a green baseline on a frozen tree, a
  later failure comes from the patch. The copy is restored from the snapshot
  before every patch, the first one included, so files the baseline run wrote
  do not reach mutant 1. Only `--baseline` catches the half-done edit above.

The snapshot volume is created and removed like the other two (a taken name
exits 71 and is never removed).

### Patch pre-check and run slots

Right after the workspace copy, before the clone, the baseline and any command,
every diff `--patch` is dry-run in the container with `patch -p1 --dry-run -F0
--forward --batch` against the copy it will be applied to. A patch that predates
the last edit of the tree fails there, not after a baseline of several minutes.
Every failing patch is named, nothing else runs, and the exit code is 71. A `*.py`
patch has no dry run: it is checked when it runs.

At most two runs exist at the same time on the host, because each clones a target
volume of up to 16 GB. A run takes a slot, a symlink `mutate-run-1` or
`mutate-run-2` in `MUTATE_LOCK_DIR` (default `/tmp/pigeon-mutate-locks`, the same
for every agent and worktree) that holds the owner's pid and process start time. The
slot is released on every exit, a signal included; a slot whose owner no longer runs
(killed with `-9`, pid recycled) is reclaimed. A third run waits for a slot, polling
every `MUTATE_LOCK_POLL_SECS` (default 5); with `--no-wait` it exits 75 and names the
holders. `--dry-run` takes no slot. The disk check and the clone are one step under a
clone lock (a symlink `mutate-clone-1` in the same directory), so the second run
measures the free disk after the first clone.

### Several mutants, one clone

Repeat `--patch` to test several mutants of one card against one clone (the
clone is the 5 to 17 GB part; the copy is a few hundred MB):

```sh
tools/dev/mutate.sh --prefix ps123 --volume pigeon-target-ps123 \
    --patch m1.diff --patch m2.diff --patch m3.py -- cargo nextest run -p pigeon-platform --locked
```

Steps 4 and 5 run once per patch, in the order given, each patch alone on a
fresh copy: between two mutants the helper restores the workspace from the
read-only repo mount (a copy, cheap) and keeps the clone, so cargo rebuilds
only what the next mutant touches. The restore also touches every file the
previous mutant or command changed, so cargo does not mistake the reverted
files for older than the artifacts built from the mutant. The restore is
`tools/dev/mutate-reset.sh`: it first deletes every file or symlink of the copy
that the original tree does not have (a renamed or moved file keeps its old
modification time, so no time test is used), then copies the tree again. It
copies the live repo, so another agent's edit in the shared tree between two
patches changes the base of the next patch (with `--snapshot` it copies the
snapshot instead). The patches are not
combined; to test two changes together, put them in one patch. A patch that
does not apply stops the whole run with 70.

Exit code with two or more patches: the run passes only if every mutant made
the command fail (every mutant is killed).

| Result | Exit |
| --- | --- |
| every command exited non-zero (all mutants killed) | 0 |
| at least one command exited 0 (a mutant survived) | 73 |
| `--baseline`: the unmutated copy failed the command (no patch applied) | 74 |

The helper prints one line per patch (`name`, `exit=N`, `killed` or
`SURVIVED`) and the count of survivors. A single patch keeps the rule above:
the exit code is the command's own.

Exit codes besides the above: 2 usage, 70 patch, 71 setup (the source volume
is missing, a name is taken, not enough free Docker disk, the copy failed, a diff
patch that fails the pre-check), 72 cleanup left something, 73 a mutant survived
(two or more patches), 74 the baseline run failed (`--baseline`, below), 75 both
run slots are taken (`--no-wait`).
`--dry-run` prints the docker commands and runs nothing (no disk check
either). `MUTATE_IMAGE` and `MUTATE_DOCKER` replace the image tag and the
docker binary (the self-test uses them). The helper never uses the compiler cache (see
"Compiler cache"). The helper always uses the plain
`./dev` image; the derived wasm image of `just ci` and `just wasm` is not
selected. Runs with different `--prefix` values are independent of each other,
but each clone takes real disk: check `docker volume ls` for other
`pigeon-*-target` clones before you start one.

Self-test, docker-free (a fake docker that keeps volumes and containers as
files, with a fake `df` and `du`): `bash tools/dev/mutate-selftest.sh`, also
part of `just ci-selftest`. It checks success, a failing command, a failed
patch (the command must not run), a leaked container, a taken volume or
container name (must survive), usage errors, `--dry-run`, the free-disk check
(refusal, the exact boundary, `DEV_MIN_FREE_GB`, check off, unparseable
readings), measuring containers left behind (the trap must remove them), the
private copy of the helper (the original and its siblings are rewritten while
the command runs; the run is unaffected; the copy directory is removed), the
reset script on temporary directories (edit, delete, create, rename of a file
and of a directory, symlinks) and several patches (container order, one clone, restore between
mutants, survivors, a second patch that fails), the patch check
(`mutate-compare.sh`: rename-only, directory-rename-only, delete-only, symlink
kind and target changes, an edit or creation with an old mtime, a created or
deleted directory are accepted; a no-op, an mtime-only touch and a `.git`-only
change give exit 1 with "the patch changed no file"; a live repo that moves
before the snapshot or between the snapshot and the report does not make a no-op
look like a change, nor hide a rename-only patch), a foreign `MUTATE_SELF_DIR`
(refused and kept), a failing `exec` in the first stage (the copy directory is
removed), then runs the same assertions on twenty-three planted-bug copies of the
helper (the patch container without the comparison script, a helper that runs
the original instead of its private copy, a foreign copy directory trusted, a
failed `exec` that leaks the directory, among them), nine
of the compare script (falls back to `find -newer`, compares against the live
repo again, content not compared, directories not recorded, link target not
compared, `.git` compared, a variable of the caller clobbered, an unreadable
file ignored, a no-op accepted) and four of the reset script:
reverse scan dropped, reverse scan that tests the mtime, restored files not
touched, stray directories kept) (cleanup trap skipped, volume
removal skipped, container removal skipped, a foreign volume adopted, a failed
patch ignored, the repo mounted read-write, the cloned volume mounted
read-write, disk check skipped, a disk check that never refuses, one that
ignores the clone size, a broken `df` guessed, the copy not restored between
patches, surviving mutants reported as a pass, the measuring containers not
registered for the trap, and for `--snapshot` and `--baseline`: a restore that
reads the live repo, a red baseline ignored, the baseline skipped, `--baseline`
without the snapshot, the copy not restored after the baseline run) and requires
each to be caught. The cases also cover `--snapshot` (one read of the live repo,
restores from the snapshot), `--baseline` (order: copy, baseline run, restore,
patch), a red baseline (exit 74, no patch container), `--baseline` without a
patch (exit 2) and a taken snapshot volume name (exit 71).

### Group-run mutants in place

A group run proves a security card's tests with mutants applied to the group worktree itself,
on the group's own target volume (no clone of a warm volume, no throwaway volume). One runner
does all of it; `tools/dev/mutate.sh` stays for a reviewer who reruns a single patch on a
throwaway volume. Run it from the root of the card worktree, after the owner wrote one patch per
mutant against the current tree:

```sh
cd ../new-pigeon-swarm-wt/ps-NNN
DEV_WASM=1 bash tools/dev/group-mutants.sh /path/to/scratch/group-manifest.txt
```

The runner copies itself, its library with the parts and the Python scripts next to it
(`group-mutants-*.sh`, `group-mutants-*.py`) and the disk guard into a private directory and runs the copy (an edit of
the files during a run changes nothing). The library refuses to load when a part is missing, a link, empty or
truncated (its last line must be `# end of <file name>`). The runner copies the target file of a link and checks that copy,
so it refuses an empty or truncated part and exits 2. It binds `./dev`, `docker` and `touch` as literals: no
variable or option replaces them. The fixed order is: preflight; the in-flight marker check; the workspace sweep (both below, on every run); the start
disk check (the free disk must be at least `DEV_MIN_FREE_GB` plus 5 GiB, the floor of
the mutant stage, plus `GM_TIER_MARGIN_GB` for the growth of the tier, else DISK-REFUSED, exit 83, at once and before any stage:
a run that would stop at its first patch no
longer spends a full card tier first; only the full empty of a marker out of scope frees space, a kept volume frees
none; the figure is the `free-kib-start` line of the report; the free space is the `df -Pk /target` figure of the group volume, a
`df` that cannot be read refuses at once; `GM_TIER_MARGIN_GB` is a literal in `group-mutants-lib.sh`, 0 until the producer gives a
number measured from the logged tier growth, and it is never read from the environment); the card tier (`just flows`,
`just reuse`, `just ci-crate <crates>`, then each `extra` stage, compiler cache on); a check of
every patch with git; the killer lists (one `cargo nextest list` per distinct selection and filter, below); the
reader derivation (which rows build the node, below); the baseline; the mutants; `just ci-crate-review` last,
whose clean and sweep purge every mutant artifact from the volume. No mutant runs after a red
tier. `--resume <run dir>` (section "Resume a stopped run", below) skips the `ci-crate` and `extra`
stages and the rows that a stopped run proved, and nothing else. Logs and a report (worktree, HEAD, the full tree hash, the volume, the sha256 of the
manifest, of each patch and of the runner, its parts and its disk-guard copy, the free disk before each patch, each verdict with the
names of the failing tests, for a generated mutant the listed tests, the reader set with the file that made each package a reader, and one
`prebuild ran` or `prebuild skipped` line per row) go to the `outdir` of the manifest, one file per step; each verdict
line is printed as soon as the mutant is done and ends with `revert-ok build2=run` or `revert-ok build2=deferred-to-<next row id>`
(subsection "One rebuild per block of rows", below).

Disk wait and disk logs. Before every patch the volume must be idle and the free disk at least `DEV_MIN_FREE_GB` plus 5 GiB. When
the free disk is below that floor, and only then, the run waits instead of stopping: nothing is applied and the in-flight marker is not
written, rewritten or removed (whatever it holds, the CLEAN form of the last verified row or the INFLIGHT form of a row whose
rebuild is deferred, stays byte for byte the same through the wait and the stop), the disk is read again every 60 seconds
(`GM_DISK_WAIT_POLL_SECONDS`) for at most 20 minutes (`GM_DISK_WAIT_CAP_SECONDS`, both literals in `group-mutants-lib.sh`, never read
from the environment), and each read is one `disk-wait free-kib <KiB> need-gib <GiB> waited-seconds <s>` line of the report (the wait
itself starts with a `disk-wait-start` line). When the disk has risen, or at the cap, the volume is checked idle again and the disk is
read and evaluated again right before the tree check and the apply: still below the floor is DISK-STOP, exit 89, with its usual
text; a `df`, `./dev` or docker call that fails or prints no `df` text is DISK-STOP at once, without a wait. The start check (exit
83) never waits. `DEV_MIN_FREE_GB` below 10 is still refused and is never lowered. The run directory also holds `disk-diag.log`: the `df -Pk /target` text of the check and `docker system df -v`, written
at the start of the tier (`tier-start`), at the first disk check before a patch (`tier-end`: the first reading after the tier
and the baselines; the reading taken before a disk wait, never the one after it) and every 25th row (`row-<n>`), so the growth of
the tier and of the rows can be measured. After a diagnostic the volume is checked idle once more, so no `docker system df -v`
call sits between the last idle check and the apply. The logs are
diagnostics: they are written between rows, never while a mutant container runs, a failing or empty `docker system df -v` is written
into the file and changes no disk decision, and nothing is sent off the machine. When the container does not show the patched
files, `visible-<step>.log` of the row names each unmatched path with the hash and time the host has and the ones the container
shows (`<path> want <sha>:<mtime> have <sha or absent>:<mtime or none>`) and the reads it used (`reads <n> of 30`); when it shows
them, the log says `seen after <n> of 30 reads`. These lines are written after the decision and change neither it nor an exit code.

The manifest is strict text, one record per line; blank lines and `#` lines are skipped, and an
unknown record or key, a repeated key, a double space, a tab or a character outside the allowed
set is refused with exit 2. A word has no space; a filter is one word, written without spaces
(`binary(database)&test(/a_test|another/)`), and `%20` stands for a space in `expect-line`.

| Record | Meaning |
| --- | --- |
| `worktree <abs path>` | the card worktree; must be the current directory and a `card/PS-<number>` branch, never the main tree |
| `volume <name>` | the group's target volume; must exist, must not be `pigeon-target`, and no running container may mount it |
| `outdir <abs path>` | existing directory outside the tree for the logs and the report |
| `crates <pkg>...` | the crates of the group (`just ci-crate` and `just ci-crate-review` run on them) |
| `extra <name> <dev words...>` | a stage the card's paths add, run as `./dev <words>`; never a shell text |
| `mutant id=... card=... patch=<abs path> kind=... ...` | one mutant |

Fields of a `mutant` record: `id`, `card`, `patch` (an absolute path outside the tree), `kind`
(`nextest`, `generated` or `just`), `repeat` (`1`, or `3` for a kill that depends on ordering). For
`nextest` and `generated`: `pkg=<name>` (one or more) or `manifest=<in-tree Cargo.toml>`, and
`filter=<one word>`; kind `nextest` also names `killer=<binary-id>/<test>` (one or more), kind
`generated` names none. For `just`: `recipe=deny`, `expect-rc=<1-255>` and `expect-line=<fixed
text>`; kind `just` builds nothing (the recipe reads files), so it has no build and no `Compiling`
check. A patch may only edit a tracked file or an untracked, not ignored, regular file (a new file
of the group tree, which the generator lists too): the path must be one that `git ls-files --others
--exclude-per-directory=.gitignore` lists, the same list the tree hash reads, so a file hidden
only by `.git/info/exclude` is accepted and an ignored file is refused, and a symlink is refused. A
patch must not create, delete, rename, change the mode of or binary-patch a file, and it must not
touch `dev`, `justfile`, `tools/dev/`, `.config/` or a `.git*` path (those are mutated through
their own self-test copies). The tree hash covers an untracked file's path, mode and content, so
the revert of a patch of a new file is checked byte for byte like any other.

For each mutant, in this order: the volume must still be idle (no running container mounts it)
and the free disk is checked (the run stops at `DEV_MIN_FREE_GB` plus
5 GiB, and `DEV_MIN_FREE_GB` below its default 10 is refused, never lowered); the tree hash must
equal the one recorded before the first patch; the patch is applied and every patched file
touched; the tree must differ and only in the patch's files; the container (a mutant container,
the same `./dev` path and volume as the builds) must show every patched file with the host's sha256
and modification time in whole seconds (`absent` where the host lacks the file), read again within
30 reads one second apart, else the mutant is ERROR and the run stops with exit 92 before any
build; `cargo test --no-run` for the
selection must succeed (else UNVIABLE) and its own log must show `Compiling <package>` for the
package of every patched file (any extension: a `.proto` or an `include_str!` input counts; the
package is read from the nearest `[package].name`, any `Compiling` line when there is none), else
NOT-REBUILT; for a reader row only, `just node-prebuild` (its tests spawn the prebuilt node, which a package
clean does not touch; the subsection "Which rows build the prebuilt node, and the lists" says which rows are readers); the killer command, once or three
times; the patch is reverted and the files touched,
and the same container check passes again (the time too: cargo decides what to rebuild from it, so
a container that kept an old time could leave the mutant's node binary in the prebuilt folder);
`just node-prebuild` again, for a reader row (one decision gates both node builds of a row: no row builds the
mutated node without building it again from the reverted tree); the same `cargo test --no-run` again with the same `Compiling`
evidence (the next mutant starts from unmutated artifacts), unless the row defers it to the next row (subsection "One rebuild
per block of rows", below); and the tree hash must equal the first
one again, else the run stops red and the in-flight marker stays. Every mutant call runs with
`DEV_SCCACHE=0` and `-e CARGO_INCREMENTAL=0` (nothing reaches the shared compiler cache and no
incremental session directories fill the Docker disk); the tier, the lists, the baseline and the
review run with the cache on. Every check reads only the log of its own step.

The tree hash is a sha256 over the HEAD commit, `git diff --binary HEAD` (pinned flags,
`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `LC_ALL=C`) and, for every untracked file
read with `--exclude-per-directory=.gitignore` (not `--exclude-standard`: `.git/info/exclude`
would hide a file), its path, mode and content hash, in byte order. The full 64 digits are
recorded. A tree with an assume-unchanged, skip-worktree or unmerged index entry is refused,
because such an entry hides an edit from the hash.

Verdicts: KILLED needs the nextest exit code 100 and every named killer on a `FAIL [` line below
the `Summary [` line, in every repeat (kind `generated`: at least one FAIL line; kind `just`: the
recipe exits with `expect-rc` and prints `expect-line`). SURVIVED is exit 0. TIMEOUT (a named
killer on a `TIMEOUT [` line, which shares the exit code 100), UNVIABLE (reported apart),
NOT-REBUILT (no evidence) and ERROR (any other exit code or status word: a named killer that
passed while another test failed, a compile error in the test step, a signal, the right exit code
without its line) are never a kill. UNVIABLE is cargo's own compile failure only (exit 101 and
`error: could not compile` in the log of that step, for the build and for the prebuilt node); any
other failure of a build step, such as a disk refusal of `./dev` or a docker error, is an ERROR; so is a compile error whose log shows a missing-file message (`couldn't find`, `couldn't read`, `No such file`,
`file not found`) and names a patched file: the container read a tree the host had already changed, which says nothing about the mutant. The run exits 0 only when every mutant is KILLED (a generated UNVIABLE is allowed and
listed) and `ci-crate-review` is green; otherwise 1.

Named exits, each with its own number; a refusal comes before any mutant build:

| Exit | Name | Cause |
| --- | --- | --- |
| 2 | usage | bad arguments, bad manifest, no `python3` with `tomllib` |
| 80 | WORKTREE-REFUSED | not the worktree root, the main tree, or not a `card/PS-<number>` branch |
| 81 | VOLUME-REFUSED | `pigeon-target`, a missing volume, one that a running container mounts (checked again before every patch and before the marker goes back to its CLEAN form after a row), or a marker that names another volume (the tree check passed; run on the volume of the marker; a volume lost and created again under the same name is the marker's volume) |
| 82 | INDEX-REFUSED | an index entry that hides an edit from the tree hash |
| 83 | DISK-REFUSED | `DEV_MIN_FREE_GB` below 10, zero or not a whole number; or, at the start (after the marker check and the workspace sweep, before the card tier), free disk below `DEV_MIN_FREE_GB` plus 5 GiB plus `GM_TIER_MARGIN_GB` (0 until measured), or a `df` that cannot be read; never waits |
| 84 | TIER-RED | a card-tier stage is red: no mutant, no review; or the workspace sweep failed, was refused (a plain sweep, or the one after a full empty) or printed no sweep line, or the full empty of an out-of-scope marker failed or left an entry: before any build, the marker stays |
| 85 | PATCH-REFUSED | git refuses the patch, or it is outside the rules above; or the marker could not be written (a patched file name outside its charset, such as a hidden file, or the marker or its temp file is a link or a folder): before the patch is applied |
| 86 | KILLER-UNLISTED | `cargo nextest list` fails (the message names every row of its key), or does not list a named killer of the row (kind `generated`: lists nothing) |
| 87 | BASELINE-RED | the killer command is red on the unmutated tree (also: a row without a reader that needs the node, `PIGEON_NODE_BIN is not set`) |
| 88 | ENV-PREFLIGHT | a mutant container lacks `CARGO_INCREMENTAL=0` or shows a compiler wrapper variable |
| 89 | DISK-STOP | free disk still below `DEV_MIN_FREE_GB` plus 5 GiB before a patch after a wait of up to 20 minutes (polled every 60 seconds), or a `df`, `./dev` or docker call that fails or prints no `df` text, at once, without a wait (the marker is then the CLEAN form of the last verified row, or the INFLIGHT form when that row's rebuild is deferred) |
| 90 | TREE-MISMATCH | the tree hash differs from the first one (the marker stays); or, at the start and before any `./dev` call, a marker that is a link, not a regular file, longer than 64 KiB or not exactly one marker (a marker of the earlier form included), or an in-flight marker whose tree is not proven free of the patch (below) |
| 91 | PATCH-NO-OP | the patch leaves the tree unchanged |
| 92 | INTERRUPTED | INT, TERM or HUP: the patch in flight was reverted and the tree re-hashed (the marker stays); or the container did not show the files of the patch with the host's content hash and modification time within the wait (30 reads, one second apart) after the apply or after the revert, or the check itself failed: the mutant is ERROR and no build ran on them; after the apply the patch is reverted; after the revert the volume may still hold the mutant's artifacts, so the marker stays INFLIGHT (the next run cleans the workspace packages, or empties the volume for a file outside `crates/` and `apps/`) and no review runs |
| 93 | REVERT-NOT-REBUILT | after a revert `just node-prebuild` (a reader row) or the rebuild failed or showed no `Compiling` line; or, after a deferred rebuild, the first build of the next row shows no `Compiling` line for a package of either row (the row is reported NOT-REBUILT, no killer runs for it), or a deferral is still unproven at a carried row or after the last row: the volume may hold the mutant; the run stops, the marker stays, no review |
| 94 | RESUME-REFUSED | the run directory named by `--resume` fails a check of "Resume a stopped run" (before any stage and before any `./dev` call), or a file of it that is a link when the run reads it later |
| 95 | WRITE-FAILED | a record line, a carried log or list, or the folder of a row could not be written into the run directory (a full scratch disk); the row gets no verdict line and no mutant runs after it, the marker stays when it was written, no review |

The in-flight marker is `group-mutants-in-flight` in the worktree's git directory, outside the tree. It says what the
group volume and the tree may hold, in one of two forms. One script, `tools/dev/group-mutants-marker.py` (a part of
the library), renders both and parses both: it splits the text, renders it again from the fields and compares the
bytes, so a marker has exactly one text and an extra space, a CR, a blank line, a third unknown line or another order
is no marker.

```text
CLEAN (3 lines)           INFLIGHT (7 lines, the mutant first)
volume <volume>           mutant <id>
h0 <64 hex>               patch <64 hex sha256> <absolute path of the patch file>
run <run directory>       files <path>(TAB<path>)*
                          packages <name>(TAB<name>)*
                          volume <volume>
                          h0 <64 hex>
                          run <run directory>
```

Lines 5 to 7 of INFLIGHT are the CLEAN form of the same run, so no prefix of an INFLIGHT text reads as CLEAN, and no
proper byte prefix of either form is a marker. The marker holds hashes, paths, ids and names, nothing secret, and is at
most 64 KiB. Every write is a temp file next to the marker, a readback compare and one rename, so a stop in between
leaves the old marker whole; a write that fails (or a patched file name outside the marker's charset, such as a hidden
file) stops the run with exit 85 before the patch is applied. The marker is written CLEAN after the baseline (before
the first patch), INFLIGHT before every `git apply`, and CLEAN again after a row whose revert was verified (the tree
hash), whose rebuild ran (`build2=run`, no deferral open) and whose volume is idle (checked again, exit 81 when it is
not). After a deferred row it stays INFLIGHT: the volume still holds that row's output until the next row's build
proves the revert. A rewrite that fails is a report line (`marker-rewrite-failed`) and leaves the INFLIGHT form. A green
review removes the marker at the end.

At the start, on the host and before any `./dev` call, a marker is decided in this order:

| Marker | Result |
| --- | --- |
| absent | no marker state; the sweep below runs |
| a link, not a regular file, longer than 64 KiB, or not exactly one marker (a marker of the earlier form too) | exit 90, the marker stays |
| INFLIGHT, tree not proven free of the patch (below) | exit 90, naming the mutant, its files, the run and the failed check; the marker stays |
| the volume line is not the volume of this run | exit 81, the marker stays |
| CLEAN | the volume was verified clean at the stop: it is kept (report `stale-state: marker without a mutant: volume was clean at the stop, kept`) |
| INFLIGHT, every patched file a regular file under `crates/` or `apps/` of the tree (the folder resolves there too, no link, no `*` package) and the packages of the files now are the packages the marker recorded | the dirty path: the workspace sweep also cleans the prebuilt node, the third-party output is kept |
| any other INFLIGHT (a file of `tools/guards`, keylint, `fuzz`, `spikes`, `e2e`, a root file such as `Cargo.lock`, a removed or renamed crate, a link) | the full empty of the volume (every entry under `/target` inside a container; the folder stays because it is the mount point and `cargo clean` fails on it with Permission denied; TIER-RED with the marker in place when an entry is left), then the plain sweep |

The tree check of an INFLIGHT marker: when the tree hash at the start is the `h0` of the marker the tree holds no
patch. Otherwise the patch file named by the marker must be a regular file, not a link, outside the worktree and with the
marked sha256, `git apply --check` must pass (the whole patch applies, so no part of it is in the tree) and
`git apply -R --check` must fail (it is not in the tree either): a kill in the middle of a killer, a power loss or a
Docker restart leaves the tree patched, and the run would take that tree for its first tree. Whether the mutant is still
in the manifest plays no part. Exit 81: run on the volume the marker names; when that volume is gone, create a volume
of the same name (the marker then applies to the new, empty volume).

Recovery for exit 90 and exit 84. Never remove the marker alone: without a marker the run takes whatever tree it finds
as its first tree and a patched tree would pass as reviewed code. Every path below first brings the tree back to its
pre-patch state and proves it, and only then touches the marker or the volume. The proof is the tree hash,
`python3 -I tools/dev/group-mutants-tree-hash.py <worktree> <scratch file outside the worktree>`, which must print the
`h0` line of the marker (or, when the marker cannot be read, the `tree-hash-start` line of the report of the last green
run); a different hash means the tree is not restored yet.
- INFLIGHT refused: apply `git apply -R` with the patch file the message names, or restore the named files from the
  last reviewed snapshot, until the hash matches; then rerun (the rerun passes the tree check by the first rule).
- The patch file is missing or changed: restore the named files from the last reviewed snapshot until the hash
  matches, remove the group volume and recreate it under the same name (a clone of the warm volume), then remove the
  marker file by hand.
- The marker cannot be read (the earlier forms included): read its bytes by hand. When it names a mutant, check that
  mutant's patch by hand (`git apply -R --check` must fail on a restored tree) and restore the files first as above;
  when it names none, compare the tree hash with the last green run. Then remove the group volume, recreate it under
  the same name and remove the marker file by hand.
- Exit 84: the marker stays; fix the cause and rerun, or remove the group volume, recreate it under the same name and
  rerun (the marker then takes its path again). Do not remove the marker to get past it: a sweep that failed may have
  left output that the plain sweep of the root packages does not reach (`tools/guards`, keylint).

The workspace sweep (`gm_workspace_sweep`) runs on every run, a resume and a skipped card tier included, after the
marker check and before the start disk check: every worktree is mounted at `/w` and cargo decides freshness from file
times alone, so a clone of the warm volume can carry workspace output newer than the sources of this worktree, and a
green card tier would judge main-tree code. It is `bash tools/dev/ci-crate.sh --clean-only /target` ("Card tier",
"Clean only"), with `--prebuilt <the packages of the marker>` on the dirty path. When that entry refuses before removing
anything (exit 3) on the dirty path, the volume is emptied and the plain sweep runs. Any other failure, a refused plain
sweep, or a run that printed no sweep line is TIER-RED (exit 84) before any build, with the marker kept: the marker is
removed only after a green sweep. The report line is `workspace-sweep <folders> <entries removed>`; the seconds of the
stage and the third-party units that stay are read from the group-run log (the sweep makes the next card tier rebuild
every workspace unit, so a saving against a full empty is not promised here).

#### One rebuild per block of rows

After a revert the volume holds artifacts of the mutant until the patched packages are rebuilt from the reverted
tree; a row proves that in its own build after the revert (`build2`: `cargo test --no-run` again with a `Compiling`
line for each package of its patch). When the next row patches every file this row patched and builds exactly the
same selection, the next row's first build compiles those packages again from touched files, so a row may hand its
`build2` to that build. A row defers its `build2` only when every one of these holds (one function,
`gm_may_defer_build2`, one test per term; any other case runs `build2` as above):

- there is a next row, it is the adjacent one, and it is not carried over by a resume (the last row always runs
  `build2` before `just ci-crate-review`);
- neither row is of kind `just`;
- the two selection strings (`pkg=` or `manifest=` as the manifest parser prints them) are equal byte for byte, not
  merely the same packages;
- every file of this row's patch is a whole line of the next row's file list (a different file of the same package is
  not enough, and neither is a longer file name that starts like it);
- this row's first build succeeded, its verdict is KILLED or SURVIVED (UNVIABLE, ERROR, TIMEOUT and NOT-REBUILT
  rebuild at once), and neither row requires `*` (a `Cargo.lock` patch names no package);
- neither row builds the prebuilt node (a reader row keeps both node builds and its `build2`, and no row defers
  into one).

The first build of the next row then must show a `Compiling` line for every package of both rows. A missing line
stops the run with exit 93 (REVERT-NOT-REBUILT) before any killer runs: the next row is reported NOT-REBUILT, its patch
is reverted, the marker stays and no review runs. If that build fails for another reason, the next row runs its own
`build2` and checks the same packages. The report names the packages that were checked
(`<id> build1 after deferral from <id> checked: <packages>`), and each mutant line says `build2=run` or
`build2=deferred-to-<id>` (a row of kind `just` builds nothing and says `build2=run`).

Nothing else changes. Every row, deferred or not, keeps the container check after the revert and the tree hash
check after the revert (`revert-ok` on a deferred row means those two checks passed; the proof of the build is the
`build2=` field and the next row's build line). The marker goes back to its CLEAN form only after a row whose `build2` ran, never after a deferred row
(it stays the INFLIGHT form of that row), so a stop inside a block (exit 89, 90, 92 or 93) takes the dirty path at the next run: the workspace packages and the
prebuilt node are cleaned, the third-party output stays, and a file outside `crates/` and `apps/` empties the volume. A
deferred row goes into the resume record only after its revert is proven (by the next row's build, or by that row's
own `build2`) and before that row's own line, so a resume of a stopped block reruns it.

#### Which rows build the prebuilt node, and the lists

Only the tests of a reader package can reach the prebuilt node (`crates/sdk/tests/support/node_process.rs`
and `crates/cli/tests/notice_support/node_process.rs`, section "Prebuilt node and the two passes"). The runner
therefore builds it for a row (`just node-prebuild` after the patch and again after the revert, as one decision)
only when the row is a reader. Every other row builds no node, and its baseline, every killer run and every
repeat run the fixed text `sh -c 'unset PIGEON_NODE_BIN; exec "$@"'` (selection and filter are arguments), which
also clears a value the environment brought: the node is unreachable for that row, and a test that spawns it
panics with `PIGEON_NODE_BIN is not set`. For every row, reader or not, the Compiling-line proof of the build
after the revert, both visibility checks and the tree hash after the revert stay unchanged, and
`ci-crate-review` still cleans and rebuilds last. A mutant that breaks only the build of the node is not
detected by a non-reader row (it is not a test of that row): it ends KILLED or SURVIVED on its own tests.

How the readers are derived. `tools/dev/group-mutants-readers.py <worktree>` runs once, on the group worktree
(never on the main tree or the directory the runner started in), after the card tier and the killer lists and
before the baseline; the tree hash of the start equals H0, so the derivation saw the tree the mutants start from.
The script is a part of the runner: it is in the self-copy, in the list of parts the library refuses to load
without, and in the runner digest that a resume binds.

- The reader set is every workspace package that owns a file holding the text `PIGEON_NODE_BIN` or the path
  text `prebuilt/pigeon-node`. Every regular file under the root of every workspace member is read (`src/`,
  `tests/`, `benches/`, `examples/`, `build.rs` and anything else; only the `target/` folder at the member root is
  skipped), and each hit is mapped to its package by `group-mutants-package-of.py`. A file pulled in through a
  literal `#[path = "..."]` (also inside `cfg_attr`) or `include!`, `include_str!` or `include_bytes!` makes the
  including package a reader when the target holds the text, wherever the target lies (another member, or outside
  every member). The files reached through the `mod name;` declarations of an included file count too, at any
  depth (`name.rs` and `name/mod.rs`, under the folder of the file and under the folder named after it, a
  superset): the cli notice support reaches `node_process.rs` that way. A target that does not exist is ignored. A dynamic include (`env!`, `concat!`) has no literal:
  it is closed by the baseline below.
- Every workspace package that depends on a reader is a reader, through any dependency table (`dependencies`,
  `dev-dependencies`, `build-dependencies`, `target.*` tables), a `package =` rename, an entry inherited with
  `workspace = true` and a path, and transitively.
- A row is a reader too when it is selected by `manifest=` (its packages are not known), when a `pkg=` word is not
  a workspace member, when its list (the `list-<id>.out` of the row) shows a binary of a reader package, or when a
  list line does not parse.
- It fails closed: when the script fails, prints a line the runner does not know, stops before its last line,
  finds a symlink or a file that is not regular under a member root, a manifest that does not parse, a member
  without a manifest, a hit whose owner is not a workspace member (or that maps to no package), or when the
  reader set is empty, every row is a reader and the report says why (`readers: every row is a reader: <reason>`).
- The report prints `reader-set <package> <file or depends-on edge>` for every reader package and, for every
  row, `row <id> prebuild ran (<reason>)` or `row <id> prebuild skipped (<reason>)` (a row of kind `just`, or one
  that a resume carried, is skipped too).

The unset-variable rule. A log that holds `PIGEON_NODE_BIN is not set` is ERROR for every nextest row, hand or
generated, whatever its exit code and its FAIL lines say; the check comes first in the classifier, which a resume
also uses on the old logs of a carried row. A reader that the derivation missed (for example through a dynamic
include) therefore never yields a kill against the unmutated baseline node: the baseline of its row runs
with the variable unset, goes red with exit 87 BASELINE-RED before any patch, and the message says that the
derivation missed a reader. The self-test ties the text to the two `node_process.rs` sources.

The lists. A row's killers are checked against `cargo nextest list` run on the unmutated tree, before any patch,
once per key: the exact selection string plus the exact filter string (the unit separator joins them; the key
file is matched as whole lines, so a key that starts with another one is its own). The first row of a key runs the
list; every row of the key, that one included, gets a byte copy as `list-<id>.out` and `list-<id>.err` and checks
its own killers against its own copy (kind `generated`: that the copy is not empty) and writes its own `listed
<id>` line. A failed list stops the run with exit 86 KILLER-UNLISTED naming every row of the key, and each keeps
its copy. A row that a resume carried never lists and never starts a key.


#### Resume a stopped run

```sh
bash tools/dev/group-mutants.sh --resume <outdir>/group-mutants-<yyyymmdd>T<hhmmss>Z-<pid> /path/to/group-manifest.txt
```

A run that stopped after a green card tier (a disk stop, a signal) made the next run repeat its full card tier
and every row it had already killed. `--resume` carries over the `ci-crate` and `extra` stages and the
KILLED rows that the named run proved, and nothing else. No variable of the environment and no other option
turns a skip on (the library resets the resume state when it loads). Every run, resumed or not, writes
`resume-record.txt` in its run directory: whole lines of a fixed format and only digests, never a value of the
environment:

```text
resume-record 1
worktree <abs path>
tree <64 hex: the tree hash at the start>
facts tree=<64 hex> main=<40 hex> base=<40 hex> crates=<64 hex> extras=<64 hex> volume=<name> runner=<64 hex> image=<64 hex> env=<64 hex>
tier green|red <facts or the word facts-invalid> log=<64 hex, or none> extra-logs=<64 hex, or none>
row <id> <VERDICT> <facts or the word facts-invalid> patch=<64 hex> plan=<64 hex> logs=<64 hex, or none when the row left no killer log>
from tier <run directory name>
from row <id> <run directory name>
```

The facts, computed once per run (a fact that is missing, of the wrong length or not lowercase hex makes the
run skip nothing and write no `facts` line, the report says `facts-invalid <fact>`, and its `tier` and `row` lines
carry the word `facts-invalid` instead of the facts: no lookup ever builds that word, so such a line never
allows a skip, but the newer-run scan below sees the run and its result): `tree` is the full tree
hash, which includes HEAD; `main` is `refs/heads/main` and `base` is the merge base of HEAD and `main` (which
`tools/dev/guards-select.sh` reads to pick the guard families; it follows from the other two and is recorded
as evidence); `crates` and `extras` are the sha256 of the manifest parser's own output lines, never of raw
words; `volume`; `runner` is the sha256 of the sorted `name sha256` lines of every file of the runner copy
(`group-mutants.sh`, the library, every part and Python script, and the disk guard); `image` is the sha256 of the
image ids of the dev image and of the key-type lint image of the tag that `./dev @image` prints (the lint image
keeps its tag when its base is rebuilt, so the id is bound, not the tag); `env` is derived by
`group-mutants-env-digest.py`: the sha256 of the sorted, NUL-terminated `NAME=VALUE` pairs of the variables whose
name starts with `DEV_`, `KEYLINT_`, `CARGO`, `RUST`, `SCCACHE_`, `NEXTEST_`, `PIGEON_`, `CI_`, `TRYBUILD`,
`PROPTEST` or `GM_`. That is the set `./dev` and the files it sources read; the container environment is closed by
the forward list of `./dev`, so no other variable reaches a stage.

What binds a skip. The resumed run builds the complete line it would trust from its own facts and from the
hashes of the files in the named directory, and asks whether that exact line is in the old record
(`grep -qxF`: the whole line, no parsing; a truncated line, a line with extra text or one changed byte never
matches):

- The tier is skipped only when the old record holds `tier green <facts> log=<sha256 of tier-ci-crate.log>
  extra-logs=<sha256 of the extra logs>` for this run's facts. The line is written only when `flows`, `reuse`,
  `ci-crate` and every extra ended rc 0 AND the tree hashes to the start hash again right after the tier (a
  stage that wrote into the tree proves nothing about the tree it started on); otherwise the run writes `tier
  red ...`, which never matches (the report says `resume: tier record red, not used`). Only `ci-crate` and the
  extras are skipped: `flows` and `reuse` read the ignored studio links that the tree hash does not cover, so
  they always run.
- A row is skipped only when the old record holds `row <id> KILLED <facts> patch=<sha256 of the patch file>
  plan=<sha256 of the row's plan record: id, card, patch path, kind, repeat, selection, filter, killers,
  recipe, expected code and line> logs=<sha256 of the lines "n sha256-of-run<n>.log exit-code">` AND the old
  logs, with the exit codes saved next to them (`<id>/run<n>.rc`), give KILLED for every repeat when they go
  through the current classifier with the current killers: the word of the old line is never trusted alone.
  The line is written after the post-revert tree hash passed and both rebuilds were green. UNVIABLE, SURVIVED,
  ERROR, TIMEOUT and NOT-REBUILT rows always run again. A skipped row is never applied; the patch checks still
  run for every row, the killer lists and baselines only for the rows that run, and the marker is written before
  every apply as before.
- Never skipped, whatever the record says: the preflight, the marker check and the workspace sweep, the start disk check, `just
  flows`, `just reuse`, the patch checks, the environment preflight, the per-patch disk check, and
  `just ci-crate-review`, which runs last also when every row was carried over (it is no substitute for the
  tier: it has no `fmt`, closure clippy, `doc`, guards or wasm).

The run directory named by `--resume` is checked before any stage and before any `./dev` call, else exit 94 (a file of it that is a link when the run reads it later stops the run with the same exit): a
real directory (not a link) owned by the caller, named like a run directory, directly in the `outdir` of the
manifest, not the current run and outside the worktree, holding no link, with a regular `resume-record.txt` of
this format and this worktree (a directory of an older runner has no record). Newer-run rule: it is refused too
when another run directory of the same `outdir` that started at or after it (the same second counts) has the same
worktree and the same tree hash and holds a tier or row line, because that run is the newer evidence for this
tree (the flake of the ps-992 group: a later run was red on the hash the earlier one had green). Only names in
the `outdir` are read and no link is followed.

Evidence. The report names the run it resumed (`resume-from <dir> record-sha256 <hash>`), for the tier the hash of
the matched line and of the old `ci-crate` log (`skip tier ci-crate+extras line-sha256 ...`), for every row its tree,
patch hash and matched line (`skip row <id> tree=... patch=... line-sha256 ...`), the verdict line of a carried
row ends `KILLED skipped-from <dir> line-sha256 <hash>`, and the last lines count them (`resume-summary
tier-skipped <0|1> rows-skipped <n> of <m>`). The record of a resumed run holds the matched lines unchanged and a
`from` line for each, and the old logs are copied into the new run directory, so a resume of a resume reads only the
newest directory. What a carry copies, exactly: for the tier, `tier-ci-crate.log` and every
`tier-extra-<name>.log`; for a row, `<id>/run<n>.log` and `<id>/run<n>.rc` of every repeat and, for a generated
row, `list-<id>.out` (the listed tests, reported again as `listed <id>: <n> tests (carried from <dir>)` and the
lines; the list is evidence only, what binds the skip is the line and the logs, and an old run of a generated
row without its list does not carry the row). The build, prebuild, visibility, baseline and `list-*.err` logs of
a row stay in the old directory. A carry that fails stops the run with exit 95 WRITE-FAILED: the row gets no
verdict line, and no line says GREEN, so a verdict never appears without its logs and its record line in the run
directory; the same exit stops a run whose record line or row folder cannot be written. The record has no signature: it is a plain file in the scratch folder like `report.txt`; the binds
above, the checks of the directory and the newer-run rule are what a hand edit would have to get past.

Self-test, docker-free: `bash tools/dev/group-mutants-selftest.sh`, also part of `just
ci-selftest`. It builds a git fixture (a card worktree with an uncommitted edit and an untracked
file) and a fake `./dev`, `docker` and `touch` that replay the nextest output of a real group run
(list lines, a FAIL line below the Summary line, exit 100, `just deny` exit 4). One case per
verdict and per named exit, plus: a patch of an untracked file (accepted, applied and reverted with
the same tree hash; one hidden only by `.git/info/exclude` accepted; an ignored file, a symlink and
a path that does not exist refused; planted: the check that the path is listed dropped, the
symlink check dropped, `--exclude-standard` in the list), an untracked file that changes between hashes, a file hidden
only by `.git/info/exclude`, an assume-unchanged file, a passing killer next to another failure, a
disk value planted under the threshold before the second patch, a red tier that runs no mutant,
the whole call order (tier, lists, baseline, preflight, mutants, review last; one list for two rows with the same selection and filter), no volume create or
clone call, the mutant environment on every mutant call and only on those, a signal in the middle
of a mutant that leaves the tree equal to the first hash, a present marker, the real runner with
its self-copy and its literal bindings (variables of the environment are ignored), the container
that shows the patched files late (a fake hasher answers a wrong hash for the first reads: the real
container loop retries and the verdict is right; the same for the modification time), the container
that never shows them after the apply, after the revert or with the host time (exit 92, mutant ERROR,
no build, no review), a file the host lacks that the container shows, a compile error that names a
missing patched file (ERROR, never UNVIABLE), a stale-volume clean that leaves an entry, and one whose listing fails (TIER-RED, the marker stays, an error never reads as an empty folder). The cases of the disk wait (a fake pause counts the seconds and keeps the marker at every pause): a disk that never rises waits 20 times 60 seconds with one report line per poll and stops with DISK-STOP, and the marker (the CLEAN form after a row that rebuilt, the INFLIGHT form after a deferred row) is the same bytes at every pause and after the stop, the next run keeping the volume or taking the dirty path; a disk that rises lets the run go on, a volume that gets busy during the wait stops it (81), a disk that is low again at the read after the wait stops it (89); a signal during the wait leaves through the trap (92, the marker unchanged); a `df` that prints no `df` text, or a call that fails, stops at once (89) before the wait and inside it; the start check refuses at 15 GiB and 1 KiB with a margin of 1 GiB, never waits, and takes neither the margin nor a wait literal from the environment; the diagnostic logs (`disk-diag.log` in the run directory and not in the worktree, a failing or empty `docker system df -v` changing no exit code, the labels `tier-start`, `tier-end` and every 25th row, the volume checked idle again after each diagnostic so that a container that starts while `docker system df -v` runs stops the run (81) before the patch, and the `tier-end` entry of a run that waited holding the reading taken before the wait); the container log lines (`want` and `have` for an unmatched path with a hash or a time that never arrives, `reads <n> of <tries>`, `seen after <n> of <tries> reads`). The cases of the reader derivation and of the unset variable: the derivation on small workspaces (a hit in `src/`, `build.rs` or `benches/`; a literal `#[path]` and an `include!` of a file outside every member; a file reached only through the `mod` declarations of an included file (a module root and a file that is not one, the including package not depending on the owner), and an inline module or a missing module file that pulls nothing in; a missing target ignored; dependents by workspace entry, rename, dev table, target table and a second hop), every fail-closed rule (an empty set, a hit under a manifest that does not parse or under a nested package that is no member, a symlink, a script that fails, prints an unknown line, stops before `end` or prints a reader without a reason), a row selected by `manifest=` or naming a package that is no member, a list that shows a binary of a reader package or a line that does not parse, the derivation run on the worktree while the runner stands in the main tree, the report lines; a reader row that builds the node twice, a non-reader row that builds none (the call sequence has no `node-prebuild`; the build after the revert, the visibility check and the hash stay), a mutant that breaks only the build of the node, on a non-reader row, ending SURVIVED and never UNVIABLE, one run with both, the baseline, every killer run and every repeat of a non-reader row with the variable unset (the fake container runs the runner's own text with a stale value in the environment and a cargo that reports it), a missed reader that turns the baseline red before any patch, the refusal text as ERROR for a hand row and a generated row, the text tied to both `node_process.rs` sources; one list for rows with the same selection and filter and one for a key that only starts with another, each row checked against the list of its own key, a failed list that names every row of its key; and, in the resume file, a carried row that starts no list key, an old log with the refusal text that is not carried, and a changed readers script that makes the tier run again. The cases of the start disk check and of the
resume record are in `tools/dev/group-mutants-selftest-resume.sh`, which the main file sources: the disk refused one
KiB below 15 GiB and accepted at 15 GiB, the check that follows the marker check and the sweep; a real first run, then one
changed input, then a resume: one byte of the tree, an untracked file, `main`, the crates, the extras, the volume, a
part of the runner, an image id, the old tier log, and one variable per prefix of the environment digest each
make the tier run again; an unreadable fact (its tier and row lines say `facts-invalid`), a red tier, a tier that wrote into the tree, a truncated line and a line
with extra text skip nothing; a changed patch, filter, repeat or killer list, a row recorded as SURVIVED or
UNVIABLE, a record that says SURVIVED over a kill log and one that says KILLED over a log that survived make the
row run again; a link, a foreign name, a directory without a record, another worktree's record, a link inside the
directory and a directory outside the `outdir` are refused with exit 94 before any `./dev` call, as is a record
that a newer run of the same tree outdates, also when that run had invalid facts and a red tier; a carry that fails
(a `cp` that fails into the row folder, or into the run directory) stops with exit 95 and no GREEN; a carried
generated row reports its listed tests, also after the first directory is removed, and one whose old list is
missing runs again; a resume of a resume reads one directory; the call order of a full
skip is the start disk check, `flows`, `reuse`, the environment preflight and the review; and the real runner
ignores `GM_RESUME_DIR` in its environment. The cases of the rebuild after the revert are in
`tools/dev/group-mutants-selftest-defer.sh`, which the main file sources too: a row that defers to the next one (the
call sequence has no build between the two rows and one build after the block), a block of three rows that rebuilds
once, a different file of the same package, a store row followed by a node row (the false KILLED of a package-union
rule), a different selection string, an UNVIABLE row, an ERROR row (killer side and build side), a TIMEOUT row, a row
with a `*` requirement and a row before one, a row before a recipe row, a row before a carried row (a resume), reader
rows (two reader rows, a row before a reader row and a reader row before a row without a reader), the last row rebuilding
before the review, a build after a deferral without the `Compiling` line (exit 93, marker, no killer, no review, the
deferred row not recorded), a failed build after a deferral whose `build2` then checks both rows (and stops with exit
93 when its line is missing), the `build2=` field and the checked packages in the report, a stop inside a block (the marker stays the INFLIGHT form, the next
run takes the dirty path), a block that ends with a rebuild (the CLEAN form), the record of a deferred row (after the proof, with its own verdict, rerun by a
resume of a stopped block), the visibility and tree checks after the revert of a deferred row, the predicate of
the deferral term by term, the state functions (a pending deferral at a carried row or the end, two at once, one proven
by a row that builds nothing) and the build check with the packages of a pending deferral. It then runs the
cases against one planted-bug copy of the library, its parts and its Python scripts per entry of the `PLANTS` list
of the self-test (`bash tools/dev/group-mutants-selftest.sh --list` prints every case and every plant with its guard cases, and a plant that names no guard case stops the run with exit 2; the length of the list is printed at the end of the run and is not written here; the plants are the three
untracked-file plants named above, and: the revert hash check dropped, any
nonzero exit counted as a kill, the build exit ignored, any build failure counted as unviable, the
killer list check dropped, `touch`
dropped, the rebuild after the revert dropped, `just node-prebuild` after the revert dropped (on a reader row),
mutants after a red tier, the review before the mutants, `DEV_MIN_FREE_GB=0` accepted,
`--exclude-standard` in the hash, the INT, TERM and HUP traps dropped (one plant each), a non-Rust patched file with no `Compiling`
requirement, a failed rebuild after a revert that does not stop the run, a recipe baseline keyed
without `expect-line`, the baseline list of done keys matched as a substring, the volume not rechecked before a patch, the marker ignored, a timeout counted as a
kill, the part check dropped, the tree hash length check dropped, the tree hash hex check dropped, the visibility check after the apply dropped, after the revert dropped, the container hash never compared, a missing patched file counted as unviable, the container time never compared, the absent branch of the container check dropped, the stale-volume clean that leaves entries unchecked, its exit status ignored, the clean that removes the mount point; for the prebuilt node and the lists, one plant for each of: the second node build skipped while the first stays, the first kept on a row without a reader, the export form kept in the baseline or in the killer run of a row without a reader, the gate that defaults to skip, the refusal counted as a kill, the refusal check placed after the kill paths, the refusal text of the classifier changed, killers checked against the list of another key, a list key without the filter, a key matched as a substring, a failed list that names one row, a carried row that lists, a `manifest=` row taken for a non-reader, a package that is no member taken for a non-reader, a listed binary of a reader package ignored, an empty reader set accepted, a derivation error read as an empty set, output cut short accepted, the derivation run on the start directory, a reader set that is always empty, the dependents closure dropped, a hit in `src/` ignored, the `mod` declarations of an included file not followed, a hit owner that is no member accepted, and the readers script left out of the parts; for the resume record, one plant for each comparison of the facts that is dropped (the tree, `main` and `base`, the crates, the extras, the volume, the runner, the image, the environment), one for each prefix of the environment digest, and one for the fact validation, the patch hash, the plan hash, a verdict other than KILLED accepted, the log re-classification, a red tier written green, the tier re-hash, the tier logs not compared, the whole-line match turned into a substring match, the checks of the source directory, the newer-run scan, the carried tier logs and row logs, the review skipped when every row is carried over, `flows` and `reuse` skipped with the tier, the start floor of 10 GiB instead of 15, the start disk check before the stale-volume clean, the per-patch disk check removed, the resume directory read from the environment, the carry failure of a row or of the tier ignored, the tier or row line of a run with invalid facts not written, the listed tests of a carried row not carried, and a generated row with no old list carried; for the rebuild after the revert, one plant for each term of the deferral
predicate (the files compared as packages or as substrings, the selection compared as packages, any verdict accepted,
a star in the row or in the next row, a row or a next row of kind `just`, a carried next row, the bound on the last
row, the reader flag of the row or of the next row, a failed build accepted) and for its steps (a missing proof that
falls to the row mark, the deferred packages left out of the build check, the marker removed after a deferred row, the
deferred row recorded at once or with the verdict of the next row, a deferral settled after a failed rebuild, a pending
deferral not checked at a carried row or the end, two deferrals at once, a row that builds nothing proving a deferral,
the `build2=` field and the checked packages dropped from the report); for the marker and the sweep (the cases
are in `tools/dev/group-mutants-selftest-marker.sh`, which the main file sources: the unusable markers of 22 shapes
refused with exit 90 before any `./dev` call, no prefix of an INFLIGHT text read as CLEAN, the renderer against a
hand-written text, a file name outside the charset and an unwritable marker stopping before the patch, every write a temp
file and a rename, the marker each stop leaves, the scope of the dirty path file by file, the exit-3 fallback, the
failures of the sweep, the order of the sweep, the tree check of a patched, partly patched, changed, moved or
reverse-applying patch, a volume of another name, and the marker script among the parts), one plant for each of: the
CLEAN rewrite dropped, placed before the check of a failed rebuild or before the tree check of the revert, kept after a
deferred row, or made without the idle check; the status of either marker write ignored, the INFLIGHT form written
after the apply, a write in place; the parse without the exact compare, an INFLIGHT order that starts with the CLEAN
lines, the INFLIGHT form written as CLEAN; the volume, the tree check, the forward check, the backward check or the patch
hash dropped; the scope that refuses nothing, as a denylist, with links accepted, with the folder not resolved, or with
the packages not compared; the sweep not run, run after the card tier or before the marker check, without `--prebuilt`,
with the exit-3 fallback dropped, its status or its sweep line not required, or the marker removed before it; the marker
script left out of the parts. The equivalent mutants (dropping either `"$GM_BUILD2" = run` or `-z "$GM_DEFER_FROM"`
alone from the CLEAN rewrite's guard: `gm_defer_open` sets both together, and after the 93 block `GM_BUILD2=run` implies
no open deferral; the plant drops both) have no plant; the no-op copy comes first and must stay green) and requires each to be caught. The fake
`touch` models the one fact that matters: cargo recompiles a package only when a file of it was
touched since the last build.

### Generated mutants

The mutants of a security card's own diff come from cargo-mutants 27.1.0, used as a patch
generator only: it lists the mutants of the diff (`--list --json --diff --in-diff`) and nothing
else. It builds nothing, tests nothing, never uses `--in-place` and never touches the worktree.
The generator turns that list into one patch per mutant and one manifest record of kind
`generated` per patch; the in-place runner of the previous section applies, builds, tests and
reverts each one with all its per-mutant checks. cargo-mutants lives at
`/opt/cargo-mutants/bin/cargo-mutants` and is not on the `PATH`, so it is not a cargo subcommand in
the image: `./dev cargo mutants` fails with "no such command". That keeps a stray `cargo mutants`
from starting it with a card volume mounted and the compiler cache on; it is not a lock (an absolute
path through `./dev` still starts it), so only the report of a run of this generator counts as
evidence, never a cargo-mutants started by hand. The derived images (wasm, refactor, keylint, fuzz) are built `FROM` the image and carry
the binary too. Why a generator and not `cargo mutants --in-place`: the per-mutant checks of the
runner (the tree hash after every revert, the named killer, the `Compiling` line, the `touch`)
cannot be checked from outside one cargo-mutants process, and a killed process would leave the
tree mutated.

```sh
cd ../new-pigeon-swarm-wt/ps-NNN        # the card worktree (also: a group worktree)
bash tools/dev/mutants-gen.sh --card PS-NNN --outdir /path/to/scratch \
  --path crates/core --path docs/x.md \
  --pkg pigeon-core --filter 'binary(my_tests)' \
  [--base <sha>] [--scope-file <path>]... [--scope-fn <Type::function>]... [--hand-patched <path>]...
```

| Option | Meaning |
| --- | --- |
| `--card PS-NNN` | names the files and the ids of the mutants |
| `--outdir <abs dir>` | existing directory outside the tree; the patches, the records and the report go here, and `./dev` mounts it read-only at `/scratch` |
| `--path <path>` | one path of the card (its `nogit:` list), at least one; the diff is limited to these paths |
| `--pkg <name>` (one or more) or `--manifest <Cargo.toml>` | the selection of the manifest records: `pkg=...` or `manifest=...` |
| `--filter <word>` | the card's nextest filterset, one word, as in the manifest |
| `--base <sha>` | optional; it may only repeat the configured base |
| `--scope-file`, `--scope-fn` | the security-lead note's scope: a file path, or a function name exactly as cargo-mutants prints it (`Type::function`; a function of a trait impl, `<impl Trait for T>::f`, cannot be named this way and fails closed as EXPECT-MISSING, so scope its file with `--scope-file`) |
| `--hand-patched <path>` | repeatable; names one changed `.rs` path outside the root workspace (below), exactly as the diff spells it: the generator gives it no mutants and the report says `hand-patched <path>`; the card keeps hand patches for it |

What it does, in this order; each refusal has its own exit and comes before the next step:

1. The arguments (a closed character set per option), the environment (no `GIT_*` variable at all
   except the three entries that `./dev` sets itself in its containers, `GIT_CONFIG_COUNT=1`,
   `GIT_CONFIG_KEY_0=safe.directory` and `GIT_CONFIG_VALUE_0=/w`: the class is refused, not a list of
   names, because `GIT_CONFIG` would name the file that answers `git config --get` for the card base
   and `GIT_DIFF_OPTS` or `GIT_EXTERNAL_DIFF` would change the bytes of the diff; `GIT_EDITOR` and the like are refused too, so run the
   generator with every `GIT_*` variable unset, for example `env -u GIT_EDITOR bash tools/dev/mutants-gen.sh ...`), and the worktree:
   the root of a `card/PS-<number>` worktree, never the main tree, with the outdir outside it. Every
   git call of the generator then runs with a built environment, never the caller's: `PATH`, `LC_ALL=C`,
   `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_OPTIONAL_LOCKS=0`,
   `GIT_NO_REPLACE_OBJECTS=1`, a `HOME` inside the work directory, and the `./dev` entries when set.
2. The card base: the generator reads `branch.<branch>.pigeonBase` itself (written once at the cut
   by `tools/studio/worktree.sh create`) and refuses a value that is absent, is not 40 or 64
   lowercase hex digits, is not an ancestor of `HEAD`, or differs from `--base`, and a shallow
   repository. A base that only the caller supplies would let a run be judged against a smaller
   diff. A worktree cut without the base keeps hand patches.
3. The disk: the free Docker disk must be at the floor `DEV_MIN_FREE_GB` (default 10, below it or `0`
   is refused, never lowered). The container copies the tree into its `/tmp`.
4. The card diff, built read-only with git: `git diff <base> -- <paths>` with pinned flags
   (`--no-color --no-ext-diff --no-textconv --no-renames --text --src-prefix=a/ --dst-prefix=b/
   --no-relative --diff-algorithm=myers --no-indent-heuristic -U3 --ignore-submodules=none`, in the
   built environment of step 1), plus every untracked file
   inside the paths, listed with `git ls-files --others --exclude-per-directory=.gitignore` (not
   `--exclude-standard`: a new file named in `.git/info/exclude` would vanish from the diff and its
   mutants would never be generated) and diffed with `git diff --no-index -- /dev/null <file>`
   (exit 1 is a diff; any other exit is a refusal, never ignored). Refused, each with exit 113 or
   114: an index entry that is assume-unchanged, skip-worktree or unmerged; a path git must quote
   (non-ASCII, a quote, a backslash, a control character); a binary marker; a changed gitlink; an
   untracked symlink or nested repository; a changed `.rs` file whose diff has no section or no
   hunk. An empty diff is NO-MUTANTS, never a pass.
5. One container run: `DEV_SCCACHE=0`, `DEV_DOCKER_ARGS='--network none'`, `DEV_SCRATCH=<outdir>`.
   Inside, `git archive HEAD` plus the working-tree changes against `HEAD` and every untracked file
   are copied into the container `/tmp`, so cargo-mutants never reads `/w`. The copy is then checked
   against the tree: `git archive` obeys `export-ignore`, `export-subst` and the end-of-line
   attributes of `.gitattributes` and of `$GIT_COMMON_DIR/info/attributes`, so a dropped or rewritten
   file would make a changed module unreachable for cargo-mutants, which skips it without a word.
   The file set of the copy must equal the tracked files of `HEAD`, minus the deleted, plus the put
   paths, and every file must be byte-equal to the tree (a symlink: the same target); else the
   container exits 97 and the run is GEN-ERROR. Then the container reads the member packages of the
   root workspace (`cargo metadata --no-deps --offline`) and every `Cargo.toml` of the copy, each as
   its own frame; then
   `env -i` with the image's own `PATH` and only `HOME`, `CARGO_HOME`, `RUSTUP_HOME`,
   `RUSTUP_AUTO_INSTALL=0`, `TMPDIR`, `LC_ALL=C`, `CARGO_TERM_COLOR=never`, `CARGO_NET_OFFLINE=true`,
   `CARGO_INCREMENTAL=0` and a throwaway `CARGO_TARGET_DIR` runs
   `cargo-mutants mutants --no-config --list --json --diff --in-diff <diff> --dir <copy>` (no
   `CARGO_MUTANTS_*`, no `RUSTFLAGS`, no compiler wrapper and no caller `PATH` can reach it;
   `--no-config` makes a `.cargo/mutants.toml` inside the diff inert), once for the whole diff and
   once per scope item (`--file <path>` or `--re <name>`). The output returns on stdout in
   byte-exact frames; nothing is written to the tree.
6. The tree is snapshotted again: the diff and the copy list must be unchanged and there must be no
   `mutants.out` (TREE-CHANGED otherwise; the result is discarded).
7. The list is parsed strictly (`python3 -I tools/dev/mutants-gen-plan.py`, below), the workspace
   rule and the scope rule are applied, each patch is built and must pass `git apply --check` on the
   worktree, and only then are files written. The outputs of an earlier run of the same card in the
   outdir (`<card>-gen-<64 hex>.patch`, `<card>-gen.manifest-lines`, `<card>-gen-report.txt`) are
   removed right after the worktree check, before any step that can refuse, so a refused run leaves
   no result that the runner or a reviewer could read as the current one (a run refused by the
   worktree check itself clears nothing). The Python parts are files, not shell text:
   `tools/dev/mutants-gen-snapshot.py` (the diff and the copy list) and
   `tools/dev/mutants-gen-plan.py` (arguments, list, rules, patches).

The workspace rule (OUTSIDE-WORKSPACE, 124). cargo-mutants runs on the root workspace of the copy and
skips a diff file that no member package owns, without an error or a warning, so a card that also
changes `tools/guards/src/x.rs` would get the mutants of its crates only and exit 0. Every changed,
not deleted `.rs` file of the diff must therefore have, as its nearest enclosing `Cargo.toml`, the
manifest of a member package of the root workspace (`cargo metadata --no-deps`; an excluded folder
such as `tools/`, `fuzz/` or `spikes/*`, and a crate with its own `[workspace]` inside a member
folder, are outside). A file outside is refused unless `--hand-patched <exact changed path>` names
it; the report then says `hand-patched <path>`. Never shrink `--path` instead: the reviewer
compares the pathspecs with the card's paths. The generator covers root-workspace members only:
cards that change `tools/`, `fuzz/` or `spikes/` code (the key-type lint driver included) keep hand
patches for those files.

A generation before a later source edit is no evidence: the patches were cut from a tree that no
longer exists, and the runner checks that each one applies, not that the list is still complete.
Generate after the final edit of the group tree, right before the runner; the report names the diff
sha256, and the reviewer recomputes it.

The list. cargo-mutants must exit 0 with a JSON list on stdout. An entry has exactly the keys
`diff`, `file`, `function`, `genre`, `name`, `package`, `replacement` and `span` (a missing, an
extra or a repeated key, a non-string where a string was seen, `function` neither null nor an
object with a non-empty string `function_name`, a `NaN`, text after the list: GEN-ERROR). Empty
output is the zero-mutant answer (NO-MUTANTS, never a pass) only when stderr is exactly one of
`INFO Diff changes no Rust source files`, `INFO Diff file is empty` or `INFO No mutants to filter`;
exit 5 is DIFF-MISMATCH (the diff does not match the tree); anything else is GEN-ERROR.

The scope rule (SL-M13B Q11). With N mutants listed: up to 60 all of them run, and a scope item
only has to select a mutant (a scope function with none is EXPECT-MISSING: a skipped or
cfg-gated function, or one that is not in the diff; a scope file with none is SCOPE-ITEM-EMPTY).
Above 60 without a scope the generator refuses (SCOPE-REQUIRED) and prints the count per file so
the security-lead note can name the scope; with a scope every item must select a mutant, and only
the mutants selected by an item run. The scoped lists of cargo-mutants (`--file`, `--re`) must be
equal to the exact match on the file path or the `function_name` (the flags may only agree with it:
a flag that drops a mutant is GEN-ERROR). A mutant outside any function (cargo-mutants 27.1.0 lists
it with `function` null) is selected by a scope file only, never by a scope function, and the report
names it `<no-function>`.

The patch. The `diff` field of an entry is accepted only when its first line is exactly
`--- <file>`, its second line starts with `+++ ` (cargo-mutants 27.1.0 writes a label there, not a
path, so as emitted `git apply` refuses it), and the rest are hunks whose line counts add up, with
nothing after the last hunk (one file header). The header is rewritten to `--- a/<file>` and
`+++ b/<file>`, the form `git apply` reads at the tree root; anything else is GEN-PATCH-REFUSED.
The file is `<card>-gen-<sha256 of its bytes>.patch`, and `git apply --check` on the worktree must
accept it (GEN-PATCH-REFUSED), because a stale or wrong hunk is refused before anything is
published. A mutant carries cargo-mutants' marker comment `/* ~ changed by cargo-mutants ~ */`.

Output, in the outdir: the patches; `<card>-gen.manifest-lines`, one record per patch, which the
producer puts under the `worktree`, `volume`, `outdir` and `crates` records of the group manifest

```
mutant id=PS-NNN-gen-<16 hex> card=PS-NNN patch=<outdir>/PS-NNN-gen-<64 hex>.patch kind=generated pkg=<name>... filter=<word> repeat=1
```

and `<card>-gen-report.txt` (the base, the worktree and `HEAD`, the pathspecs, the sha256 and byte
count of the diff, the sha256 of the copy list, every changed path, the counts listed and
selected, one line per mutant). The reviewer recomputes the diff from the base and the card paths
and compares the changed paths with the card paths: a mismatch means the run is stale and is no
evidence. `<card>-gen-input.diff` and `.overlay` are the inputs the container read.

A mutant of an untracked new file is listed too (a new file is in the diff). The runner accepts a
patch of an untracked, not ignored, regular file (the previous section), so those records run in
place like any other; the generator flags each in the report (` untracked-file`) and says so on
stderr, so the reviewer sees which mutants belong to a file that is not committed yet.

| Exit | Name | Cause |
| --- | --- | --- |
| 2 | usage | bad arguments |
| 110 | BASE-REFUSED | no, malformed or non-ancestor `pigeonBase`, `--base` differs, shallow repository |
| 111 | WORKTREE-REFUSED | not the root of a `card/PS-<number>` worktree, the main tree, or an outdir inside the tree |
| 112 | ENV-REFUSED | a git location or config variable in the environment |
| 113 | INDEX-REFUSED | an index entry that hides an edit |
| 114 | DIFF-REFUSED | a refusal of step 4, or a failing `git diff --no-index` |
| 115 | TREE-CHANGED | the diff or file set changed during the generation, or `mutants.out` is in the tree |
| 116 | DIFF-MISMATCH | cargo-mutants exit 5 |
| 117 | NO-MUTANTS | an empty diff, or no mutant listed (never a pass) |
| 118 | SCOPE-REQUIRED | more than 60 mutants and no scope |
| 119 | SCOPE-ITEM-EMPTY | a scope item selects no mutant |
| 120 | EXPECT-MISSING | a scope function has no listed mutant |
| 121 | GEN-PATCH-REFUSED | the header rule, the hunk structure or `git apply --check` |
| 122 | GEN-ERROR | cargo-mutants failed, or an output or JSON shape that was not probed |
| 123 | DISK-REFUSED | `DEV_MIN_FREE_GB` below 10, or free disk below it |
| 124 | OUTSIDE-WORKSPACE | a changed `.rs` file outside the root workspace members and not named by `--hand-patched`, or a `--hand-patched` path that is not such a file |

They sit outside 0-6 (cargo-mutants), 70-75 (`mutate.sh`) and 80-93 (the runner). 124 is also the code of GNU `timeout` when a command times out; nothing in the repository wraps the generator in `timeout`, so a 124 from it is OUTSIDE-WORKSPACE (its first line on stderr names it).

What was probed (SL-PROBE-998-992, cargo-mutants 27.1.0 installed into a container `/tmp`): the
flags `--in-diff`, `--no-config`, `--dir`, `--file`, `--re`, `--list`, `--json` and `--diff` exist
(there is no `--examine-re`; `--re` is its flag); `--list` builds nothing and writes nothing
outside its `--dir`; 21 mutants without `--in-diff` and 14 with it on the two-package fixture,
the untracked file included; `.cargo/mutants.toml` with `exclude_globs = ["**"]` gives 0 mutants
when the config is read and 14 with `--no-config`; a diff with no Rust file or an empty diff gives
exit 0, empty stdout and one `INFO` line; a diff whose content does not match the tree gives exit
5. The raw JSON was not kept, so the self-test uses the probed key set and one verbatim diff and
derives the rest.

Keylint (a security-lead question of the M1.3B review, acceptance criterion 2 of the generator card): whether cargo-mutants can list mutants of the nightly key-type
lint driver workspace in the analysis image is **not answered yet**: the probe run left it to the
card, and the owner lane has no Docker run, so the producer runs the command below in the group run.
No answer changes which cards use the generator: it covers root-workspace members only (the
workspace rule above; cargo-mutants matches diff paths relative to its `--dir`), so a card that
changes keylint, `tools/`, `fuzz/` or `spikes/` code keeps hand patches whatever the answer. The
command is read only (network off, the keylint workspace and the registry and git volumes mounted
read-only, writes only to the container `/tmp`, run as the caller's uid and gid, never root on a
shared volume); `image.sh` may build the keylint image, which the group run builds anyway:

```sh
tag=$(bash tools/guards/keylint/image.sh)
nightly=$(sed -n 's/^NIGHTLY=//p' tools/guards/keylint/pin.env)
docker run --rm --network none --user "$(id -u):$(id -g)" --entrypoint sh -e RUSTUP_TOOLCHAIN="$nightly" \
  -v "$PWD/tools/guards/keylint:/src:ro" \
  -v pigeon-cargo-registry:/usr/local/cargo/registry:ro -v pigeon-cargo-git:/usr/local/cargo/git:ro "$tag" -c \
  'mkdir /tmp/g6 && cp -R /src/. /tmp/g6/ && rm -rf /tmp/g6/target && cd /tmp/g6 && env -i PATH=/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin HOME=/tmp CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup RUSTUP_TOOLCHAIN="$RUSTUP_TOOLCHAIN" CARGO_NET_OFFLINE=true /opt/cargo-mutants/bin/cargo-mutants mutants --no-config --list --dir /tmp/g6'
```

The whole keylint workspace is mounted (its root `Cargo.toml` and `Cargo.lock` list the members
`support` and `driver`). Three outcomes: yes is exit 0 with mutants listed; no is a cargo-mutants
error about the workspace itself; no answer is any cargo resolve or lock error (a dependency the
read-only registry volume does not hold, a read-only file system): fetch the dependencies with the
normal keylint run and repeat. The answer goes on the board only, in a note of the card.

Supply chain. cargo-mutants' build scripts and proc macros run inside the image build (network on),
never on the host; the build-script and proc-macro allowlist of ADR 0004 and `cargo deny` cover
the workspace, not the tools of the image, so this is a residual of ADR 0004 section 10 of the
same class as nextest, deny and llvm-cov, and ADR 0004 section 10 row 4 names it with them. The
Dockerfile compares the downloaded `cargo-mutants-27.1.0.crate` with its recorded sha256 in the same
`RUN` (cargo checks the index checksum, which is another value), and the build fails on a
mismatch. At run time it sees the copy in the container `/tmp`, the cargo registry and git volumes,
the worktree at `/w` and the target volume at `/target` (`./dev` mounts both read-write; the
container script reads `/w` and writes only its copy, and the second snapshot of step 6 proves the
tree untouched), no network and no docker socket. The `cargo install` layer is the last tool layer,
so every earlier layer stays in the build cache.

Reviewer steps. Recompute the diff and compare the changed paths with the card paths. Grep the added
lines of the card's `.rs` diff for `mutants` followed by `::` and for `cfg_attr(` holding `test`:
any hit on a non-test item is a finding (`#[mutants::skip]` and its spellings hide a function from
the list; the scope-function check above catches them for the functions the note names, and this
step covers the rest of the diff).

Self-test, docker-free: `bash tools/dev/mutants-gen-selftest.sh`, also part of `just ci-selftest`. It builds
a git fixture (a card worktree whose base is in `branch.card/PS-<n>.pigeonBase`, a committed change
since the base, an uncommitted edit, an untracked file named in `.git/info/exclude`, an ignored
file, a deleted file), a fake `./dev` that runs the real container script text with a fake
cargo-mutants and a fake cargo (they log their argv and their environment and print canned output;
the real tools are not run), and a `git` shim for the cases where git must fail or say something it
never says, and that logs the environment of every call of the generator. The cases: patches named
by their sha256, applied and reverted byte for byte, accepted by the runner's own patch check
(`GM_PY_PATCH_FILES`, the patch of the untracked new file included) and the records read by its
manifest parser; the copy holds the uncommitted and untracked files and not the ignored ones; a file
hidden by `.git/info/exclude` is still in the diff; the pinned argv and environment names of
cargo-mutants and of cargo and a polluted caller environment; the networkless, cacheless `./dev`
call; the scope flags; every base refusal; the worktree and environment refusals (every `GIT_*`
variable named by a finding, and the `./dev` triple that passes); the environment of every git call
is the built one, with a caller `HOME`, `XDG_CONFIG_HOME` and the like in the way; an `info/attributes`
that drops a file or rewrites its line ends; a changed file under `tools/`, one in a nested crate of
a member, the `--hand-patched` carve-out and its refusals, and a failing `cargo metadata`; the outputs of an earlier run cleared, also by a refused run; an assume-unchanged and a
skip-worktree entry; a quoted path, a hunkless change, a missing section, a binary marker, an
untracked symlink and a failing `git diff --no-index`; malformed JSON, an unknown, a missing and a
repeated key, wrong types; every zero-mutant shape and the exit 5; the scope rule at 60 and 61
mutants, narrowing, a flag that drops a mutant, the expect list; every header rule; a patch git
refuses; a tree edited during the run and a `mutants.out`; the disk; every usage error; an empty
diff that starts no container. It then runs the cases against twenty-six planted-bug copies of the
library (a copy holds `mutants-gen-lib.sh`, `mutants-gen-snapshot.py` and `mutants-gen-plan.py`, and
one exact text of one of them is replaced): `--exclude-standard`, the `git diff --no-index` exit
ignored, the ancestry check dropped, the `--base` comparison dropped, the expect check dropped,
narrowing at 60 mutants or fewer, `--no-config` dropped, an unknown JSON key accepted, NO-MUTANTS
mapped to a pass, `env -i` dropped, the apply check dropped, the header rule dropped, the network
not disabled, the post-run tree compare dropped, any stderr accepted for zero mutants, the index tag
check dropped, the no-hunk check dropped, the git environment inherited (the Python side and the
shell side), the `GIT_*` refusal narrowed to `GIT_CONFIG_*`, the copy file-set check dropped, the copy
byte check dropped, the workspace membership check dropped, a `--hand-patched` path outside the
carve-out accepted, the nearest-manifest rule dropped, and the clearing of the earlier outputs dropped; the no-op
copy comes first and must stay green. Every plant must be caught.

Acceptance run with the real tool (a recipe for the group run, not a `ci-selftest` line; it needs the
rebuilt image). It generates mutants for a two-package fixture with the real container script and
the real `./dev` of a fixture repository in the scratch directory, then checks, for every generated
patch, that the runner's own patch check accepts it, that it applies, reverts and leaves the tree as
it was, that the records parse in the runner, and that the fixture tree is unchanged:

```sh
S=/path/to/scratch/ps998-e2e; R=$(git rev-parse --show-toplevel)   # run from the repository
export DEV_VOL_TARGET=pigeon-ps998-e2e-target   # ./dev would otherwise name the volume pigeon-target-ps1
rm -rf "$S" && mkdir -p "$S/main/pa/src" "$S/main/pb/src" "$S/main/tools" "$S/out" && cd "$S/main"
git init -q -b main && cp "$R/dev" . && cp -R "$R/tools/dev" tools/dev
printf '[workspace]\nmembers = ["pa", "pb"]\nresolver = "2"\n' >Cargo.toml
for p in pa pb; do printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$p" >"$p/Cargo.toml"; done
printf 'pub fn old(x: u32) -> u32 {\n    x + 1\n}\n' >pa/src/lib.rs
printf 'pub fn other(x: u32) -> bool {\n    x == 7\n}\n' >pb/src/lib.rs
printf 'target/\n' >.gitignore
git add -A && git -c user.name=fixture -c user.email=fixture@example.invalid commit -q -m base
n=1; card=PS-$n   # the generator wants a card id of this shape
git worktree add -q -b "card/$card" "$S/ps-1" && git config "branch.card/$card.pigeonBase" "$(git rev-parse HEAD)"
cd "$S/ps-1" && printf 'pub fn old(x: u32) -> u32 {\n    x + 1\n}\npub fn added(x: u32) -> bool {\n    x > 3 && x < 10\n}\n' >pa/src/lib.rs
git status --porcelain >"$S/before.txt"
bash tools/dev/mutants-gen.sh --card "$card" --outdir "$S/out" --path pa --pkg pa --filter 'binary(pa)'; echo "exit $?"
git status --porcelain | cmp - "$S/before.txt" && echo "tree unchanged"
for patch in "$S"/out/"$card"-gen-*.patch; do
  (. "$R/tools/dev/group-mutants-lib.sh" && gm_py "$GM_PY_PATCH_FILES" "$PWD" "$patch") || echo "the runner refuses $patch"
  git apply --check -- "$patch" && git apply -- "$patch" && git apply -R -- "$patch" || echo "git refuses $patch"
  git status --porcelain | cmp - "$S/before.txt" || echo "the tree differs after $patch"
done
{ printf 'worktree %s\noutdir %s\nvolume pigeon-ps998-e2e-target\ncrates pigeon-core\n' "$S/ps-1" "$S/out"; cat "$S/out/$card-gen.manifest-lines"; } >"$S/manifest.txt"
(. "$R/tools/dev/group-mutants-lib.sh" && gm_py "$GM_PY_MANIFEST" "$S/manifest.txt")
```

Expected: exit 0; mutants of `added` only (the unchanged `old` has none, which `--in-diff` proves);
`tree unchanged`; no `the runner refuses`, `git refuses` or `the tree differs` line; the manifest
parses. Remove `$S` and the volume afterwards (`docker volume rm pigeon-ps998-e2e-target`; the
fixture worktree entries go with `$S`).

The recipe does not run the full runner with a fake `./dev` (SL-REV-PS998, Q3): the first live run of
generated records in the next security group run is the integration proof of the runner and the
generator together.

## Card worktrees

When work on a card runs in its own git worktree, the tree sits next to the
main one at `<main>-wt/ps-NNN` (for example `../new-pigeon-swarm-wt/ps-627`),
on branch `card/PS-NNN`, cut from the branch checked out in the clean main tree
(a slice branch, or `main`). `./dev` is tracked, so every worktree has its own
copy, and that copy behaves like this:

- **Mount.** The worktree it belongs to is mounted at `/w`, exactly like the
  main tree. A source path is `/w/...` in every tree, so the compiler-cache
  keys (see "Compiler cache") of the same source match across trees.
- **Own target volume.** Unless `DEV_VOL_TARGET` is set, the default target
  volume of a card worktree is `pigeon-target-<card>` (`pigeon-target-ps627`
  for `ps-627`); the main tree keeps `pigeon-target`. Two worktrees never share
  build artifacts. The registry, git and compiler-cache volumes stay shared.
- **No cross-tree runs.** `./dev` refuses to run when the current directory is
  in another tree of the same repository (the main tree, or another card
  worktree), before any docker call: the `./dev` of the tree you are in is the
  one to use. A directory outside every tree keeps working as before. Trees are
  compared by identity, not by how a path is spelled: paths are resolved
  with `/bin/pwd -P` (the shell's own `pwd -P` keeps the spelling you typed,
  and on a case-insensitive filesystem two spellings that differ only in letter case reach the same directory), and two paths are the same
  tree when `-ef` says so. It does not matter where a worktree sits (outside
  `<main>-wt`, behind a symlinked `<main>-wt`) or how its `.git` file spells
  the gitdir (absolute, or relative as git writes it with
  `worktree.useRelativePaths=true`). Every tree around the current directory
  is checked, not only the nearest `.git`: a repository nested in a tree (a
  clone under `spikes/`, a submodule) does not hide the tree around it. The
  walk goes from the current directory up to `/`; reaching the tree of this
  `./dev` ends it with success, reaching another tree of the same repository
  (main or a card worktree) ends it with a refusal, and a nested repository
  of another project or an unclassifiable `.git` file is stepped over. A
  submodule of a card worktree whose gitdir lies under the main tree's
  `.git/worktrees/` counts as another tree of the family, so running `./dev`
  from inside such a submodule is refused (the safe side; there are none today).
  A folder the walk cannot resolve exactly ends it with a refusal, never with
  "no tree around": a name that ends in a newline (the shell's `$(...)` drops
  it and would read back another folder), or a folder that cannot be entered.
  The tree of `./dev` itself must hold that very `./dev`, and a tree whose
  parent folder cannot be read back cannot be classified; both refuse.
- **The worktrees folder.** A current directory inside `<main>-wt` (compared
  by identity, so a symlinked `<main>-wt` counts too) is accepted only inside
  the tree of this `./dev`. A slot there that cannot be classified (its `.git`
  was lost, is a symlink or cannot be read) and the `-wt` folder itself are
  refused for the `./dev` of every other tree, so a card worktree that lost
  its `.git` in a cleanup cannot run the main tree's `./dev` against the main
  tree and its volume.
- **No guessing.** A `.git` that is neither a directory nor a link to a
  worktree of a main tree (a foreign or unknown gitdir), a `.git` that is a
  symlink, and a tree inside a `-wt` folder that is not a worktree (its `.git`
  was deleted, or it holds a real `.git` directory) make `./dev` refuse to run;
  it never falls back to the main tree's `pigeon-target` volume. A tree
  without any `.git` outside a `-wt` folder keeps the plain defaults.
- **Limits.** The target volume name keeps only the letters and digits of the
  worktree folder, in lower case: `ps-001`, `ps_001` and the same name in upper
  case (one outside `<main>-wt`) all get `pigeon-target-ps001`. Only `worktree.sh create` makes
  card worktrees, always as `<main>-wt/ps-NNN`; a hand-made worktree folder is
  not supported. A folder outside every tree whose `.git` file names the main
  tree's own `.git` (not `.git/worktrees/<name>`, so hand-made metadata that
  git never writes) is not a tree of the family: the main tree's `./dev` runs
  there as from any outside folder, on the main tree at `/w`.
- **Studio links resolve in the container.** The gitignored studio files of a
  card worktree (`AGENTS.md`, `.studio`, `planning`, `kw`, `tools/kanban`,
  `tools/studio`, ...) are absolute symlinks to the main tree, which would
  dangle inside the container (only the worktree is mounted at `/w`). `./dev`
  mounts the target of each such link read-only at its host path, so the links
  resolve and a command in the container cannot write through them (a
  worktree container cannot edit `planning/tasks.yaml`, `.studio`, ...). A link
  that points anywhere but at the same path of the main tree, that does not
  exist, or that is not a plain absolute path (`..`, `:`, relative) is refused,
  so nothing else is ever mounted. `./dev @where` lists the mounts as
  `studio_mount=<path>:ro`.
- `./dev @where` prints the tree kind, the `/w` mount and the target volume.
- Git does not work inside the container of a worktree: its `.git` file points
  to a folder outside the mount. Commands that need git (`just clean-clone-ci`,
  commits) run on the host.

The worktrees are made and removed by the maintainer who integrates the work,
with `tools/studio/worktree.sh create PS-NNN`, `remove PS-NNN [--volume]
[--abandon]` and `list` (studio tooling, not part of the product tree).
`create` refuses a main tree that is not clean and one with a detached HEAD (it
reads the branch checked out there), an existing branch or folder
(compared case-insensitively, as on APFS), a symlinked `<main>-wt` and a studio
path that is tracked in that branch; it writes an absolute gitdir into the
worktree whatever `worktree.useRelativePaths` says and checks that `./dev` can
classify it. `remove` refuses a worktree with changes, one whose current
directory is inside it (by identity, so an other-case spelling does not help; a
current directory it cannot resolve is refused too), one with studio outputs
that were not integrated (content or file mode), one with ignored files that
nothing covers, or whose branch is not merged into the branch checked out in the
main tree. Git deletes ignored files together with a worktree and `git status`
does not show them, so `remove` lists them (`git status --ignored`) and lets only these go: the linked
studio paths while each is still the symlink `create` made (its target is the
same file as the path in main; an editor that saves through a rename turns the
link into a regular file that holds the edit, and that is refused), everything under the top-level `internal/` and `spikes/` (the
manifest of the copy covers it), and build output and system files named
`target`, `node_modules`, `__pycache__` or `.DS_Store`. Those four names match
at any depth (`.gitignore` ignores `target/` at any depth too), so a file
under `docs/security/target/` is lost with the worktree and never shows in
`git status`: keep deliverables out of folders with those names. Anything else
that is ignored (for example `e2e/artifacts/`, `.kw-work/`,
`docs/security/spikes/`) has to be integrated or moved first; `--abandon`
throws it away on purpose. Paths are compared whole, newlines in a name
included. `remove` assumes that no agent is active on the card while it runs:
a file written between the scan and `git worktree remove` is not seen, so end
the card's agents first.
The gitignored studio files are linked from the main tree (`AGENTS.md`,
`.studio`, `planning`, `kw`, `tools/kanban`, `tools/studio`, ...) or copied
(`internal`, `spikes`). An interrupted `create` is cleaned with `remove PS-NNN
--abandon`.

Tests: `bash tools/dev/dev-worktree-selftest.sh` (the `./dev` behaviour, with a
stub docker; the adversarial path forms A (other-case spelling), B (symlinked
`<main>-wt`), C (worktree outside `<main>-wt`), R (relative gitdir), U
(unclassifiable `.git`), N (repositories nested in a tree: a clone, a
submodule-style `.git` file), K (a tree in `<main>-wt` without a gitdir
file, or with a `.git` symlink or directory), Z (a folder the walk, the root
of `./dev` or a parent cannot read back: a name that ends in a newline, a
folder that cannot be entered) and X (a slot in `<main>-wt` that cannot be
classified, and the `-wt` folder itself) are permanent fixtures, each with
a planted-bug control, and the studio mounts are asserted on the `docker run`
line; `DEV_SELFTEST_SH=/bin/dash` runs the same checks with `./dev` under dash)
and
`bash tools/studio/worktree-selftest.sh` (the scripts in throwaway git
repositories, a mutation control per refusal, and an explicit shellcheck of
`tools/studio`, which `just shellcheck` does not scan). Neither selftest is in
`just ci-selftest` yet (a follow-up card wires them in; the `justfile` is held by another card).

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
