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
  | `pigeon-sccache` | `/sccache` (`SCCACHE_DIR`) | compiler cache shared by every worktree, see "Compiler cache" |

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
- Mounts a 6 GiB tmpfs at `/tmp-tests` (mode 1777). The crate-tier recipes `card-test`, `card-always-on` and `card-doc-readers` and the pass `ci` of `just test` run nextest
  with `TMPDIR=/tmp-tests`, because fsync on the disk was most of the test time (730 tests: 83.6 s on disk, 22.1 s on
  tmpfs), and beside other builds it took a test that opens 69 profiles over the 120 s limit. The mutant passes and the
  SDK step of the end-to-end flows use it too. Target dirs, the nested-cargo pass of `just test` and the coverage report
  stay on disk, and the CLI steps of the end-to-end flows keep profiles and node data on Docker volumes. A measurement
  run by hand uses the disk unless its command sets `TMPDIR`.
  A run of one crate can use it too: `./dev env TMPDIR=/tmp-tests cargo nextest run -p <crate>`.
- Sets `CARGO_BUILD_JOBS=8` by default (16-thread, 32 GiB host). A session that
  runs several builds at once sets a lower value in its environment; override per
  call: `CARGO_BUILD_JOBS=2 ./dev cargo build` on a host with little memory.
- Sets `CARGO_PROFILE_DEV_DEBUG` and `CARGO_PROFILE_TEST_DEBUG` to
  `line-tables-only` by default (full debuginfo made libp2p builds get
  OOM-killed in the small Docker Desktop VM that the project used earlier; the default stays on the native Linux
  host, and backtraces still show file and line).
  Override per call when you need a debugger with variables:
  `CARGO_PROFILE_DEV_DEBUG=2 ./dev cargo build`.
- Dependencies are built with `opt-level = 2` in the dev profile
  (`[profile.dev.package."*"]` in `Cargo.toml`; `argon2` and `blake2`
  stay at 3); workspace crates stay unoptimized. Trade-off: a cold build of the
  dependencies is slower, tests that run many signature checks are faster (one
  check is about six times cheaper), the tests that start a nested `cargo` get
  no faster, and stepping through a dependency in a debugger shows optimized
  code (debuginfo of dependencies is off anyway). A crate of the workspace is
  unoptimized, so it is debugged as usual.
- Slow cargo builds (cold libsignal/libp2p, cargo-deny): run them in the
  background and poll, instead of blocking a terminal or a tool call with a
  timeout: `./dev cargo build --locked > /tmp/build.log 2>&1 &`, then
  `tail /tmp/build.log`. Use a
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
| `DEV_VOL_SCCACHE` | `pigeon-sccache` | `/sccache` (compiler cache; throwaway tests only, never one per change) |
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
  `/sccache` mount, incremental builds on). Mutation and negative
  controls use it, see "Compiler cache".
- `DEV_DOCKER_ARGS="-p 8080:8080"` appends extra `docker run` arguments. For
  tasks that need Docker itself (node image, e2e), add
  `-v /var/run/docker.sock:/var/run/docker.sock`; this is not on by default.

- `DEV_SCRATCH=<host dir> ./dev ...` mounts that directory **read-only** at
  `/scratch` in the container, so probe files can be handed to the
  toolchain without base64-ing them into `sh -c` and without writing into the
  repo. It is never mounted read-write (there is no option for it), and needs
  no image rebuild. `./dev` exits non-zero with a `dev: DEV_SCRATCH ...` error
  when the value is empty, missing, not a directory, inside the repo (symlinks
  are resolved), or contains `:` or `,`. Unset, nothing changes.
  Example: `DEV_SCRATCH=$PWD/../probes ./dev sh /scratch/probe.sh`. Output goes
  to `/target` or `/tmp`, not `/scratch`. Self-test:
  `bash tools/dev/scratch-mount-selftest.sh` (docker-free; add
  `SCRATCH_SELFTEST_DOCKER=1` for one real run proving write is refused).

- **Free-disk guard.** The Docker daemon of the native Linux host keeps its volumes, images and build cache on one
  filesystem of the host (`/var/lib/docker`), shared by the
  target volumes, the cargo volumes, images and the build cache, and with every other user of the daemon
  (the earlier Docker Desktop VM had one disk of about 80 GiB). When it fills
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
  volumes (`docker volume ls -q --filter name=pigeon-target`), remove only the volumes of your own
  finished work (`docker volume rm pigeon-target-<name>`). Never use
  `./dev @clean --all` or `docker system prune` on the shared daemon.
  `DEV_MIN_FREE_GB=<n>` changes the threshold for one run; `0` switches the
  check off. A value that is not a whole number, or `df` output that cannot be
  parsed, or a Docker that cannot run the probe, also stops the command with a
  message (a broken check never passes silently). Code: `tools/dev/disk-guard.sh`.
  Self-test with a planted-bug control (fake `df` output, docker-free):
  `bash tools/dev/disk-guard-selftest.sh` (it also runs the self-test of
  `tools/dev/warm-target.sh`, see "Warm volume").

## Warm volume

`pigeon-target` is the warm build volume that every worktree volume clones. Cargo never
removes the artifacts of an older build, so the volume only grows: a
measurement (2026-11-08) found 17.9 GB, of which 5.9 GB (30 percent) were not produced by a build of
the current tree (stale `debug/deps` test binaries and dependency copies, an
older `tests/trybuild`, the `wasm32` folder that only `just wasm` writes). The
same tree built on an empty volume is 12.7 to 13.1 GB after the crate tier of
`pigeon-sdk` and `pigeon-node`, and the crate tier is as fast on it (sdk 735 s
against 747 s, node 314 s against 311 s). A clone of the clean volume is 13 GB
at peak, so two code builds run at once beside it and the 10 GiB guard;
mutation clones run one at a time.

The rebuild ends with a sweep of the new volume (step 3b below). A clone can
hold workspace output that cargo takes for fresh: every worktree is mounted at `/w`
and cargo decides that a unit is fresh from file times alone, so output built from
the main tree can be newer than the sources of the linked worktree, and a green crate
tier would then judge code of another tree. The review run deletes the workspace
output first (`cargo clean -p` and a fingerprint sweep), and the maintainer does
the same on every gate run before its crate tier (`just ci-crate-clean-only
/target`, "Group-run mutants"). Measured on 2026-11-11 before the sweep:
13.28 GB, of which about 4.1 GB were workspace units (3.06 GB in `debug/deps`,
0.13 GB `build`, 0.02 GB `release`), orphan test executables (0.53 GB), and
workspace output of `tests/trybuild` (0.22 GB). Size
after one real rebuild, `du` of `pigeon-target` (not a sum of parts; the sweep
removes only the fingerprints under `tests/trybuild`, and
`cargo clean -p` reaches only the main dev profile folder, so what is freed
there is whatever the `du` shows): 9.7 GB, measured on 2026-11-11 by `--status`
after the rebuild (`du -sk` 9.00 GiB), against 12.9 GB for the unswept volume in the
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
sum of every Finished line with sccache), and `WARM_TARGET_DUE_GB` (19) stays
above the regrown size: 17.5 GB (14.4 GB by `--status` after that run, `du -sk` 13.41
GiB, plus the 3.1 GB of the guards lane that the rebuild builds beside the card tier). `WARM_TARGET_BUILD_GB` (19) stays as well: it reserves the peak of the
build before step 3b, about 16.4 GB (13.3 GB for the card tier, 3.1 GB for the guards lane).

Options measured and not applied in the same measurement: `debug = "line-tables-only"` in
`[profile.dev]` (`./dev` already passes it, 0 bytes), a clone
without `tests/` and `release` (the first tier run rebuilds them:
same size, sdk +33 percent), `CARGO_INCREMENTAL=0` (already set with sccache,
every `incremental` folder is 4 KB) and `debug = false` (loses file and line in
backtraces).

```sh
bash tools/dev/warm-target.sh --status       # size of pigeon-target, rebuild due above 19 GB
bash tools/dev/warm-target.sh --plan         # the steps, runs nothing
bash tools/dev/warm-target.sh                # the rebuild (30 to 45 min, run it in the background)
bash tools/dev/warm-target.sh --swap-only    # step 4 again from a pigeon-target-next whose build finished
```

The rebuild is a maintainer step, taken at each stage gate and whenever
`--status` says `rebuild due`, from the tree that new branches start from. The script:

1. refuses while a `pigeon-*` container runs: one named `pigeon-*` or one that
   mounts a volume named `pigeon-*` (every `./dev` container does); containers
   of other projects are not looked at, and an unreadable container list
   refuses too;
2. refuses when the free Docker disk is below `WARM_TARGET_BUILD_GB` (default
   19) plus the `DEV_MIN_FREE_GB` guard; it never lowers that guard;
3. builds `./dev just ci-crate pigeon-sdk pigeon-node` into the new, empty
   volume `pigeon-target-next` (sccache makes the dependencies cheap), then the
   guards lane in the same volume: `CARGO_TARGET_DIR=/target/guards-lane just guards`;
   a failed build removes `pigeon-target-next` and leaves
   `pigeon-target` as it was;
3b. sweeps `pigeon-target-next` in one `./dev` container: `just ci-crate-clean-only`
   on `/target` and on `/target/guards-lane` (`cargo metadata --locked`), the review sweep of the justfile, reused and not
   copied (`cargo clean -p` of every package whose source is null,
   the fingerprint sweep over `debug`, `release` and `tests/trybuild`,
   and its post-check), then the orphan predicate and its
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
refuses a volume without it (message: the build did not finish, run it again without
`--swap-only`).

The orphan predicate is a postcondition of the rebuild script, like the
fingerprint post-check, and not a guard. It removes only a regular, executable file of `debug/deps` of the target
directory, never through a link, whose name is letters, digits and underscores
followed by `-` and 16 lowercase hex digits, when no `debug/.fingerprint/*-<those digits>` folder
exists (a hash that is live only under `tests/trybuild` does not count), and
the matching `<name>-<hash>.d` beside it. `.so`, `.rlib` and `.rmeta` files,
files with a dot and files of other folders are never removed. It refuses and
removes nothing when `debug`, `deps` or `.fingerprint` is a link or missing, or
when no fingerprint exists at all (an empty set would make every executable an
orphan).

Only `pigeon-target`, `pigeon-target-next` and the container
`pigeon-warm-target-swap` are created or removed. A volume cloned before
the rebuild keeps its own content; it is not touched. Self-test, run through `./dev` (it needs `just` and `python3`),
with planted-bug controls (a busy check, a room check or a completion-marker
check that never refuses, a build that does not fail the run, a sweep failure
that does not stop the run before the marker, a workspace fingerprint left under
`debug` or `tests/trybuild`, an orphan left behind, a live
executable or a proc-macro `.so` deleted; the sweep runs for real on a fixture
target folder with a fake `cargo`):
`./dev bash tools/dev/warm-target-selftest.sh`.

## CI recipes

`./dev just ci` runs every stage, prints a FAIL line for each red stage, and exits 1 when any stage was red. Each stage
starts under `env -i` with a literal list of names (see "The stage runner" below). Run a
stage alone while iterating:

| Recipe | Checks |
| --- | --- |
| `./dev just guards` | The gate: architecture rules of spec section 2.2 (crate graph, ADR 0004) as the two families below, always both, in this order, with no selector, variable or environment read on the path: `guards-self-tests` (the guard tool's own fmt, clippy and tests) and `guards-scan` (the guard tool over the real workspace, which it reads as the tracked files of `git ls-files`: an untracked file is not scanned by a local `just guards`, and the gate tree is a checkout, so a file counts once it is tracked; then the file-size counter `tools/refactor/loc.py --limit 400 crates apps`, which prints a `WARNING` line for a non-test Rust file over 400 lines and never fails). `just ci` keeps it as its `guards` stage |
| `./dev just guards-card` | The same two families on the crate tier (stage `guards` of `ci-crate` and `ci-crate-group`; no parameters): the selector's own self-test first, then `guards-scan` always and `guards-self-tests` only when the changed files can turn it red ("Guard families on the crate tier" below). The gate is `guards`, never this |
| `./dev just clippy` | `-D warnings`, eleven plain rows, each reading code the others cannot reach: the workspace with `--all-targets`; `pigeon-platform` and its leaves `pigeon-fsio` and `pigeon-secret-bus` on `wasm32-unknown-unknown`; `pigeon-node` and `pigeon-cli` each alone (no dev targets, so no dev-dependency feature is switched on), in the dev and in the `--release` profile; `pigeon-platform` with `pigeon-fsio` and `pigeon-secret-bus` on `x86_64-pc-windows-msvc` and `aarch64-apple-darwin` (`--all-targets --no-deps`); `pigeon-win32` on `x86_64-pc-windows-msvc` with `--all-targets`. It depends on `lint-oracle`, which runs first: no row starts when the oracle is red |
| `./dev just lint-oracle` | The compiler oracle of the clippy rows (`tools/dev/lint-oracle.sh`): three planted crates per (target, profile, all-targets) tuple of the rows and the `stable` crate once, run with real cargo in the environment it inherited. `just clippy` and `just guards-self-tests` run it first |
| `./dev just deny` | `cargo deny`: licences compatible with AGPL-3.0-only, RustSec advisories, the closed package list (`[bans] allow`: every package of the build graph pinned `=x.y.z`, members by name), sources (`deny.toml`). A second run checks the advisories of the releases behind the patched copies in `vendor/`, which the first run cannot match; `vendor/released.json` names them, and the recipe is red when it differs from the copies (ADR 0004 section 6, item 7). A third run covers `tools/guards` |
| `just census` | The macro-export and generator census (host only, `tools/guards/key-bans/census.sh`, `tools/refactor` image): the `[bans] allow` rows equal the packages of `cargo metadata --all-features`, the exporters of a macro equal the rows that carry a `reason`, the generator types equal the type rows of `crates/crypto/clippy.toml`, all both ways, and every macro that a member can invoke is defined in a package with a `reviewed:` row ("Macros a member can invoke"); `selftest` runs the planted controls, `due <base>` says whether a trigger file differs from base (the macro rows of `deny.toml`) |
| `just deny offline` | The same three `cargo deny` runs with `--offline`, over the advisory database that the host fetched before (the form `just group-run` uses, which has no network; "Group run: `just group-run`"); any other argument is refused |
| `./dev just group-run <name>...` | The maintainer's gate run over a set of changes, one fixed call line with a network-less container ("Group run: `just group-run`"): tree hash, preflight, sweep, gates, then the generated mutants of each change, one run directory with a log per stage and the seconds per stage |
| `./dev just product` | The product binaries (`pigeon-node`, `pigeon-cli`) are built without tests, benches, examples or `--all-features`, so the `test-support` features of the members (switched on by dev-dependencies) cannot be unified into them. `tools/dev/product-artifact-check.sh` has seven subcommands (the seventh, `notices`, is the third-party notices check, see "Third-party notices"). `build` runs `cargo build --locked` through `clippy-driver` ("Product builds through clippy-driver") with the JSON message format and fails when a workspace artifact was built with `test-support`, when `pigeon-crypto` or `pigeon-platform` was not built at all (an empty log never passes), when a `compiler-artifact` line lacks `package_id` or a parsable `features` array, or when a built library or binary contains the mangled name (`<length><name>`) of a `test-support` item (`PAC_MARKERS`). `scan` refuses a `cargo` line that builds (`b`, `build`, `install`, `rustc`, `r`, `run`, after any `+toolchain` or `-option`) with `--tests`, `--test`, `--all-targets`, `--all-features`, `--benches`, `--examples` or the feature. `wiring` checks that the `product` recipe body runs the checker `build`, `scan` and `sync`, each alone on its line with plain arguments (no `\|\|`, `;`, `&`, `$`) and with no other line in the body, and that each product Dockerfile is a closed list: only the instructions in `PAC_DOCKERFILE_INSTRUCTIONS`, no exec-form `RUN`, no `cargo` word in a `RUN`, and every `RUN` has a shape in `PAC_DOCKERFILE_RUN_PATTERNS` or `PAC_DOCKERFILE_RUN_EXACT` (the build `RUN` is `bash tools/dev/product-artifact-check.sh build --release -p <package> && install ...` and nothing else; a new `RUN` needs its shape added there in a reviewed change). Comments never count. `sync` lists the items gated by `feature = "test-support"` in the source folders of `PAC_SYNC_DIRS` (`crates/crypto`, `crates/crypto-base`, `crates/fsio`, `crates/platform`, `crates/sdk`, `crates/secret-bus`, `crates/sqlcipher` and `crates/store`), fails when another crate defines the feature, and fails when one is neither in `PAC_MARKERS` nor in the reviewed exclusion list (`PAC_SYNC_EXCLUDED`, with a reason each): add the name of every new `test-support` item to one of them. Negative control: `bash tools/dev/product-artifact-check.sh build --all-targets -p pigeon-node` must exit 1 naming the feature. The checker's own tests with planted bugs (every marker, malformed logs, scan and wiring escapes, sync) run first (docker-free: `bash tools/dev/product-artifact-check-selftest.sh`) After that, every workspace member is checked ALONE with `bash tools/dev/product-member-check.sh`: one `cargo check -p <member> --locked --lib --bins` per member (`--lib` or `--bins` only when the member has that target; a member with neither is skipped with a reason), no dev targets and no feature switch. Cargo unifies features per invocation, so `cargo check -p a -p b` or a workspace clippy would compile a name gated behind a feature that only `b`, or a dev-dependency of `b`, enables into `a`; a product crate calling a test-support-only constructor would stay green. The member check reports every failing member and fails when no member was checked; its own tests (stub cargo, docker-free: `bash tools/dev/product-member-check-selftest.sh`) are a step of `just ci-selftest` (they read only the justfile), and `wiring` requires the `product-member-check.sh` line in the `product` recipe. `wiring` also requires the line `notices check` once, alone, and no other `notices` line in the body. Negative control: a call of `TemporaryIdentity::generate_with_registration_id` planted in `crates/node/src` fails this stage (E0599 for `pigeon-node`) while `cargo clippy --workspace --all-targets` passes. |
| `./dev just notices` | Rewrites `notices/pigeon-node.txt`, `notices/pigeon-cli.txt` and `notices/pigeon-client.txt` with cargo-about, offline and locked ("Third-party notices"). Run it after every change of `Cargo.lock` or of the dependencies or features of a product, and commit the files. |
| `./dev just notices-check` | The same generation into a temporary folder: exit 1, naming the file, when a notices file is stale or missing, when a required text is missing, or when `about.toml` `accepted` differs from `deny.toml`. It is the line `notices check` of the `product` recipe, and a stage of its own in the card tier of a change that reaches the client but no crate of `product`, so `just ci` and the gate run hold it; its negative controls are in `tools/dev/product-artifact-check-selftest.sh` (`just ci-selftest`). |
| `./dev just test` | `just node-prebuild` (the node the node-spawn tests run, below), `just test-split-check`, then `cargo nextest run --workspace` twice: `-E 'not group(nested-cargo)'` (`ci`) and `-E 'group(nested-cargo)'` (`ui`), see "Prebuilt node and the two passes". Capped by `.config/nextest.toml`: `test-threads = 8`, at most 6 real-Argon2id tests (`argon2-heavy`), 1 nested-cargo test (`nested-cargo`) and 2 `pigeon-cli` `notices` tests (`cli-kdf`) at a time; the gate run uses the thread count of `tools/dev/nextest-threads.conf` (16, 1 for the daemon scopes) (see "Test memory: nextest threads and groups"). `tools/dev/nextest-groups-check.py` runs first and fails when a nested-cargo test is not in its group; its own tests with planted heavy tests run in `just ci-selftest` (docker-free: `bash tools/dev/nextest-groups-selftest.sh`) |
| `./dev just shellcheck` | Shell lint: the pinned `shellcheck` over `dev` and every shell script that git lists under `e2e/` and `tools/` (`just shellcheck-scan`, see "Shell lint" below); the stage's own tests, with planted bad scripts, run first |
| `./dev just reuse` | REUSE 3.3 compliance of the repository (`tools/guards/reuse-lint.sh`: scope list, negative controls; `e2e/artifacts` and `e2e/.cache` are left out) |
| `./dev just wasm` | Crypto on the web target (spec §2.2.2 gate G1): `cargo test --target wasm32-unknown-unknown -p pigeon-crypto` on Node 22 or later and in headless Chromium, with real libsignal cryptography. Runs in a derived image that `./dev` selects by itself (see "The wasm stage" below); the checks' own tests are a step of `just ci-selftest` |
| `./dev just flows` | Flow registry `e2e/flows.yaml` against `e2e/flows/` and the flow table of `e2e/README.md` (`tools/flows/check_flows.py`), no generated output in the tree, Markdown and HTML links resolve (`tools/flows/links_gate.py`: `lychee` offline with `tools/flows/lychee.toml`, so local targets exist and `#fragments` match a heading slug or an `id`, in Markdown and in `design/landing/*.html`; external links are allowed, never fetched; the wrapper adds the rules lychee passes silently: an undefined `[text][label]` or an unused `[label]: target`, an empty or absent scope entry, a file that is not UTF-8 or has glob characters in its path, a `<base>` element, a target outside the repository, an exit code of lychee that disagrees with its report, a `.lycheeignore` in the root, an HTML link that lychee skips silently: in `script`, `noscript`, `pre` or `code`, with `rel=nofollow`, a `prefix` attribute or a disabled stylesheet), no Spanish or unknown file types in README, CONTRIBUTING, SECURITY, docs, `design/`, `e2e/flows.yaml` and `e2e/README.md` (`.figcraft` and images are binary), no task ids, internal role names, approval wording or private paths in any tracked text file (`check_card_ids.py`, a closed list of excepted files, each limited to the kinds of match its mechanism needs); the checkers' unit tests run first |
| `bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<name>` | Host only (needs Docker and the caller's `./dev` image; it starts containers, so it cannot run inside `./dev`): the Secret Service adapter against a bus in another pid namespace. A step of every stage end and every gate, and of the crate tier of a change that touches `zbus`, `rustix`, `nix` or the bus adapter ("The cross-namespace test" and "Host steps at a stage end and the gate" below). Not part of `just ci` |
| `just public-api <package>` | Host only (needs Docker). Prints the public API of one crate, one item per line, sorted, for a before/after diff of a refactor: `just public-api pigeon-crypto > before.txt`, refactor, `just public-api pigeon-crypto > after.txt`, `diff before.txt after.txt` (empty = same API). Uses `cargo-public-api` 0.52.0 and `nightly-2026-10-01` (rustdoc JSON is nightly-only), both pinned in `tools/refactor/Dockerfile`, a derived image built on first use on top of the `./dev` image (main image untouched; first build takes several minutes). The nightly is the `minimal` profile with one cross-target rust-std, `wasm32-unknown-unknown`, for the wasm32 rows of `just public-api-keys` (no `rust-docs-json` component), and `cargo-public-api` builds in its own folder that the same layer removes, so `/target` of the image stays empty. Build output goes to its own volume `pigeon-target-refactor`. Without `just`: `bash tools/refactor/public-api.sh <package>`. `PUBLIC_API_ARGS` overrides the default `--omit blanket-impls,auto-trait-impls` |
| `just public-api-keys` | Host only, same image (`tools/refactor/public-api.sh --keys rows`): no public item of `pigeon-keys` names a libsignal item (ADR 0004 section 3). The `cargo public-api` listing with default and with all features equals `crates/keys/tests/public-api/{default,all-features}.txt`; the wasm32 API equals the host one (`cargo public-api diff --deny all` of the two rustdoc JSON files; wasm32 builds `pigeon-keys` with `pigeon-crypto`); and `cargo +nightly check -Zpublic-dependency` with `exported_private_dependencies` forced to warn, on host and wasm32, default and all features, dev and `--release`, reports on `pigeon-keys` exactly the lines of `exported-private.txt`. About 46 s warm, 260 s on an empty target volume. `--keys due <base>` exits 0 when a path under `crates/keys/`, `crates/crypto-base/` or `tools/refactor/`, `Cargo.lock`, the root `Cargo.toml`, `crates/crypto/Cargo.toml`, `rust-toolchain.toml` or `.forgejo/scripts/ci-job.sh` differs from base. With the `[[bans.deny]]` rows of `deny.toml` (`just deny`), which allow an edge to a libsignal package only to `pigeon-keys`, and the compile-fail cases of `crates/crypto/tests/ui/boundary/`, this is the whole key-type boundary: no lint or source scan judges key types, because no crate but `pigeon-keys` can name a libsignal path, and nothing it exports names one. |
| `just public-api-keys-plants` | Host only, same image (`--keys plants`): each planted copy of `crates/keys/tests/public-api/plants/` (a re-export, an item position or a trait implementation that would expose a libsignal item, host rows) builds, and `judge_row`, the same judgement as the real rows, reports the message its `// expect:` line names as a line off `exported-private.txt`. The stale-line control: `judge_union` refuses the list with one planted line that no row reports and accepts the list itself. `cargo public-api diff --deny all` of two different APIs fails. About 40 s warm |
| `just loc [--limit N] [dir ...]` | Non-test code lines per Rust file under `crates/` and `apps/`, largest first; files over 400 code lines print a `WARNING` line and never fail. A file over 400 is a review prompt to check for several responsibilities; a split needs a named responsibility, never the number alone. Blank lines, comment and doc lines (`//`, `///`, `//!`, block comments) and test code (`#[cfg(test)]` items, files they declare, `tests/` and `benches/` directories) are not counted. A parse problem or an empty scan is an error, never a zero. Tests run in `just flows` (`tools/refactor/test_loc.py`). `guards-scan` runs it as its last line with `--limit 400`, as a warning (no Rust wrapper) |

## Product builds through clippy-driver

The shipped `pigeon-node`, `pigeon-cli` and `pigeon-client` are the linted program: every release build of them compiles
each workspace unit through `clippy-driver`, so a `cfg(not(clippy))` split (a dependency macro that emits
different code when clippy runs) cannot ship.

- **One place.** `bash tools/dev/product-artifact-check.sh build` is the only product build (`wrap` is its
  form for tests). Both set `RUSTC_WORKSPACE_WRAPPER=clippy-driver` and `CLIPPY_ARGS=-Dwarnings` (no space: with `-D warnings` clippy
  reads an unknown lint and exits 0). The build line of each caller is fixed: the wiring check holds the
  closed `RUN` shapes of the Dockerfiles and the `product` recipe, and the images take `RUSTFLAGS` from their own `ENV`. An
  environment can still weaken the build (`RUSTFLAGS=--cap-lints=warn`, or a `RUSTC_WRAPPER` such as sccache that wraps
  `clippy-driver`): `just group-run` refuses a compiler wrapper, and an edit of these files is held by review. Its callers
  are the builder stages of `Dockerfile` (node image) and `e2e/cli/Dockerfile` (CLI image), which install the
  components that `rust-toolchain.toml` names for its pinned channel (`rustup toolchain install --no-self-update`:
  no component fetch of their own), and the `product` recipe of the `justfile`. The release build of `pigeon-client`
  is made on a Mac and calls `build` the same way ("macOS app"). The e2e host step builds the images from
  those two Dockerfiles. The release clippy rows of `just clippy` stay as they are.
- **Guard.** Each `main.rs` carries `#[cfg(all(not(clippy), not(debug_assertions)))] compile_error!(..)`, whose text
  names `tools/dev/product-artifact-check.sh`: a plain `cargo build --release -p pigeon-node` (or `-p pigeon-cli`,
  `-p pigeon-client`) fails, and debug and test builds need no wrapper.
  A Dockerfile build line is `checker build ... && install ...`, so a failed build installs nothing and leaves
  no older binary to ship. A release test or measurement build of a binary crate meets the same guard and goes
  through `bash tools/dev/product-artifact-check.sh wrap <command...>` (the one wrapped form: the wrapper and
  `-Dwarnings` of `build`, no log check): `./dev bash tools/dev/product-artifact-check.sh wrap cargo nextest run --release -p pigeon-node`.
  The two ADR 0021 section 2.14 measurements (`write_cost`, `memory_rss`) and `cli_binary()` of
  `crates/libp2p-client/tests/f06_link_device.rs` (which builds `pigeon-cli` in a release test profile) use it.
- **Controls.** `tools/dev/product-artifact-check-selftest.sh` builds fixture crates with real cargo (the guard text
  is the one of `apps/client/src/main.rs`, which `node` and `cli` equal): a plain release build or release test
  build of a guarded binary is red, `wrap` makes the test build green, a warn-level clippy lint is red only with `CLIPPY_ARGS=-Dwarnings`, a
  banned call under `cfg(not(debug_assertions))` is red in the release build, and code that a dependency macro
  gates on `cfg(not(clippy))` is in a plain build (`nm`) and not in the build through the checker.
- **Cost.** About 0 s over a plain release build (workspace units 27.8 s through the wrapper, 28.7 s plain).
- **Limits.** Registry dependencies and the vendored `yamux` are compiled by plain `rustc`: their macros are
  covered by the member macro rule and their code by the exact-pinned `[bans]` allow list of `deny.toml`.
  `cfg(test)` code is linted by the normal clippy rows, not by the wrapped build.

## Macros a member can invoke

A macro of a dependency can wrap caller tokens in `cfg(not(clippy))` or relabel their spans, so clippy lints
another program than the product or skips a banned call built from the caller's tokens. A member can invoke
only the macros that resolve through its direct dependencies, so the census (`just census`, `reach` in
`tools/guards/key-bans/census.sh`, rule and inputs in `tools/guards/key-bans/reach.py`) reads that
set from standard-tool output; the source text is read for one question only (see "Limits"):

- **Rule.** For each direct dependency of each workspace member, every macro reachable at one of its public
  paths (its own `#[macro_export]` macros, and the derive, attribute and function-like proc macros it defines
  or re-exports, a glob re-export included) is defined in a package whose row in the `[bans] allow` list of
  `deny.toml` carries `reviewed:` text. A row with `listed-only:` text, no row, a row with another reason, and
  reviewed text on an identifier joiner or a toolchain discriminator (`paste`, `pastey`, `rustversion`, which
  no review clears) are red before anyone invokes a macro: a `listed-only:` row names what a package exports,
  and a macro that a member can reach has to be read. The defining package is looked up in the whole resolved graph, not only among the direct
  dependencies, and a re-exported crate or module is followed to its own JSON. The macros that an invocation
  expands to are covered by the reviewed text of the row, which states what they expand to; a version change
  is an edit of the exact pin of the row.
- **Inputs.** `cargo metadata --locked --filter-platform <target>` of the workspace, and one rustdoc JSON per
  package version, from `cargo +nightly rustdoc -p <name>@<version> --lib -- -Zunstable-options
  --output-format json --document-hidden-items` (hidden `#[macro_export]` macros can be invoked, so the
  flag is mandatory). Every version goes through a throwaway probe package in a scratch folder (exact `=version`
  pins, the features that the metadata resolved, offline, no `--locked`), so a dependency that only a
  `dev-dependencies`, `build-dependencies` or target-specific table names is read like the others. The `[patch]`
  tables of the root manifest are copied into the probe (paths made absolute), so a patched package resolves to
  the source that the build uses. The packages that a JSON re-exports are read in further rounds, each one
  named in the log. Every JSON names its crate and version and is refused when it is another one (the output
  folder of a target volume is shared by every run on it; runs on one volume also take a lock).
- **Targets.** The JSON set runs for the host (every member) and for `wasm32-unknown-unknown` (the members
  that the justfile rows and `wasm-test.sh` build for it, read from their `-p` flags: `pigeon-crypto`,
  `pigeon-fsio` and `pigeon-platform`), the targets the gate builds members for; the log names each as `census: reach: target ...`. The wasm32 `rust-std` is a
  layer of `tools/refactor/Dockerfile`. The rule is exact for the features that `cargo metadata` resolves
  for the whole workspace, which can only be wider than the features of one target. A windows or macOS release
  row adds its target and its members to `run_graphs`, and a member built for a new target is added to the
  list of its target there; nothing is built for them before that row, so nothing ships unchecked.
- **Limits.** Only the product workspace is judged (the guard graph is tooling that no product
  links). A package with no library target, a re-export of a crate that is in no package of the graph, a
  `cargo rustdoc` that fails and a JSON of another crate are red, never skipped. A re-export that rustdoc
  cannot resolve is followed to the dependency that its path names; a path that names no dependency is a
  local item. rustdoc builds with `cfg(doc)`, so a macro behind `cfg(not(doc))` is absent from its JSON: a
  reached package whose source has `macro_export` (the exporter test of the macros mode, one function in
  `reach.py`) or that is a proc-macro package counts as defining. A re-export behind `cfg(not(doc))` is
  absent from the JSON in the same way and is not followed; no registry source of the resolved graph has
  one. A macro that a reviewed macro invokes
  inside its expansion is judged only by the text of the row.
- **Cost.** About 70 s with a warm target volume and about 160 s with an empty one (a run of `just census run`, host and
  wasm32 together); the target volume (nightly artifacts of the
  documented packages) holds about 2.9 GB. A manual `just census` uses `pigeon-target-census`; a run of the gate uses
  `pigeon-target-<run>-census` (the run's own volume prefix) and a milestone gate
  `pigeon-target-<milestone>-gate-census`, so one tree never reads the build output of another; they are removed
  with the run's other volumes. The census rule runs on the census triggers only (`census.sh due`), never on
  a card tier. The public-API rows of the key adapter (`just public-api-keys`) follow the same volume rule with
  `pigeon-target-<run>-public-api-keys` and `pigeon-target-<milestone>-gate-public-api-keys`, never the shared
  `pigeon-target-refactor`.
- **Controls.** `just census selftest` runs the planted workspace of `tools/guards/fixtures/census/reach` (two
  members, their dependencies under `deps/`): a dependency that exports a `macro_rules!` and has no row or a
  listed-only row, one that re-exports a derive with no row or a listed-only row, an identifier joiner and a
  toolchain discriminator with a listed-only or reviewed row, a hidden `#[macro_export]` macro, a macro that
  only a `#[doc(hidden)]` module re-exports (red only with the hidden items), a `#[doc(inline)]` and a
  `pub extern crate` re-export, a `cfg(not(doc))` macro, a glob re-export of a proc-macro package, a macro that
  a build script writes into `OUT_DIR`, a dependency that only a dev-dependency names, a wasm32-only dependency
  (red only for that target), a dependency that fails under rustdoc, a JSON file of another package, a path
  package whose row pins a registry version, a macro defined by another workspace member, and a member that a
  target does not name (not judged for it) are planted, and the same workspace with reviewed rows is green. A member
  that defines no macro may be a dependency of another member; one that defines a macro may not, because no
  row can review it.

## Testing

No test uses fake crypto. The network or the disk may be simulated, but never encryption or signatures.

- **Unit and property tests.** `./dev cargo nextest run -p <crate>` runs one crate and `./dev just test` the whole
  workspace ("Prebuilt node and the two passes"). `proptest` drives the state machines and the encodings that must
  have one valid form, for example the merge and order of device lists (`crates/crypto`) and the rotation mark
  (`crates/store`).
- **Fuzzing.** Everything that comes from the network, and the profile files read before the database opens, has a
  `cargo-fuzz` target in `fuzz/`. `./dev just fuzz-check` checks the harness; `just fuzz-run <seconds> <target>`
  fuzzes on the host. See "The fuzz stages" and [`docs/security/fuzzing.md`](security/fuzzing.md).
- **End to end.** `e2e/harness/run.sh` runs real nodes and CLIs in Docker; see [`e2e/README.md`](../e2e/README.md).

## Coverage report: `cargo llvm-cov nextest`

Every stage gate carries a line-coverage report of the product code. It is a report, not a
threshold, and it has no recipe: it is the standard `cargo llvm-cov` run inside `./dev`, on a
throwaway volume, once on the gate
tree. No e2e run and no other build may run beside it.

```sh
DEV_VOL_TARGET=pigeon-<name>-cov DEV_MIN_FREE_GB=60 DEV_SCCACHE=0 ./dev bash -c '
set -uo pipefail
python3 -I tools/dev/nextest-groups-check.py || exit 1
cargo llvm-cov clean --workspace || exit 1
eval "$(cargo llvm-cov show-env --sh)"
just node-prebuild || exit 1
export PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node"
status=0
cargo nextest run --workspace --locked --no-fail-fast --no-tests=pass -E "not group(nested-cargo)" || status=$?
cargo nextest run --workspace --locked --no-fail-fast --no-tests=pass -E "group(nested-cargo)" || status=$?
exit $status' > ../scratch/<name>-cov-run.log 2>&1
```

The two reports come from the profile data that run left in the volume (13 s each; the
volume stays until both are written, then `docker volume rm pigeon-<name>-cov`). The
per-function list is the `functions` array of the JSON: a function no test executes has
`count` 0 for every instance (a generic has one entry per instantiation, summed by file and
first line):

```sh
for kind in lcov json; do
  DEV_VOL_TARGET=pigeon-<name>-cov DEV_MIN_FREE_GB=60 DEV_SCCACHE=0 ./dev bash -c \
    'eval "$(cargo llvm-cov show-env --sh)"; cargo llvm-cov report --'$kind > ../scratch/<name>-cov.$kind
done
```

Why each part:

- `eval "$(cargo llvm-cov show-env --sh)"` sets the instrumentation of the workspace crates
  (`RUSTC_WRAPPER`, `LLVM_PROFILE_FILE`, `CARGO_LLVM_COV_TARGET_DIR=/target`) for every command
  after it, so the node that `just node-prebuild` builds is instrumented too; dependencies are
  not. The nextest steps are the two passes of `just test` (`ci_filter` and `ui_filter` of the
  `justfile`) with `--no-fail-fast`, so the groups of `.config/nextest.toml` (`argon2-heavy`,
  `nested-cargo`) apply as in `just test`; `cargo llvm-cov nextest` would run both in one pass,
  but the node must be built before it, under the same environment.
- `PIGEON_NODE_BIN` is exported by the `justfile`, not by `./dev`: a plain `cargo nextest` has
  to set it, or the 66 `pigeon-cli` tests that start the prebuilt node fail with
  `PIGEON_NODE_BIN is not set`.
- `DEV_SCCACHE=0` as in the gate run (no compiler wrapper in front of the llvm-cov wrapper).
- A node child that the harness kills (`Drop` of `NodeProcess` kills it) and a process that ends in
  `std::process::abort()` write no profile: a function reached only there shows as unexecuted.
  A `const fn` that only a `const` item evaluates shows as unexecuted too. The gate report names
  each such row with its reason.

Measured on 2026-11-21, 16 threads and 32 GiB, load about 8 from other work, volume
`pigeon-<name>-cov`: build 4 min 5 s cold (node 2 min 8 s, test targets 1 min 57 s); the whole
run on the built volume 18 min 2 s (`ci` pass 8446 tests in 667 s, `nested-cargo` pass 46 tests
in 374 s, 2 slow); 23 GB in the volume after the run; 8492 tests, all passed.

## Residual outside the repository

The guards and the gate scripts hold against a careless contributor (the T1 class of ADR 0029): a shape that such a contributor can produce is an escape, it fails the gate and is closed in code, and so is a fact that the diff cannot show (dependency or macro output, feature unification, the compiled set, shipped artifacts). They cannot hold what runs before or beneath them, or a deliberate writer to the repository, and they are not read as a proof about these. A check-gaming edit of a gate file is held by the `GATE-CHANGE` verdict, the approval of the security reviewer or the technical lead and the diff-tree hash of ADR 0029, row 8; a check-gaming shape in product source is held only where a compiler-level holder sees it, and every other such shape (the module-tree reference shapes that the tracked-file walk does not follow) is row 6 of that ADR. Three things sit outside the repository, and a change in one of them changes what every row runs: the host shell that starts the wrapper (`./dev` forwards into the container the names of its own list, and it appends `DEV_DOCKER_ARGS` raw to `docker run`, so `-e RUSTFLAGS=...` set there reaches the container; a shell function or alias on the host that replaces the wrapper or `docker` itself runs before any file of the repository), the Docker daemon (its configuration, a registry mirror, an image tag that is rebuilt under the same name), and the base images that the Dockerfiles pin by digest (trust in a base image is trust in its publisher at that digest). Five more are named in ADR 0029: the fetches of an image build (the rustup components, targets and toolchain installs, `cargo install` and the apt mirrors in the `tools/` Dockerfiles that ADR 0029 row 4 lists are not pinned by digest, and a digest-pinned base image does not cover them), the named volumes (the extracted registry source is not re-verified), an edit of a gate file (the `justfile` stage list and recipe bodies, `deny.toml`, `clippy.toml`, a script no self-test reads: no test pins them, so one edit turns nothing red, in the working tree or at the gate; review holds it, and one reviewer approves it), the Forgejo gate executor (the runner as the host user, the token file that can write a commit status, the reused volumes, the host steps that run scripts of the head tree with the Docker socket; "Done evidence and the Forgejo gate executor" below), and a `--cap-lints` flag in the environment of the build (a `--cap-lints` below `forbid` in the environment lifts `forbid(unsafe_code)` for every member, and only code or configuration on the gate can set it). The files of the repository that can carry it are gate paths, so an edit of one is the "edit of a gate file" row, and the compiler oracle `tools/dev/lint-oracle.sh` refuses every other route at the clippy stage. The rule is written once, in ADR 0004 section 13.3, "The Win32 leaf", item 6. ADR 0029, rows 1, 6, 7 and 8, holds the full text of each. A row is accepted as residual only by a dated decision recorded in that ADR, not by a guard; the stage gate runs on the Forgejo runner in a checkout of the tip of the stage branch with a new target volume (the milestone mode of the job, "Done evidence and the Forgejo gate executor" below) so that it does not rely on the state of the working tree or of an earlier build.

## Crate tier: `just ci-crate`

`./dev just ci` is the release tier: every stage over the whole workspace. A change
that touches one crate does not need all of it. The per-package tier has two modes:

- **Owner mode**, `./dev just ci-crate <package>...` (package names as `cargo -p` takes
  them, for example `pigeon-sdk`): fmt, clippy on the packages you name and everything
  that depends on them (`--all-targets`, which covers the `cargo check --all-targets` of
  the dependents, so an API break shows at once), and the tests of the packages you
  name plus the always-on tests (item 3). It does **not** run the tests of the
  dependents: its output says so, and it is not review evidence.
- **Review mode**, `./dev just ci-crate-review <package>...` (below): the dependents'
  tests, once, by whoever reviews the change, on a forced rebuild.
- **Group mode**, `just ci-crate-group <package>...` (only `just group-run` calls it, "Order, gates and the mutants"
  item 3): owner mode with the stages `fmt`, `clippy`, `clippy-wasm`, `members`, `doc`, `product` or `notices-check`, and `wasm` only. The stages
  `test`, `guards`, `reuse`, `flows` and `secret-service` are stages of the same run, each once (the test pass is the
  `card-review` stage, the others are lanes beside it): a second run of any of them in the crate tier would build or test the same
  targets twice. A direct `just ci-crate` and `just ci-crate-plan` keep every stage.

Owner mode checks the packages you name and everything that depends on them:

1. **The set.** `just ci-crate` reads `cargo tree` (`--workspace -i <package> -e normal,build,dev
   --target all --all-features`; `--workspace` so that a `default-members` entry in the root
   `Cargo.toml` cannot drop a dependent) and takes the named packages plus every workspace member
   that reaches one of them through a normal, build or dev dependency (a
   reverse-dependency closure). The tree is read with `--all-features`, so the set is a
   superset of the crates nextest's `rdeps()` selects (closure ⊇ rdeps): an optional
   internal dependency that is switched off, or a `cfg(windows)` or `cfg(wasm32)` edge,
   still counts here, while nextest may skip those crates. fmt, clippy and doc therefore
   always cover every crate whose tests run. The stages are chosen from that set and
   never from an argument (item 3), so a forgotten word cannot drop one. A name that is
   not a workspace member, no name, or a `cargo tree` that fails stops with exit 2
   before any stage starts, never with fewer stages; `pigeon-guards` stops with
   "tools/guards is its own workspace: run just guards".
2. **No self-test first.** The crate tier has no completeness guard and no anchor checks
   (ADR 0029, row 5): a stage is a standard command or one
   justfile recipe. `ci-crate-plan` prints the set, the stages and the command of each
   stage without running anything.
3. **Stages**, in this order, all of them run even after a red one; each runs as a fresh
   `just` under `env -i` with the same literal list of names as the `ci` recipe (no
   `JUST_` variable, `RUSTFLAGS` or `BASH_ENV` of the outer process reaches it), and the
   run ends with one PASS or FAIL line per stage with its seconds and exits 1 when any
   was red:

   | Stage | Runs |
   | --- | --- |
   | `fmt` | `just card-fmt <set>`: `cargo fmt -p <set> --check` |
   | `clippy` | `just card-clippy <set>`: the compiler oracle `lint-oracle` first (ADR 0029, row 7), then `cargo clippy --locked --all-targets -p <set> -- -D warnings` |
   | `clippy-wasm` | `just card-clippy-wasm`, only with `pigeon-platform` in the set: the `wasm32-unknown-unknown` run of `pigeon-platform` and its leaves `pigeon-fsio` and `pigeon-secret-bus`, as in `just clippy` |
   | `members` | `just card-members <set>`: `bash tools/dev/product-member-check.sh <set>`: each crate of the set checked ALONE, one `cargo check -p <crate> --locked --lib --bins` each (`--lib` or `--bins` only when the crate has that target), no dev targets and no feature switch, so a name gated behind a feature that only another crate enables cannot compile in a crate that never enables it. Always runs, after `clippy`, whatever the set |
   | `test` | `just card-test package <packages>`: `nextest-groups-check.py`, `just node-prebuild`, then one `cargo nextest run --locked --workspace -E 'package(<package>) \| ... \| <always-on tests>'` with one term per package you named (not their dependents, which are the reviewer's run). Not in the group modes |
   | `doc` | `just card-doc <set>`: `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked -p <set>` |
   | `guards` | `just guards-card`: the selector's self-test, then the guard families the changed files can turn red (below); `guards-scan` on every change. Not in `ci-crate-group` (a lane of the gate run) |
   | `reuse`, `flows` | the recipes of the same name, whole repository (they are cheap) |
   | `product` | `just product` (the build check of the product binaries, then every workspace member checked alone, as in `members` but for all of them), only when `pigeon-crypto`, `pigeon-platform`, `pigeon-node` or `pigeon-cli` is in the set |
   | `notices-check` | `just notices-check` ("Third-party notices"), only when `pigeon-client` is in the set and `product` is not a stage: `product` runs the same check |
   | `wasm` | `just wasm`, only when `pigeon-crypto` or `pigeon-platform` is in the set |
   | `secret-service` | `just secret-service`, only when `pigeon-crypto`, `pigeon-platform`, `pigeon-sdk` or `pigeon-cli` is in the set |

   The four conditions are the `product` (with `notices-check`), `wasm` and `secret-service` lines of the
   recipe `_card-tier` in the justfile: the policy is those literal lines.
   There is no `deny` and no `shellcheck` stage: a change that changes a crate's
   `Cargo.toml` runs `./dev just deny` too (and `./dev just shellcheck` if it touches a
   shell script, which already puts it on the full tier, item 6).
   **Tests that depend on files outside their crate always run.** The `test` stage
   and `ci-crate-review` add them to every run, whatever the packages, because `rdeps()` alone skips them
   when their crate is not a dependent of the one you named. They are the one
   variable `card_always_on` of the justfile, spliced into the `-E` expression of
   `card-test` (never into a profile `default-filter`: nextest intersects a
   command-line `-E` with the profile filter, which would silently run only these tests
   inside `rdeps(<package>)`), and its comment says why:
   - Walk the whole workspace: `pigeon-proto` `signing_domains::` (the registry of
     `pigeon.` literals scans every `.rs` file of `crates/` and `apps/`).
   - Run another crate's binary: `pigeon-libp2p-client` `node_wire` starts the real
     `pigeon-node` (no client crate can depend on node, ADR 0004), `f06_link_device` builds
     and runs the real `pigeon-cli`, and `pigeon-cli` `notices` starts the node.
   - Read a document: the rows of `card_doc_readers` (below), which open the list
     `card_always_on_rows`.

   The rows are one nextest filterset each, joined by `;`; `card_always_on` is their
   union, joined by ` | `. Before its run, each recipe that uses them (`card-test`,
   `card-always-on`, `card-doc-readers`) lists every row with `cargo nextest list` under
   the cargo flags of the run (`_filter-rows-check`, about 1 s per row on a warm volume)
   and fails, before any test runs, when a row lists no test: a renamed or moved test
   cannot leave the union silently smaller. That check is not a completeness guard: a
   new test that reads files outside its crate goes into the rows in the same change, and
   the reviewer of a change that adds one checks it (a test missing from the rows still
   runs in the stage gate's `just ci`, so the gap is a delay and never a silent pass at a
   gate; ADR 0029, row 5).

   **The tests that read a document** (`card_doc_readers`; the six rows
   list 59, 12, 1, 42, 1 and 1 tests). A gate run whose every changed path is a
   document runs these and no crate tier (`just card-doc-readers`, "What the diff
   selects"); they also join every test run of `ci-crate` and `ci-crate-review` through `card_always_on`:

   | Row | Tests | Document |
   | --- | --- | --- |
   | R1 | `pigeon-proto` `signing_domains::` | `docs/adr/0001-seed-and-identity-derivation.md` section 2.3.1 (the registry tests; `REGISTRY_PATH` of `crates/proto/src/signing_domains.rs`) and `docs/adr/0011-identity-signing-domains.md` section 2.2 (`spec_identity_domains`; `TABLE_PATH` of `crates/proto/src/signing_domains/spec_identity_domains.rs`) |
   | R2 | `pigeon-cli` `guide_tests::` | `docs/guide/cli.md` |
   | R3 | `pigeon-cli` `profile::tests::the_t1_notice_is_the_adr_text` | `docs/adr/0008-keystore-second-factor.md` |
   | R4 | `pigeon-node` `guide_tests::` | `docs/guide/node.md` and `docs/security/threat-model.md` (the two homes of the signed QUIC residual), ADR 0021 |
   | R5 | `pigeon-node` `request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits` | `docs/guide/node.md` |
   | R6 | `pigeon-crypto` `it` `factor_vectors::adr_0008_prints_the_same_vectors_as_the_file` | ADR 0008 |

   `card-doc-readers` builds only the packages of `card_doc_reader_packages`
   (`pigeon-proto`, `pigeon-cli`, `pigeon-node`, `pigeon-crypto`), never `--workspace`,
   and no node (no row starts one): a row of another package lists no test under those
   flags and turns the stage red. The frozen vectors in `docs/adr/vectors/` are test
   inputs of `pigeon-crypto` too (the session binding, history, mailbox and intro-queue
   vectors); a change there selects the `pigeon-crypto` crate tier, not these rows.
   **Guard families on the crate tier.** The `guards` stage of the crate tier runs the families that the
   changed files can turn red: `tools/dev/guards-select.sh`, run by `just guards-card`
   (no parameters), after its own docker-free self-test
   (`tools/dev/guards-select-selftest.sh`, also a step of `just ci-selftest`). It prints the
   base commit, the number of changed files, one `RAN` or `SKIP` line per family (paths
   only, never git configuration, remote URLs or git's own messages) and the seconds each
   family took. The gate does not select: `just guards`, and with it `just ci` and the
   stage gate, runs both families whatever changed, so a skip on the crate tier is a
   deferral to the gate and never an exemption.

   The selection is a closed table over the changed paths, first row wins, and a path that
   matches no row selects every family (a new kind of file costs time, never coverage):

   | Changed path | Families that run |
   | --- | --- |
   | anywhere outside `tools/guards`: a file called `Cargo.toml`, `build.rs`, `.gitignore`, `rust-toolchain*`, `clippy.toml` or `.clippy.toml`, or any path through a `.cargo` folder (checked before the rows; the list is `gs_is_build_shape`, which the gate run checks too) | both |
   | `tools/guards/**` | scan, self-tests |
   | `docs/adr/0004-crate-graph.md`, `deny.toml` | scan, self-tests |
   | `Cargo.lock` | both |
   | `docs/**`, `design/**`, `.config/nextest.toml` | scan |
   | `crates/crypto`, `crates/keys`, `crates/platform`, `crates/store` under `src`, `tests`, `benches`, `examples` | both |
   | any other member (`crates/<x>`, `apps/<x>`, a closed list compared with the root `Cargo.toml`) under `src`, `tests`, `benches`, `examples` | scan |
   | `justfile`, `dev`, `tools/dev`, `tools/refactor`, Dockerfiles, `e2e`, every other path | both |

   **The two ban lists cannot be silenced.** Every `clippy.toml` ban list is read by the lints
   `clippy::disallowed_methods` and `clippy::disallowed_types`, which the root `[workspace.lints.clippy]` sets to
   `forbid`: the compiler refuses an `allow`, an `expect` or a `warn` of either lint (error E0453), of a clippy group
   that holds it (`clippy::style`, `clippy::all`), under its old name, under a `cfg_attr`, built by a macro, at crate
   level and in test code, and `allow(warnings)` does not lower it. The members with a lints table of their own
   (`pigeon-keys`, `pigeon-crypto-primitives`, `pigeon-win32`) repeat both lines. No stage judges this: every
   compilation of every member holds it, whatever the profile, target or feature set. The guard tool's tests hold the
   configuration: `tools/guards/tests/workspace_lints.rs` reads the root table and every member manifest (a member that
   neither inherits the table nor repeats both lines is red) and runs the cases `c0` to `c12` of
   `tools/guards/fixtures/forbid-ban-lists` through `cargo clippy` (a plain use, `allow(warnings)` and an `allow` behind
   `cfg_attr(windows, ..)` on the host must fire; every other form, and that one for the Windows target, the compiler must
   refuse), and the same `allow` with the two lines taken out, which must pass.

   The four crates of the owner row are the owners of every `pigeon_<x>::` item that a
   member `clippy.toml` bans: renaming one of them leaves the ban unreachable, which clippy
   reports as a warning that `-D warnings` does not turn into an error, and only the
   guard tool's own tests see it (`clippy_bans`). The selector's self-test compares that
   list with the `clippy.toml` files in both directions, and the member list with the root
   `Cargo.toml`.

   The changed set is `git diff` against the base of the change, `branch.<branch>.pigeonBase` of
   the branch `HEAD` is on (the main commit whose content the worktree carries, written
   by the worktree script when the worktree is created and moved by the maintainer at each
   refresh; "Per-card input" of the gate run), plus the
   untracked files that `.gitignore` files do not hide (`.git/info/exclude` and
   `core.excludesFile` are not read, so they cannot hide a change), listed by git in a
   closed environment with the configuration it depends on switched off. There is no
   `refs/heads/main` fallback: the stage branch runs far ahead of `main`, and a merge
   base with `main` would count every commit since as the change's (measured: a docs-only change listed 1189
   paths and ran every family). Every family runs when that set cannot be trusted: no git, any git call that
   fails, not a repository, another repository around the tree, a detached `HEAD`, a
   `pigeonBase` that is unset, set twice, not a full commit id, not a commit or not an
   ancestor of `HEAD` (a main tree has none, so every family runs there), a shallow clone, an
   unborn `HEAD`, an empty set, an assume-unchanged or skip-worktree entry, a gitlink, a path
   ending in `/`, one of `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`,
   `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES` or `GIT_COMMON_DIR` set, or an
   ignored file under `crates`, `apps` or `tools/guards` other than `target`,
   `node_modules`, `__pycache__` and `.DS_Store`. No argument, environment variable or
   `just` variable changes the selection (an argument is exit 2) and nothing is cached
   between runs. In a linked worktree `./dev` mounts the main tree's `.git` read-only at its
   host path, because the `.git` file of the worktree names it there; a main tree gets no
   extra mount, and no environment variable is added. The links from a linked worktree
   to the private, untracked files of the maintainer's checkout are hidden by anchored patterns in the root `.gitignore`
   (a folder pattern with a trailing slash does not match a symlink), so they are not part of the changed set and no table row names them.
   A tracked file at one of those names, or a path below one, is an unknown path and selects
   every family.

   What a skip defers to the gate (`just guards`, or the stage gate):
   - Self-tests skipped (a source change under a member other than `core`, `crypto`,
     `platform`; a change under `docs`, `design`, `site` or `.config/nextest.toml`): the guard
     tool's own `cargo fmt`, `clippy` and tests are not run, including its tests of the
     real workspace (the ban rows of `deny.toml` and the reachability of the ban rows in
     the member `clippy.toml` files, the crate graph of ADR 0004, the workspace lint and
     `unsafe` configuration). Most of them read files that a change of that
     kind does not touch, but not all: some rows of the guard tool name source items of other
     crates, and a stale one is found only by the guard tool's own tests (the draw-site list
     `DRAW_SITES`, the random-source implementation list `RNG_IMPL_SITES`, and the used checks
     of the approved-list rules). The owner row above covers the clippy ban rows only. A skip
     defers these stale rows to the gate, and a change that renames or moves such an item runs
     `just guards-self-tests` by hand.
   - The scan always runs.

4. **`wasm` needs the wasm image.** `./dev` picks it only for `just ci` and `just
   wasm`; for the crate tier write `DEV_WASM=1 ./dev just ci-crate pigeon-crypto`.
   Without the image the stage fails with that hint, it never skips. The same holds for the
   `secret-service` stage, which needs `dbus-run-session` from the same image. A real owner-mode
   or group-mode run checks both tools for the stages it selected before its first stage:
   when `node` is missing for a selected `wasm`, or `dbus-run-session` for a
   selected `secret-service`, it prints the hint of each such stage, runs and marks no stage
   and exits 2, so a crate tier that would fail at its last stage does not spend the minutes of
   the stages before it. The check reads the stage list of the plan, never a second copy; it
   does not run for `ci-crate-plan` or `ci-crate-review`; the check inside each stage stays.
   `./dev` does not pick the image for the crate tier: the caller does. A maintainer's gate
   script sets `DEV_WASM=1` when `./dev just ci-crate-plan <crates>` lists `wasm` or
   `secret-service`.
5. **Dry run.** `./dev just ci-crate-plan <package>...` prints the set, the stages
   and the `just` command of each stage, and runs nothing.
6. **What a gate run adds.** The stages of a gate run come from its diff ("Group run: `just group-run`",
   "What the diff selects"); a change to `.config/nextest.toml` selects every member and the cross-ns host step.
   The full `./dev just ci` runs only at the stage gate and in a gate run over a change to `tools/dev/Dockerfile`.

   A change to a file under `docs/` still names the crate whose
   tests read it (the always-on guide tests run in every call, but the `fmt`, `clippy`
   and `doc` stages cover only the crates you name):

   | File | Crate to name |
   | --- | --- |
   | `docs/guide/cli.md` | `pigeon-cli` |
   | `docs/guide/node.md` | `pigeon-node` |
   | `docs/adr/` (ADR text and `docs/adr/vectors/`) | `pigeon-crypto` and `pigeon-proto` |

7. **The cross-namespace host step.** A change whose diff touches `zbus`, `rustix` or `nix` (a row of `Cargo.toml` or
   `Cargo.lock`), the bus leaf `crates/secret-bus/**`, the test `crates/platform/**/cross_namespace.rs` or the
   runner (`tools/dev/secret-service/cross-ns.sh`, `cross-ns-daemons.sh`, `count-check.sh`) also runs
   `bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<name>` on the host ("The cross-namespace test"), once on
   the final tree, and its review carries the result. A change on the full tier for these paths (a lock
   change always is, item 6) runs it by hand too: `just ci` does not. The paths are: the root `Cargo.toml` and
   `Cargo.lock`, `crates/<x>/Cargo.toml`, `apps/<x>/Cargo.toml`, `crates/secret-bus/**`,
   `crates/platform/**/cross_namespace.rs` and the three scripts above, and a path the table cannot read.
   The list is wider than the rule on purpose: a path match cannot see which package of the `zbus`, `rustix` or `nix`
   closure an edit moved (a `zvariant`-only lock bump changes the bus without naming `zbus`), so every change on
   the list runs the host step. The gate run reads the same list (`gs_cross_ns_for_path`) and runs the host step
   from the section "Host steps at a stage end and the gate". `tools/dev/guards-select-selftest.sh` holds the table (case 51) with a mutation control
   for every row.

### Review mode: `just ci-crate-review`

`./dev just ci-crate-review <package>...` (name every crate the diff changes; the reviewer
reads no changed-file list and the recipe calls no git) is the reviewer's run of the
dependents' tests. The packages are checked like in owner mode
(item 1). In this order, stopping at the first failure of step 1:

1. `just ci-crate-clean-only <target>` (stage `clean`; below): the forced rebuild.
2. `just card-test rdeps <packages>`: `nextest-groups-check.py`, `just node-prebuild` (after the
   clean, so the node is built from the cleaned tree), then `cargo nextest run --locked --workspace
   --no-fail-fast --no-tests=fail -E 'rdeps(<package>) | ... | <always-on tests>'`: the tests of
   the named packages and of every dependent, and the always-on ones. A test that runs after a
   failed clean is never started.
3. `just card-clippy <packages>` (with `card-clippy-wasm`, which also lints `pigeon-fsio` and `pigeon-secret-bus`, when `pigeon-platform` is named), the
   stage of owner mode over the named packages only, so it runs under the `lint-oracle` dependency
   and with the clippy configuration directory variable removed.

Steps 2 and 3 are stages with a PASS or FAIL line each, and the run exits 1 when one fails. The
result binds one tree: a source edit
after the run means running it again.

`./dev just ci-crate-review-crypto-ui <package>...` is the same run whose step 2 is `just card-test
rdeps-crypto-ui <packages>`: the expression adds `package(pigeon-crypto) & binary(secret_types_ui)`,
the compile-fail run of the secret types, and that row is listed first like the always-on rows, so
a renamed binary turns the stage red. Called alone, `ci-crate-review` takes the named packages and adds nothing.

**In a gate run** (`just group-run`, "Order, gates and the mutants" item 3) the stage `card-review` is step 2 of this mode and nothing else:
`_card-test-rows <kind>` lists every row (the test build), `_card-test-run <kind> <packages>` is the nextest run, and the kind is
`rdeps-crypto-ui` when the diff selects the compile-fail run (`crypto-ui=1`, "What the diff selects") and `rdeps` otherwise. Step 1 is the
sweep at the start of the run (the same `ci-crate-clean-only`; the tree hash at the end proves that nothing edited the tree after it), and step 3 is
`fast-clippy` and the clippy of the crate tier, which cover the packages and every dependent.
When `pigeon-client` is among the packages (a change under `apps/client/` or `vendor/`, or any path that selects every member), the same recipe
first runs the unit tests of the patched copy `vendor/dioxus-desktop` (`cargo nextest run -p dioxus-desktop --lib`; the copy is no workspace member,
and the headless tests of its authors stay out): a red test there turns `card-review` red, and a copy that does not build ends the stage.
Review mode is evidence for a review, never for acceptance: acceptance needs the green gate-run pull request of "Done evidence and the Forgejo gate executor" below, on the tree that lands.

**Why a clean is needed.** Cargo decides that a unit is fresh from the mtime of its sources
against the build time it recorded. A source edit with an old mtime (`rsync -a` copy-back,
`touch -d`, a restored copy) therefore leaves a stale green on a reused target volume (a probe:
`touch -d 2020` returned exit 0, a plain `touch` exit 101). A clean of the
members alone is not enough: a `#[derive(Debug)]` added to a secret type with an old mtime
stayed green in a trybuild compile-fail case, because trybuild keeps its own build output under
`<target>/tests/trybuild` (a probe found it). A planted old-mtime edit that breaks a test made the
review run rebuild it and turn red, once, when the clean was built; no kept test repeats it (ADR 0029, row 5).

**What stays owner-tier on a reused volume.** The doc, members, product and wasm stages are not
in review mode: an old-mtime edit can leave them stale on a reused volume, and the gate from a new
volume holds them, failing loud (ADR 0029, row 5). Two reviewer duties no script holds:
name every crate the diff changes, and look for a new nested `cargo` whose target directory is
outside the target root (none today: the crypto `clippy_disallowed` test and the `pigeon-cli`
build in the libp2p-client `f06_link_device` test use the outer target, and every trybuild
test is swept, because
`ci-crate-clean-only` also clears the build that trybuild keeps under `<target>/tests/trybuild`).
The compiler holds the key protection, device key, root key and seed calls, and no member carries a
`clippy.toml` list for them. The callees that only `pigeon-key-protection` may call take a
`KeyProtectionCharter` that only that crate makes (ADR 0004 section 13.3). `DeviceAuthKey::sign` is
`pub(crate)` in `pigeon-crypto`. A member can provision only a seed it can hold, because the seed
constructors are the only way to make one (ADR 0001 section 2.5.1). The trybuild compile-fail cases of
`pigeon-crypto`, `pigeon-store`, `pigeon-key-protection`, `pigeon-platform`, `pigeon-sdk`,
`pigeon-libp2p-client` and `pigeon-node` prove the charter and `sign` rules, and the dependency edges of
`tools/guards/metadata_check.py` keep the charter out of every other crate.

**The same hole in the other targets.** The guard tool writes into a
reused target folder too, and cleans first:

- `just guards-self-tests` and `just guards-scan` depend on a private recipe, `_guards-clean`,
  that runs `tools/dev/guards-clean.sh`: it tags the target root and cleans `pigeon-guards` (one package,
  no nested build). The recipe is that one variable-free line so the dry-run pin of the guards path
  (`tools/dev/guards-select-selftest.sh`, case 40: the clean line, the oracle line, then the five command lines) holds.
  `just guards-self-tests` also depends on `lint-oracle`, after the clean (case 55 pins both and their order).

**The cost of the review run**: measured once on one change (2026-11-04), `./dev just ci-crate-review pigeon-store pigeon-core`, on a volume cloned from the warm `pigeon-target`, sccache on, two other containers running on the host: 1103 s in all, of which `review_test` 1039 s (the rebuild of the 13 workspace packages after the clean, then 2123 tests: `pigeon-core` has dependents in sdk, node, cli and sdk-node) and `review_clippy` 43 s. The sweep found one `.fingerprint` folder (`target/debug`): the volume held no nested trybuild build, so any trybuild case built cold inside `review_test`. The cost is the price of a result that an old-mtime edit cannot make stale; a leaf crate has fewer dependents and costs less. Run it once, on the final tree.

**The clean**: `just ci-crate-clean-only <target> [prebuilt]` is the forced rebuild of the review mode and the
maintainer's sweep before the crate tier of a gate run ("Group-run mutants"). It is the one piece of own code of
the crate tier, because no standard tool forces a rebuild of the path packages only (cargo freshness is
mtime-based; the justification is written beside the recipe). It tags the target root, runs `cargo clean -p` of
every package of `cargo metadata --all-features` whose source is null (every workspace member and every path
dependency; a new member needs no edit), removes `<package>-*` from every `.fingerprint` folder below the target
(this also removes the generated `<member>-tests` packages of trybuild, which are not in the metadata) and checks
that none is left, and with
`prebuilt` removes `<target>/prebuilt` (the prebuilt node), checked afterwards. It removes nothing else: the
third-party output of the volume stays. It refuses with exit 3, before removing anything, when `cargo metadata`
fails or is unsafe or when `<target>` is not the target directory of the metadata. Exit 0 swept and checked, 1 a
step failed (a clean, a surviving fingerprint, a prebuilt node still there), 2 a bad argument.
`tools/dev/warm-target.sh` calls it for its sweep.

Tests of the tooling: none are kept for the crate-tier runner or its stage selection: the standard commands are
not tested, and the rest is a few literal lines (ADR 0029, row 5).
`tools/dev/clippy-conf-dir-selftest.sh` runs the crate-tier clippy recipes with a fake cargo under an
exported clippy configuration directory, and `tools/dev/warm-target-selftest.sh` runs the clean recipe on a
fixture target folder with a planted survivor.

## Test memory: nextest threads and groups

nextest starts one process per test and, by default, as many at once as the VM
has CPUs. A test that runs the production Argon2id allocates 256 MiB or more
(`RamPolicy::Checked` refuses to start when the free RAM is too low, so too many
at once fail as `NotEnoughMemory` or are OOM-killed), and a test that starts a
nested `cargo` (clippy, trybuild, `cargo build`) holds the compiler's memory and
the target directory lock. `.config/nextest.toml` therefore sets:

| Setting | Value | Applies to |
| --- | --- | --- |
| `test-threads` | 8 | every test of the default profile |
| `slow-timeout` (default profile) | `period = "30s"`, `terminate-after = 4` (120 s) | every test: nextest kills a test that runs 120 s and reports it as TIMEOUT (a failed run, `nextest` exit 100), so a mutant that loops for ever ends the run |
| `slow-timeout` (overrides of `nested-cargo` and `revoke-flow`) | `period = "60s"`, `terminate-after = 12` (720 s) | `f07_revoke_device` (its slowest test took 95 s) and the nested-cargo tests: 2.2 times the slowest cold test measured (`linking_gate_ui` 323 s on an empty target volume; warm 114 s under load) |
| test group `cli-kdf` | `max-threads = 2` | the `pigeon-cli` `notices` binary (`package(pigeon-cli) & binary(notices)`, the one filter the checker pins): each test spawns the product binary, which derives at the production cost behind the 2-slot cross-process lock of `crates/cli/tests/kdf_slots/mod.rs` (10 ms polling, no queue). Under `argon2-heavy` (6 at once) up to 6 of these tests wait for 2 slots and one can starve past the 120 s `slow-timeout` (observed in a baseline of the cli and sdk tests, where the cohort runs together); the group admits as many tests as there are slots. Its override is the first of the profile; the checker requires exactly one, first, with that filter, and `nested-cargo` tests that landed here are reported |
| test group `argon2-heavy` (label `argon2-production`) | `max-threads = 6` | the named production set that derives at the production tuple: the `pigeon-crypto` binaries and unit-test modules with real root keys, the known-answer tests of `pigeon-crypto-primitives` `unlock`, the `pigeon-store` `production_cost` module (one open), the `pigeon-sdk` raise and environment tests (`argon2id_raise_on_open`, `profile::environment::tests`, `profile::tests::raise`, `profile::tests::key_protection::raise`), the `pigeon-libp2p-client` end-to-end open tests (`os_keychain_profile_daemon` and the linking and recovery modules of `tests/it`) and the `pigeon-cli` profile and `kdf_slots` tests. Every other `pigeon-sdk`, `pigeon-libp2p-client` and `pigeon-store` test runs at the test-cost policy and is in no group |
| test group `revoke-flow` | `max-threads = 1` | the `pigeon-libp2p-client` binary `f07_revoke_device`, the one filter the checker pins: its tests run real nodes and are slow when they race each other. It starts no nested `cargo`, so it has its own queue and does not lengthen the serial queue of `nested-cargo`, which sets the length of the test pass. Its tests derive at the test cost; `argon2_group` refuses a production derivation in it |
| test group `nested-cargo` | `max-threads = 1` | the tests that start a nested `cargo`: `clippy_disallowed` and `secret_types_ui` of `pigeon-crypto`, `linking_gate_ui` and `clippy_key_bans` of `pigeon-node`, and the other trybuild and clippy-in-test binaries of `pigeon-sdk`, `pigeon-libp2p-client`, `pigeon-platform` and `pigeon-cli`. The binaries that only start a node (`node_wire`, `messenger`, `recovery`, `notices`, ...) are not in it (see "Prebuilt node and the two passes" below) |

A test is in one group only (the first override that matches wins). A test that
is both goes to `nested-cargo`, so the override of that group comes before
`argon2-heavy`; `cli-kdf` and `revoke-flow` come first and hold no `nested-cargo` test
(the checker reports one that lands there).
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
child process (`crates/libp2p-client/tests/support/node_process.rs`, which the tests
of `pigeon-cli` include with `#[path]`). They read its path from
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
`ci-crate` (owner mode) and `ci-crate-review` (it builds after its clean) run it first (`card-test`); the gate run builds it in `card-rows` after the sweep; the group modes have no test stage.
`just mutants` builds it itself, from the swept tree, for a generated scope that the node cannot link
(below, "Generated rows"), and removes it for every other scope. Other commands that run these
tests, for example `./dev cargo nextest run -p pigeon-libp2p-client -E 'binary(node_wire)'`,
need `./dev just node-prebuild` once and `./dev env PIGEON_NODE_BIN=/target/prebuilt/pigeon-node cargo nextest run ...`.

Without the build inside them, those binaries are plain tests and are in no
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
checker does not read Argon2id call names: membership of `argon2-heavy` is the
named production set in `.config/nextest.toml` (label `argon2-production`), and
the tests of `pigeon-sdk` and `pigeon-store` use the test-cost policy
(`kdf::cost::test_cost`, 16 MiB, one pass, no lock). The runtime holder
`argon2_group` of `pigeon-crypto-primitives` fails loud when a derivation at the production tuple runs under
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
`SQLite` again. 32 such binaries are 881 MiB of executables; the
tests of `pigeon-node` are instead modules of `crates/node/tests/integration/main.rs` (2 binaries,
64 MiB, together with the compile-fail test, which keeps its own binary because
its nextest group is per binary). A test is named by the module of its
file (`limits::a_test`; 1030 tests, plus two
tests that fail when a file is not declared as a module). Build only, warm
volume, one comment line edited: a `src/` edit takes 13 s with one link, against 58 s with 32
binaries; a `tests/` edit takes 24 s, against 8 s (the 11 000 lines of the
tests compile together). The crate tier (`just ci-crate pigeon-node`) is
dominated by running the tests (about 100 s of 150 s) and does not differ beyond
noise (`src/` edit 173 s against 153 s; `tests/` edit 108 s against 174 s;
other builders ran on the same VM). Merge the other crates the same way
only when they have many files and a long link phase.

## The wasm stage

`just ci` ends with the stage `wasm` (`./dev just wasm` runs it alone). It checks
that `pigeon-crypto` works on `wasm32-unknown-unknown`, the target of the web
client (spec §2.2.2, gate G1): `tools/dev/wasm/wasm-test.sh` runs
`cargo test --locked --target wasm32-unknown-unknown -p pigeon-crypto --test
wasm_node` (Node 22 or later) and `--test wasm_browser` (headless Chromium through
`chromedriver`). Both files include the same three cases from
`crates/crypto/tests/wasm_cases/mod.rs`: a known-answer seed-to-identity vector, a
PQXDH session with messages both ways, and two prekey bundles that must differ
(the random source works). The stage fails when a run reports fewer passed cases
than the case file declares (one exact result line per run), so a runner that finds nothing cannot pass.
Each run's log must also prove where it ran: the browser run must print the runner's `Running headless tests in Chrome` line and the Node run must not, so a browser file whose `run_in_browser` call was commented out cannot report Chromium. Before the runs it checks the wiring: `wasm` is in `ci_stages`, and the browser file asks for the browser while the Node file does not. The self-test fails when `wasm-test.sh` stops calling any check of `checks.sh`.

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
  `bash tools/dev/wasm/selftest.sh` (a step of `just ci-selftest`; `just wasm` runs only the stage itself).

## The secret-service stage

`just ci` runs the stage `secret-service` after `wasm` (`./dev just secret-service` runs it alone). It checks the
Linux T1 adapter of `pigeon-platform` against a real `dbus-daemon` and `gnome-keyring-daemon`
(spec §3.15.8 (d)), and proves that every `zbus` ban of `crates/platform/clippy.toml` fires.

`./dev` picks the same derived image as for the wasm stage, `tools/dev/wasm/Dockerfile`, which also carries the two daemons
(test daemons only, in no product and not in the main image), `python3-dbus` and a listener under a second uid. `DEV_WASM=1
./dev just ci-crate ...` runs it on the crate tier, when `pigeon-crypto`, `pigeon-platform`, `pigeon-sdk` or `pigeon-cli` is in the set.

The tests are `#[ignore]` so that `cargo test` never touches a keyring, and they panic outside the stage:
- `tools/dev/secret-service/run.sh` fails, with a hint, when a tool is missing. It never skips: a green stage that ran
  nothing would hide a broken T1 tier, which users would meet as a silent T2 or a false "restore from seed".
- Every test process runs in the session of `tools/dev/secret-service/session.sh`, the cargo target runner: its own home,
  runtime directory and session bus, so no test sees the keyring of another test or of a developer. The script returns only
  after every `dbus-daemon` of the run is gone (200 polls of 0.05 s, about 10 s; an error line when one stays):
  `dbus-run-session` returns without waiting, and a bus that outlives the test holds its output pipes, which nextest reports
  as a leak.
- The run is `cargo nextest run --workspace --run-ignored only` with the filter of the daemon tests: the feature set of the
  review's test pass, so the build the review made is the one this stage uses and it compiles nothing again (`-p` for four packages
  was a second feature set and a second compile of the same test binaries). `count-check.sh` refuses a stage script that does not
  name `--workspace`, and `selftest.sh` plants that loss. In a gate run `just secret-service-run` (the stage without its own node build)
  runs beside `card-review`; `just secret-service` is `node-prebuild` and then the same run.
- `tools/dev/secret-service/control.py` plants, locks and reads items past the adapter, so the oracle shares no code with it.
  It writes the daemon's own output to a file in the session home, and `session.sh` prints its `WARNING`, `CRITICAL` and
  `ERROR` lines to stderr when the test process ends: a client that races the daemon makes it abort, and that stderr capture of the `gnome-keyring` daemon names it.
  `control.py start-keyring` returns only when the keyring answers on the session bus: its name has an owner, the default
  collection exists, and the probe (`wait_until_it_answers`) has read the login collection, searched, opened a session and
  written and deleted one probe item (service `pigeon-swarm-start-probe`, which no test counts), each call under a bound of
  10 s. A keyring that stops answering fails the start with a `TimeoutError` that names the call; a start with `--no-login`
  skips the unlock and the item.
- `tools/dev/secret-service/count-check.sh` fails the stage unless nextest ran exactly the `ss_expected_tests` tests and each
  passed; a new daemon test raises that number in the same change. `tools/dev/secret-service/selftest.sh` plants the
  bugs of these checks, without Docker, and holds the negative control of the start probe: with the test daemons (the
  image of this stage) it stops a keyring after its default collection exists and fails unless `start-keyring` raises a
  `TimeoutError` naming the call within its bound, and a healthy keyring still starts. `just ci-selftest` runs the same
  file in the main image, which has no daemons, and the case prints that it did not run there; `run.sh` refuses a missing
  daemon, so the stage never goes green without it.

### The cross-namespace test

`just secret-service` runs the daemons in the pid namespace of the test, where the peer of the bus has a real pid. A client
under Flatpak, bubblewrap, firejail or in a container reaches the bus from another pid namespace, where the kernel reports
the peer as pid 0 (spec §3.15.5). `tools/dev/secret-service/cross-ns.sh` proves the adapter in that case: the
`dbus-daemon` and the `gnome-keyring-daemon` (`cross-ns-daemons.sh`) run in one container, the test runs in a second
container with its own pid namespace, the one test of `ss_cross_ns_module` asserts that the peer has pid 0 and that the
store is `Present` and round-trips a value, and `count-check.sh` fails the run unless exactly `ss_cross_ns_expected_tests`
tests ran and passed. A change to the peer-credential read, the bus adapter or the crates that make it (`zbus`, `rustix`,
`nix`) can break this case while `just secret-service` stays green.

It is a **host step**: one container has one pid namespace, `./dev` has no `CAP_SYS_ADMIN`
and no docker socket, so no recipe, stage or `just ci` runs it. The Forgejo job runs it (`run_cross_ns` in
`.forgejo/scripts/ci-job.sh`) when the summary of a gate run prints `HOST-STEP-PENDING: the cross-namespace` and at every
milestone gate; by hand, from the repository root, on the host:

```sh
DEV_VOL_TARGET=pigeon-target-<name> bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<name>
```

- `--prefix` is a prefix of your own, for example `pigeon-<name>`, and names every container and the bus volume
  (`<prefix>-ss-daemons`, `<prefix>-ss-owner`, `<prefix>-ss-test`, `<prefix>-ss-bus`). A name that already exists stops the
  run before anything starts.
- `DEV_VOL_TARGET` is the target volume of your worktree (a clone of the warm `pigeon-target`), so the test build is warm. The run
  builds the wasm image of `./dev` when it is missing and holds one build slot while the test compiles.
- It removes its containers and the volume on exit, also after a failure. It prints
  `cross-ns: 1 daemon test passed against a bus in another pid namespace` on success; any other last line is a failure.

### Host steps at a stage end and the gate

One step needs the host and is in no recipe: it is done by hand, and its result goes into the gate report:
`DEV_VOL_TARGET=pigeon-target-<name> bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<name>` as above, with a target
volume of the run. It runs at **every stage end**, after the last change of the stage is integrated, whether or not a change of it touched the
Secret Service. At a **stage gate** nothing is run by hand: the milestone mode of the Forgejo job runs the full `just ci`,
`just ci-selftest`, this step and the e2e step on one new target volume ("Done evidence and the Forgejo gate executor" below), and
its verdict line is the gate's result.

### Done evidence and the Forgejo gate executor

The local Forgejo runs every gate run and the stage gate (the full check at the end of a development stage, named like `M1.5`). `.forgejo/workflows/group-run.yml` (`pull_request_target`) takes `.forgejo/scripts/ci-job.sh` from the
base commit of the pull request `group-run PS-<number> [PS-<number> ...]` (the change names the recipe accepts: "Per-card input"); the head commit is only the tree under test. The job runs host steps 1 and 2 of
"Group run: `just group-run`", and the host steps, each on the tree hash the gate run printed. Beside the gate run once its `fast-clippy` stage is green, else after it: the two host checks, one after the other (the census step, `census.sh due` against the merge base, then `run` and `selftest`; then the public-API rows of the key adapter, `public-api.sh --keys due` against the merge base, then `rows` and `plants`), and the e2e step when the summary names it. After the gate run: the cross-namespace step when the summary names it. The job waits for every part before any verdict; the result of the host checks is red until that wait has read it. One host-check container runs at a time, and it waits while less than 4 GB of memory is available, at the latest until the gate run has ended. It runs with `--cpu-shares 64` (the default weight is 1024), so that under load the gate run beside it gets the CPU first: a starved test with a time bound would count as a kill. The job ends with `CI-VERDICT GREEN`, `RED`, `GATE-CHANGE` or `REFUSED`. A run that exits non-zero and is not pending-only stops the host checks at once (the loop, then the container by its name) and the e2e runner loop; it is pending-only, and so valid, only with a host step pending, no `group-run: RED` line and a `card PS-<number>: GREEN` line for every change, so a red run, a crashed one, one with no or an empty summary and one that died before its verdict lines stop both and end `RED`. The commit status of the head is the result of the run. Those host steps run scripts of the head tree on the host with the Docker socket, so `e2e/` (the harness and every
flow) is a path of `.forgejo/gate-paths.txt` like `tools/` and `.forgejo/`: a diff that touches one ends `GATE-CHANGE`, and the change is accepted only with an
approval of the security reviewer or the technical lead given after the last edit of the change. The approval names the gate files it covers (the
security reviewer's, or the technical lead's when the security reviewer wrote the change). What the executor trusts, and what no test can hold, is
ADR 0029, row 8. The CI tree is a worktree of the head commit: it holds the files of the commit and nothing else (no `spikes/`
and no private, untracked file); the guards read tracked files only and the flows checks skip the untracked private folders when they are absent. The job hands its
token to the one `git` process that fetches, through `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0` in that process's
environment only (never in an argument), and unsets it after the fetch, so no script of the head tree sees it.

**Milestone mode.** A pull request titled `milestone-gate <milestone>` (the title matches `^milestone-gate M[0-9A-Z]+(\.[0-9]+)?$`, for
example `milestone-gate M1.5`), from the branch `gate/<milestone>` of the same repository into the stage branch, runs the gate of the
stage in place of a gate run. Mechanically any holder of a Forgejo token can open it: the job
cannot authenticate the opener and claims no identity, and the title does not have the `group-run` form, so the run is never the acceptance
evidence of a single change. The head is an empty commit on the tip of the stage branch (Forgejo needs a head that differs from the base) whose tree is the tip tree.
The job (`.forgejo/scripts/ci-job.sh` of the base, which is a file of the tested tree, so the tree hash binds the judge too):

1. Refuses (`CI-VERDICT REFUSED`, exit 2, before any build) a title or a head branch that does not match (the branch is exactly
   `gate/<milestone>` of the title), a head from another repository, a head that has not exactly one parent equal to the base, a head
   tree that is not the base tree, a CI tree that holds anything but the files of the commit (`git status --porcelain=v1 --ignored=matching --untracked-files=all`
   prints nothing) or whose `./dev @where` prints a `studio_mount` line (the mount of the private, untracked files of the maintainer's checkout), and a target volume `pigeon-target-<name>-gate`, a census volume `pigeon-target-<name>-gate-census`, a public-API volume `pigeon-target-<name>-gate-public-api-keys` or an e2e volume
   `pigeon-<name>-gate-e2e-other` that exists, where `<name>` is the stage name lower-cased with every character but letters and digits
   dropped (`M1.5` gives `m15`). It takes the lock `scratch/ci-<name>-gate.lock` before it fetches or looks at a volume, so two runs of one stage never overlap.
2. Creates the volume itself (label `pigeon.gate.head=<head sha>`), checks inside the container that none of `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`,
   `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` and `CARGO_TARGET_<triple>_RUSTFLAGS` is set,
   and that the volume carries the label of this run (a volume that already existed is refused), and prints the stage list of `just ci` and the steps of `just ci-selftest`, so the gate report can compare
   the stages with the previous gate.
3. Runs six steps, all of them, with no early stop and no condition: `./dev just ci`, `./dev just ci-selftest`, the cross-namespace step,
   the census step, the public-API rows of the key adapter (`rows` then `plants`) and the e2e step ("The e2e host step", every runner on `pigeon-<name>-gate-e2e-other`, prefixes
   `pigeon-<name>-gate-...`). Every `./dev` and host-step call runs under `env -i` with a literal list of names (`PATH`, `HOME`, the Docker
   client variables, `DEV_MIN_FREE_GB`, `CARGO_BUILD_JOBS` when set, `DEV_VOL_TARGET`, `DEV_SCCACHE=0`), so `DEV_DOCKER_ARGS`, a `RUSTFLAGS` or
   a compiler cache of the runner never reaches a step, and `DEV_SCCACHE=0` has no override. The tree hash of `tools/dev/tree-hash.py` is
   taken at checkout and compared before and after every step; a step whose check fails is red whatever its exit status.
4. Prints one line per step, `milestone step <name>: exit <n>`, and ends `CI-VERDICT GREEN: milestone <milestone>, head <head sha>, tree <tree id>, tree hash <hash>` only when
   the six exits are 0 and every hash was equal; otherwise `CI-VERDICT RED`. It never ends `GATE-CHANGE`: the tested tree is the judge's own tree.
   Its worktree, its branch `ci/<name>-gate` and its `refs/ci/<name>-gate/` are removed on every path out. The four volumes (target, census, public-API, e2e-other) are kept: the maintainer removes
   them when the gate closes, and a rerun for the same stage is refused until then.

What this mode holds: each refusal and each red above is proved by a planted edit on a probe pull request, run before each stage gate (an unclean
tree, a changed tree, a wrong parent, a wrong title, an existing volume, a deleted tracked file, the compiler cache, a `RUSTFLAGS` through
`DEV_DOCKER_ARGS`, a write after the tree hash, and planted failures in each of the first four steps; the planted failures of the census step are run at the stage gate probes). An edit of the milestone mode (the stage-gate mode) is a change of `.forgejo/`, so it
needs the approval of the security reviewer or the technical lead and reruns the probes of the hunks it touches.

A change is accepted only on the most recently updated `group-run` pull request that names it, and only when that pull request has a green status on its head and the change has not been reopened, resubmitted or sent back since that run;
a later push to the pull request is a new head with no status.

## The fuzz stages

The harness of the Secret Service reply path and the decoder targets live in `fuzz/`, its own workspace with its own `Cargo.lock` and
`fuzz/deny.toml`, so `libfuzzer-sys` and the libFuzzer C++ runtime never enter the product workspace. What it fuzzes, its
oracles, its crash rule and its results are in `docs/security/fuzzing.md`.

- `./dev just fuzz-check` is the stage `fuzz-check` of `just ci` (after `shellcheck`): `cargo fmt --check`, clippy with
  `-D warnings` on every target, `cargo deny`, the parity check, then the harness tests under nextest
  (`tools/dev/fuzz/check.sh`). `./dev just fuzz-check build` compiles and links the tests without running them.
  The gate run starts it only for the paths of the fuzz row of "What the diff selects" (the harness, all of `crates/platform/`,
  every manifest and build shape, and the paths that select everything); a diff that touches none of them skips it.
- `just fuzz-run <seconds> <target>...` runs on the host only. It builds `tools/dev/fuzz/Dockerfile` on the `./dev` image
  (adds `cargo-fuzz` 0.13.2), then runs the named targets one after the other in one container, `pigeon-fuzz-run` (or the
  name in `FUZZ_RUN_NAME`, so several calls run in parallel, each with its own name and its own targets), which holds one
  build slot. Stable toolchain, `--sanitizer none --debug-assertions`, `-timeout=30`, `-rss_limit_mb=2048`. The
  build, the corpus and the artifacts stay on the volumes `pigeon-target-fuzz` and `pigeon-fuzz-out`, never in the
  repository, which is mounted read only. Inside the container the repository is first copied to a snapshot, the parity
  check runs on that snapshot, and every target is built from it; the lock the parity read is kept and each build is
  compared with it byte for byte, so a change of the shared tree during the run never mixes in. Before each target its
  output folder on `pigeon-fuzz-out` (corpus, artifacts, log) is emptied, and the seeds are written by the target itself
  into the empty corpus folder: a result is always one fresh run. `secret_service_reply` prints the executions and the
  time of each operation once a minute (`pigeon-fuzz: operations …`), the source of the per-operation rows of
  `docs/security/fuzzing.md`.
- The parity check (`tools/dev/fuzz/checks.sh`) runs before any fuzzing and in `just ci-selftest`. The lock half: every
  package that a product crate of `fuzz/Cargo.lock` (every `pigeon-*` but `pigeon-fuzz`; `pigeon-platform` must be
  there) reaches must equal the product lock in version, source and checksum, and there is exactly one zbus. The features
  half: zbus resolves the same features in both workspaces, no `pigeon-*` crate resolves a feature in the fuzz workspace,
  and every other shared package resolves the same features in both, apart from the product-only pairs listed in
  `FUZZ_PRODUCT_ONLY_FEATURES` of `checks.sh`, each with the reason it reaches no fuzzed parser. A feature only the fuzz
  workspace turns on fails, a product-only pair that is not listed fails, a listed pair that no longer differs fails
  (the list is stale), and a package resolved twice fails. No manifest may set a panic abort. A bump of any package of
  the closure fails the parity until `fuzz/Cargo.lock` follows and the run is repeated.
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
- The long run is 3600 seconds per target, every target but `canary` (17), after `just fuzz-run 30 canary` has failed as
  it must; five calls run in parallel, each holding one build slot, each with its own `FUZZ_RUN_NAME` and its own targets:
  `FUZZ_RUN_NAME=pigeon-fuzz-run-1 just fuzz-run 3600 zbus_message secret_service_reply mailbox_wire`,
  `FUZZ_RUN_NAME=pigeon-fuzz-run-2 just fuzz-run 3600 directory_wire identity_records message_layers`,
  `FUZZ_RUN_NAME=pigeon-fuzz-run-3 just fuzz-run 3600 grants_and_proofs linking contact_card`,
  `FUZZ_RUN_NAME=pigeon-fuzz-run-4 just fuzz-run 3600 webp_image session_message opened_payload key_files` and
  `FUZZ_RUN_NAME=pigeon-fuzz-run-5 just fuzz-run 3600 yamux_frames notify_wire tls_certificate blocks_wire`, about four
  hours of wall clock (the longest calls hold four targets). A crash becomes a finding in `docs/security/fuzzing.md`, a test
  that replays its bytes, a fix with a regression test in the parser's crate, and a new run of that target. The
  short run of the decoder targets is `fuzz/tests/decoders.rs` inside `just fuzz-check`.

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
| cargo-about | 0.9.3 (`cargo install --locked --features cli`: the crate has no default feature; writes the third-party notices, "Third-party notices") |
| reuse | 6.2.0 (Python venv at `/opt/reuse`, packages pinned by hash, see "Python modules") |
| shellcheck | 0.11.0 (upstream release binary, sha256 checked while the image builds) |
| lychee | 0.24.2 (upstream release binary, sha256 checked while the image builds; the docs link gate of `just flows`) |
| sccache | 0.18.0 (upstream release binary, sha256 checked while the image builds; wired by `./dev`, see "Compiler cache") |
| cargo-mutants | 27.1.0, MIT (`cargo install --locked --root /opt/cargo-mutants`; the `.crate` sha256 is `07072e7bcdeb425d5e5fdbfd9f15a2c749e23cb2edf5ef40aee5876760ae1cf9`, and the same `RUN` fails the build when the downloaded file differs; not on the `PATH`, so it is not a cargo subcommand and `./dev cargo mutants` fails; the generated mutant rows run it through `just mutants`, see "Group-run mutants") |

The toolchain in the image is the only one installed, and
`RUSTUP_AUTO_INSTALL=0` is set. If a `rust-toolchain.toml` names a different
version, cargo fails fast with "toolchain ... is not installed" instead of
silently downloading it on every run. Fix it by bumping the image (below) and
keeping `rust-toolchain.toml` equal to the Dockerfile version.

The image also links the Dioxus desktop client (`pigeon-client`) on Linux: `libwebkit2gtk-4.1-dev`, `libjavascriptcoregtk-4.1-dev` (2.50.6-1~deb12u2),
`libgtk-3-dev` (3.24.38-2~deb12u3), `libsoup-3.0-dev` (3.2.3-0+deb12u2), `libxdo-dev` (1:3.20160805.1-5) and `pkg-config` (1.8.1-1). They come from the
Debian snapshot of the base image's own stamp (`DEBIAN_SNAPSHOT` in `tools/dev/Dockerfile`), so the transitive packages are fixed too, and the same `RUN` fails
the build when an installed version differs from its pin; the image grows by 0.85 GB. The client is a workspace member: `just clippy`, the card tier and
the gate run build it and run its nextest (state, driver and VirtualDom tests, no display) whenever the diff reaches its closure. It has no mutation testing:
the scope function of `tools/dev/mutants-scope.sh` leaves `apps/client/` out, so the client has no generated scope and no stage. This is a decision, not a
claim that those mutants are equivalent: the ordinary tests of the client hold its interface, the secret wipes of the forms, the seed slot and the bidi filter.
The cryptography, storage and protocol code in `crates/` keeps every mutant.
Measured on 2026-12-12 on a cold target volume: the `--workspace` clippy row takes 76 s more with the client than without it, `cargo doc` of it 109 s, `cargo check
--lib --bins` 42 s, its 1286 nextest tests 30 s to build and 9 s to run. The macOS
type-check `cargo clippy -p pigeon-client --target aarch64-apple-darwin --all-targets --locked -- -D warnings` is red in the image: the build scripts of
`objc2-exception-helper` and `aws-lc-sys` compile C for macOS and the Linux `cc` of the image has neither `-arch` nor the SDK. It has no `just` row; the Mac
build is the only macOS check of the client.

## Per-target checks

The image carries `rust-std` for four triples at the pinned toolchain: the host
triple of the image (`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`, which
ships with the base image), `wasm32-unknown-unknown`, `x86_64-pc-windows-msvc` and
`aarch64-apple-darwin`; the Dockerfile verifies the list while the image builds
(`rustup target list --installed` prints exactly these four). They are the targets that
the `just clippy` rows, `tools/dev/lint-oracle.sh`, `tools/guards/tests/unsafe_leaf_lints.rs`
and the `card-clippy-wasm` recipe pass to `--target`. The android and ios std of the mobile
compile gate (ADR 0020 section 6, F2) go into a derived image of their own when that
gate exists. A platform-specific
(`cfg(windows)`, `cfg(target_os = "macos")`) edge of `pigeon-platform` and its leaves `pigeon-fsio` and `pigeon-secret-bus` is type-checked
and linted without network access:

```sh
./dev cargo clippy -p pigeon-platform -p pigeon-fsio -p pigeon-secret-bus --target x86_64-pc-windows-msvc --all-targets --locked --no-deps -- -D warnings
./dev cargo clippy -p pigeon-platform -p pigeon-fsio -p pigeon-secret-bus --target aarch64-apple-darwin --all-targets --locked --no-deps -- -D warnings
```

`--all-targets` makes these runs read the test code of the foreign target too (every
`cfg(all(test, windows))` and macOS test module of `pigeon-platform`, `pigeon-fsio` and `pigeon-secret-bus`, with their dev-dependencies
type-checked for that target; `--no-deps` still lints only those three crates). Only the
standard library is installed: these runs compile and lint, they do not link or run a binary or a
test (`cargo build`, `cargo test` and C dependencies that need a foreign C compiler are out of
scope), so a test of a foreign target is type-checked and linted but never executed.
Another target needs a line in
`tools/dev/Dockerfile` (a new image tag); never `rustup target add` in a run.

## Compiler cache (sccache)

Every `./dev` run compiles through `sccache` 0.18.0, so a new target volume
(a new worktree, a reviewer's own volume) reuses the compiled dependencies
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
  an image derived from this one, has no wrapper and no cache.
- **Incremental builds are off while the cache is on.** `sccache` never caches
  an incremental compilation, and the image default (`CARGO_INCREMENTAL=1`)
  would make it skip every workspace crate. The price is that an edit to one
  workspace crate recompiles that whole crate (a cache hit when the same
  source was built before, a full compile otherwise) instead of an incremental
  step. Dependencies, the expensive part of a cold target volume, come from the
  cache. `DEV_SCCACHE=0` turns the cache off and incremental builds back on for a run.
- **What is not cached.** Crates that call the linker are compiled every time:
  binaries, test executables, `proc-macro` and `cdylib` crates. Their
  dependencies are cached. Every rustc call the cache cannot serve is counted
  as non-cacheable in the statistics and compiled normally.
- **Shared by every worktree, the one exemption from the per-prefix Docker rule.**
  Every volume carries a prefix of your own and you remove only
  your own. `pigeon-sccache` is the exception: every
  worktree mounts the same volume (a hit needs the same compiler, flags and source,
  never the same worktree), it is created by the first run, and nothing removes it.
  `@clean`, `@clean --volumes` and `@clean --all` do not touch it, and the
  cleanup of `pigeon-*-<name>` volumes does not match it. The cache is keyed by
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
  store: a release or an audit build uses `DEV_SCCACHE=0`. The stage gate
  (the milestone mode of `.forgejo/scripts/ci-job.sh`) follows that rule: its step
  environment forces `DEV_SCCACHE=0` and no caller value overrides it (the runner has no
  caller), and it refuses to start when a compiler wrapper or a rustc flag reaches the
  container, so the gate compiles from source. The gate probes assert both (the
  planted `DEV_SCCACHE=1` and the planted `DEV_DOCKER_ARGS` are refused).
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
- **Mutation and negative controls never use the cache.** They run through `./dev`
  with `DEV_SCCACHE=0` (and a throwaway `DEV_VOL_TARGET` when they are not the
  gate run): `DEV_SCCACHE=0 DEV_VOL_TARGET=pigeon-<name>-mut ./dev cargo test ...`.
  `just mutants` refuses a non-empty `RUSTC_WRAPPER`
  or `CARGO_BUILD_RUSTC_WRAPPER` ("Group-run mutants").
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
  removes the volume, then runs
  the same assertions on five planted-bug copies (flags dropped, `@clean`
  removing the volume, `DEV_SCCACHE=0` ignored, incremental left on, an
  unchecked cap) and requires each to be caught.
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
| System `python3` (Debian 12) | 3.11.2 | The standard library only. This is what `just flows` and `tools/refactor/` run on, so those scripts must not import anything else (there is no PyYAML, for example) |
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
version and both together). The scan is the recipe `shellcheck-scan` of the `justfile`: it reads
the files that `git ls-files --cached --others --exclude-standard` lists under `dev`, `e2e/` and
`tools/` (tracked files, and untracked files that git does not ignore, so a new script is scanned before
it is added), keeps those named `*.sh` or `*.bash` or whose first line is a shell shebang, and runs `shellcheck` over them at the
severity style and up. Sourced files are followed
(`--external-sources --source-path=SCRIPTDIR`); a library without a shebang
carries `# shellcheck shell=sh` (or `bash`) on line 2.

- A finding is fixed, or silenced on the line above the command it concerns:
  `# shellcheck disable=SC2086 # why`. A `disable=` before the first command of a
  file would silence the whole file, so the stage refuses it.
- Not scanned, by exact path (the `:(exclude)` pathspecs of the recipe): `tools/flows/fixtures`, `tools/guards/fixtures`
  (test data for other checkers), the maintainer-only tool folders that are not shipped in this repository (the list
  of `tools/guards/reuse-lint.sh`), `e2e/artifacts`, `e2e/.cache`
  (generated), and what git ignores (`node_modules` and `target`). A script anywhere else
  is scanned and fails the stage.
- An empty list fails (no script found is not a pass), and so do a failing `git` call and a missing
  `shellcheck`.
- The recipe then runs the scan of the shell scripts for a reader that stops early (`tools/dev/shell-pipes.sh`, its
  self-test `tools/dev/shell-pipes-selftest.sh` first). The scripts are `tools/dev/**/*.sh`
  and, when present, the scripts of the maintainer's untracked tool folder (found by path, not by `git ls-files`: the folder is gitignored, a clean checkout
  has none and a link that does not resolve is refused). `shell_pipes.py` reads them with a small shell lexer
  (`shell_lexer.py`), so quotes, `$(...)`, here-documents and comments are read as the shell reads them, and holds two
  rules, because under `pipefail` a reader that stops early kills the writer of a pipe and a match reads as no match:
  every grep that stops at its first match (`-q`, `-l`, `-L`, `-m` and their long forms) names its input (a file, `<` or
  `<<<`); every function that reads a pipe (after a `|`, or in the body of a group, loop, `if` or `case` that follows
  one, unless the call has a `<` redirect of its own) is on the reviewed list in `shell-pipes.sh` with a drain proof in
  the self-test, and a listed function that is no longer piped into is refused. A text the scan cannot read to its end
  (an unterminated quote or substitution, a nesting deeper than the limit, a shell that reads its script from input) is
  a problem, never a pass.
- Negative controls: `tools/dev/shellcheck-selftest.sh` runs the recipe on a scratch git repository and plants a bad
  script under each excluded path and in an ignored folder (not reported), under a new tracked path and as an untracked
  file (reported), in extensionless files with an `env bash` and a `/bin/sh` shebang (reported), in a python file with a
  shell shebang on a later line (not scanned), and a file-wide `disable` (refused) next to a `disable` directly above its
  command (accepted). Run it alone with `./dev bash tools/dev/shellcheck-selftest.sh`.

## Third-party notices

The products (`pigeon-node`, `pigeon-cli`, `pigeon-client`) carry the licence texts that their MIT, BSD and other
dependencies require to travel with a binary. Each has one generated file: `notices/pigeon-node.txt`,
`notices/pigeon-cli.txt` and `notices/pigeon-client.txt`. A file lists, section by section, every licence text and the
crates that carry it, for the whole dependency closure of the package (normal and build dependencies, no dev
dependencies) on `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (ADR 0020 section 3.2). The file of the client
covers `aarch64-apple-darwin` and `x86_64-apple-darwin` too: its entry in `PAC_NOTICES_PACKAGES` names its targets, and
cargo-about reads the macOS crates from the registry cache without building them, so the file is made on Linux. Build
dependencies are in because the C code of SQLCipher and OpenSSL (`sqlcipher-src`, `openssl-src`) is compiled into
`pigeon-cli` and `pigeon-client` as a build dependency of `libsqlite3-sys` and `openssl-sys`; crates that only build are
listed too, which is harmless. The files of these two hold the Zetetic BSD-3-Clause text of SQLCipher and the OpenSSL
text; all three hold the AWS-LC notices. Nothing is written by hand: `about.toml` is the configuration, `about.hbs` the template, cargo-about the
generator (pinned in `tools/dev/Dockerfile`).

- **Regenerate** with `./dev just notices` after every change of `Cargo.lock` (a crate added, removed or bumped), after a
  change of the dependencies or features of a product (a feature can bring in a crate that `Cargo.lock` already has), after a
  change of `about.toml` or `about.hbs`, and commit the files. `./dev just notices-check` fails, naming the file, when a
  committed file differs from what cargo-about generates now; it runs in the `product` stage, and as the stage
  `notices-check` for a change that reaches only the client, so `just ci` and the gate run hold it.
- **Offline and locked.** The generator runs with `--frozen`: no request to a licence service, and the lockfile cannot
  change. It reads the crate sources from the cargo registry cache, so it needs the same cache as `just deny offline`:
  every package of `Cargo.lock` for every target (`cargo metadata` wants them all, also the Windows-only crates). On a
  fresh registry volume run `cargo fetch --locked` first. A run takes about 16 s in a container on a warm volume.
- **Images.** The root `Dockerfile` copies `notices/pigeon-node.txt` to
  `/usr/share/doc/pigeon-node/third-party-notices.txt` and `e2e/cli/Dockerfile` copies `notices/pigeon-cli.txt` to
  `/usr/share/doc/pigeon-cli/third-party-notices.txt`, one `COPY` each in the last stage. `.dockerignore` lets the two
  files into the build context; a missing file or a missing `.dockerignore` line fails the image build.
- **What the check compares.** (1) The three files with a fresh generation. (2) The required texts
  (`PAC_NOTICES_REQUIRED`: a section of the file that lists the crate and holds the text), which hold the `clarify`
  entries of `about.toml`: Zetetic and OpenSSL in the files of `pigeon-cli` and `pigeon-client`, AWS-LC in all three; and `objc2-app-kit` in the
  file of the client, so that it cannot lose the macOS targets. A `clarify` entry carries the
  checksum of the licence file it reads, so a version bump of `sqlcipher-src`, `openssl-src` or `aws-lc-sys` fails the
  generation until the new files are read. (3) `about.toml` against `deny.toml`: `accepted` equals `[licenses] allow` and
  each per-crate `accepted` table equals one `exceptions` entry of the same crate (today `sqlcipher-src`: `blessing` and
  `WTFPL`), as sets. `deny.toml` stays the policy and `cargo deny` the gate; `about.toml` never widens it. The order of
  `accepted` is cargo-about's priority (MIT and BSD first, because their text carries the copyright line) and is not
  compared.
- **Expected messages.** For `pigeon-node`, cargo-about warns `config found for a crate not present in the graph` for
  the tables of `sqlcipher-src` and `openssl-src`, which it does not link; for each package it also warns for the
  crates that only another one links. The warning is not hidden.
- **What gets printed.** A crate that ships a licence file or a licence header has a `clarify` entry in `about.toml`
  (20 today: `dpi`, `type-map`, `aws-lc-rs`, `rcgen`, `libm`, `protobuf-parse`, the twelve `libp2p-*` crates, `multistream-select` and
  `rw-stream-sink`), and its section holds the text and the copyright holders that the package itself ships. A crate
  without such a file gets the canonical text of the licence it declares, with the template line
  `Copyright (c) <year> <copyright holders>`, and its manifest `authors` in brackets name the copyright holders. For
  the node and the CLI that is 14 crates: 12 ship no notice at all (`asn1-rs-impl`, `base256emoji`, `base45`, `const-str`,
  `futures-bounded`, `if-watch`, `match-lookup`, `prost-codec`, `netlink-packet-core`, `netlink-proto`, `netlink-sys`,
  `rtnetlink`), and two (`yamux`, `yasna`) ship a copyright line with a pointer to a licence file that the package
  leaves out. The client adds 42, which ship no notice at all: the `dioxus` family with its helper crates, the `objc2`
  family with its helper crates, `dlopen2`, `dlopen2_derive`, `fluent-langneg` and `intl_pluralrules`. Eight of all these crates name no author in the
  manifest either, so the file names no holder for them: `base256emoji` and `futures-bounded` in all three files, and in the
  file of the client also `dioxus-html-internal-macro`, `objc2-app-kit`, `objc2-core-foundation`, `objc2-core-graphics`,
  `objc2-foundation` and `objc2-web-kit`. A git fetch of a text is a request to an external service and is not made.
- **A new package.** After each regeneration, take the crates that are new or bumped from the `Used by` lines of
  `git diff notices/` (not from `git diff Cargo.lock` alone: a feature adds a crate to a file without a change of the
  lockfile). Read the package directory of each in the registry cache for a `NOTICE` file, whatever its licence: a crate under Apache-2.0 alone
  has a section of its own with no template line, so the section below does not find its `NOTICE`. cargo-about does not
  collect `NOTICE` files (Apache-2.0 section 4(d)); none of the closure ships one today, and a new one needs a
  `clarify` entry (path, `license`, `checksum`) or the section silently omits it. Then read the `Used by` list of the
  section that holds the template line (`rg -n '<year> <copyright holders>' notices/`): a crate that is new in it gets
  its licence file and licence header read, and a `clarify` entry (with `start` and `end` for part of a file) when it
  finds one. The Windows bundle, the SBOM and the release signatures come later.

## Second list of known security holes: osv-scanner

`cargo deny` reads the RustSec database only. GitHub publishes advisories that RustSec does not have, for example
three for `yamux` releases before 0.13.10. The database of osv.dev holds both lists, and `osv-scanner` compares it with
the lock files. This is done by hand on the host, once per milestone, at its security review, and not in every change:
no recipe and no gate runs it.

There are two container runs, so that no file of ours is ever in a container that has a network:

- **Run 1** has a network. It sees an empty folder for the database and a stub lock file with one old public package,
  `yamux` 0.13.1, and downloads the database. The request holds the name of the ecosystem (`crates.io`) and the name
  and version of the tool, never a package name. This run is also the control that the scan finds something: the stub
  has three known holes that only GitHub lists.
- **Run 2** has no network. It reads that database and our lock files, all read-only.

Never leave out `--offline`: without it the tool sends the name and version of every package to `api.osv.dev`, and
`--offline-vulnerabilities` alone does not switch off every request. Never add `--call-analysis`: this version does not
switch it off for `--offline`, and it builds the code.

Run 1, in `bash` from the repository root:

```sh
IMAGE='ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde'
SOURCE='source = "registry+https://github.com/rust-lang/crates.io-index"'
OPTIONS=(--rm --init --memory 1g --read-only --cap-drop ALL --security-opt no-new-privileges
  --user "$(id -u):$(id -g)" -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db)
WORK="$(mktemp -d)"; mkdir "$WORK/stub" "$WORK/download"
printf 'version = 4\n\n[[package]]\nname = "yamux"\nversion = "0.13.1"\n%s\n' "$SOURCE" > "$WORK/stub/Cargo.lock"
docker pull "$IMAGE"

timeout -k 10 300 docker run "${OPTIONS[@]}" --name pigeon-osv-download \
  --mount type=bind,source="$WORK/download",target=/db \
  --mount type=bind,source="$WORK/stub",target=/in,readonly \
  "$IMAGE" scan source --offline --download-offline-databases --lockfile /in/Cargo.lock > "$WORK/run-1.txt" 2>&1
code=$?; cat "$WORK/run-1.txt"; echo "run 1: exit $code"

[ "$code" = 1 ] && [ -s "$WORK/download/osv-scalibr/crates.io/all.zip" ] &&
  grep GHSA-3999-5ffv-wp2r "$WORK/run-1.txt" && grep GHSA-4w32-2493-32g7 "$WORK/run-1.txt" &&
  grep GHSA-vxx9-2994-q338 "$WORK/run-1.txt" &&
  mv "$WORK/download" "$WORK/db" && sha256sum "$WORK/db/osv-scalibr/crates.io/all.zip"
```

Run 1 is good when it exits 1, names the three advisories and leaves a database file that is not empty (the tool says
nothing when it cannot write the file). Only then does the last command give the folder the name that run 2 mounts, so
run 2 does not start after any other answer. The tool has no time limit for the download; `timeout` ends the run after
five minutes with exit 124.

Run 2, in the same shell:

```sh
for lock in Cargo.lock fuzz/Cargo.lock tools/guards/Cargo.lock tools/dev/selftest/Cargo.lock; do
  mkdir -p "$WORK/locks/$(dirname "$lock")"
  sed '/^version = "/{n;/^source = /!s|^|'"$SOURCE"'\n|;}' "$lock" > "$WORK/locks/$lock"
  echo "$lock: $(grep -c '^\[\[package\]\]' "$lock") packages"
done

docker run "${OPTIONS[@]}" --name pigeon-osv-scan --network none \
  --mount type=bind,source="$WORK/db",target=/db,readonly \
  --mount type=bind,source="$WORK/locks",target=/in,readonly \
  --mount type=bind,source="$PWD/.config/osv-scanner.toml",target=/osv-scanner.toml,readonly \
  "$IMAGE" scan source --offline --config /osv-scanner.toml \
  --lockfile /in/Cargo.lock --lockfile /in/fuzz/Cargo.lock \
  --lockfile /in/tools/guards/Cargo.lock --lockfile /in/tools/dev/selftest/Cargo.lock > "$WORK/run-2.txt" 2>&1
code=$?; cat "$WORK/run-2.txt"; echo "run 2: exit $code"
```

Run 2 is good when all three hold:

- **It exits 0.** Exit 1 is a finding, 127 an error (a missing database too), 128 no packages. Judge by the exit code,
  never by the text: without a database the tool still prints "0 known vulnerabilities".
- **The output has no line "has unused ignores".** The tool only warns about an accepted finding that matches nothing
  any more; the entry has to go.
- **The number after "found" is the number of packages that the loop printed**, for each of the four lock files.

Write down the exit codes, the four numbers, the date and the sha256 of the database file.

**The `sed` line.** A patched copy in `vendor/` is a path package, and its row in `Cargo.lock` has no `source` line.
Version 2.7.1 reads such a row; from 2.8.0 on the tool skips it and says nothing. So run 2 reads copies of the lock
files in which every row has the crates.io source line; the lock files themselves do not change. With 2.7.1 the number
of packages is the same without the `sed` line, so it does not prove that the line works; from 2.8.0 on it does.

**A finding** is a vulnerability until somebody has read the advisory and looked whether our code reaches it. An
accepted one gets an entry in `.config/osv-scanner.toml`: the id, the reason and an end date not later than the next
milestone review. From the end date on (that day included) the scan reports it again, and every milestone review reads
each entry again before that date. An entry for a vulnerability or for unsound code needs a security review first.

**A new version of the tool** is the newest release that is at least 14 days old, pinned by version and digest. The
move past 2.7.1 matters: that version misses an advisory, without a word, when a range of git commits stands before the
range of versions (no crates.io record had one in December 2026). Before the new version counts, repeat run 1 and these
two controls with the options of run 2:

- An empty folder as the database: the scan must not exit 0 (2.7.1 exits 127).
- A copy of `Cargo.lock` with the `yamux` row changed from 0.14.1 to 0.13.9 before the `sed` line: the scan must exit 1
  and name GHSA-vxx9-2994-q338.

**What the scan does not see.** The six packages that come from git (libsignal and `spqr`) are compared by name and
version, not by commit. The Python packages of `tools/dev` are not covered. The tool compares versions and does not read
our changes in `vendor/`: a copy that carries a fix is reported until it moves to the fixed release, and a hole that a
change of ours opens is not found.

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

### Cold-start recipe (no impact on shared volumes)

Runs the whole flow from empty volumes, with names nobody else uses. The image
is shared and stays.

```sh
export DEV_VOL_TARGET=cold-tmp-target DEV_VOL_REGISTRY=cold-tmp-reg DEV_VOL_GIT=cold-tmp-git
./dev cargo --version                       # volumes are created empty on first use
(cd tools/dev/selftest && time ../../../dev cargo build --locked)   # cold: downloads + compiles
(cd tools/dev/selftest && time ../../../dev cargo build --locked)   # warm: much faster
./dev @clean --volumes                      # removes only the three cold-tmp-* volumes, no image
docker volume ls | grep cold-tmp || echo "no cold-tmp volumes left"
docker image inspect "$(./dev @image)" >/dev/null && echo "image kept"
./dev cargo --version                       # prints at once, no "building ..."
./dev @clean --volumes                      # that run recreated the empty volumes: drop them
unset DEV_VOL_TARGET DEV_VOL_REGISTRY DEV_VOL_GIT
```

Pass: the second build is much faster than the first, `no cold-tmp volumes left`
and `image kept` print, and `cargo --version` shows no `dev: building` line.
Any `./dev` call, even `cargo --version`, creates the named volumes again, so
the final `@clean --volumes` is part of the recipe. If a step fails midway, remove
leftovers with `docker volume rm cold-tmp-target cold-tmp-reg cold-tmp-git`.

## Group run: `just group-run`

The maintainer tests a set of changes (a group) once, with one fixed recipe and no script written for the run: a gate run.
`just group-run PS-<number> [PS-<number> ...]` runs the stages of the set in the order below, keeps going after a red stage (except a red stage of the fast stage, "Order, gates and the mutants" item 2, which
ends the run before any heavy stage), writes
every log into a new run directory and exits non-zero on any red, skipped or pending stage. It adds no check of its own: its
stages are the recipes of this file, `just mutants-scopes`, `just mutants-diff` and `just mutants`. A full run runs every test stage and every generated mutant scope in full. There is no `just`
on the host, so the recipe runs through `./dev`, in one container with one set of Docker arguments (`SCRATCH` is
`<worktree root>/scratch`, the folder next to every linked worktree, outside the repository):

```sh
SCRATCH=$(cd ../scratch && pwd)
mkdir -p "$SCRATCH/advisory-db-<name>" "$SCRATCH/group-runs" "$SCRATCH/mutants"
# Host step 1: the advisory database (the only call with a network; it writes that folder and nothing else), then the stamp.
# Host step 2: the gate run, the one fixed call. The steps are ONE shell line (joined by &&) in every run: the database of the
# run is the one this line just fetched, the stamp is the time of that fetch, and the recipe refuses a stamp older than 1 h.
DEV_VOL_TARGET=pigeon-target-<name> DEV_DOCKER_ARGS="-v $SCRATCH/advisory-db-<name>:/usr/local/cargo/advisory-dbs" ./dev cargo deny --locked fetch db \
&& date -u +%s > "$SCRATCH/advisory-db-<name>/fetched-at" \
&& DEV_WASM=1 DEV_SCCACHE=0 DEV_VOL_TARGET=pigeon-target-<name> DEV_SCRATCH="$SCRATCH/mutants" \
DEV_DOCKER_ARGS="--network none -e DEV_MIN_FREE_GB -v $SCRATCH/group-runs:/runs -v $SCRATCH/advisory-db-<name>:/advisory-db:ro" \
  ./dev just group-run PS-<number>
```

Why each part. `--network none`: the mutant stages must have no network, and one container serves every
stage, so the whole run has none; `cargo deny` cannot fetch the advisory database then, which is why host step 1 fetches it
before (chained in the same line, so a run never reuses an old database; the folder is the run's own, `advisory-db-<name>`, so two gate runs never share a fetch) and the recipe copies it into `$CARGO_HOME/advisory-dbs`,
copies only the `advisory-db-*` folders, prints the commit with its age and the age of the fetch stamp, and runs `just deny offline` (the
same three checks, `--offline`). `DEV_SCCACHE=0`: no compiler wrapper in any stage (the recipe
refuses one). `DEV_WASM=1`: the `wasm` and `secret-service` stages need the derived image.
`-e DEV_MIN_FREE_GB`: the floor the recipe checks before the mutants (`./dev` checks the disk only before the container
starts). `/runs`: the run directory has a home that outlives the volume. `DEV_SCRATCH`: the input of each change ("Per-card input"), read-only at `/scratch`.
Everything else is the environment of the session (`CARGO_BUILD_JOBS`). The recipe refuses before any stage, exit 2, a
container with a network, a compiler wrapper, no whole-number `DEV_MIN_FREE_GB`, no `/runs`, no advisory database, no wasm image, a
`CARGO_TARGET_DIR` other than `/target`, a change name that is not `PS-<number>`, a run directory that exists, and a stale database: no `fetched-at` stamp, a stamp that is not a number of seconds, a stamp older than 3600 s or more than 300 s in the future, a database whose newest commit is older than 604800 s (7 days), or no `advisory-db-*` folder. The stamp proves the fetch just ran; the commit age bounds a fetch that returned an old database.

The host steps are exactly these (the container has no docker socket and `/runs` is the only folder it can write besides
the volume): step 1 above; step 2 above; after a `docker kill` in the middle of a run, `python3 -I tools/dev/tree-hash.py <worktree>
<snapshot>` on the host, which must print the start value of the run (the recipe cannot print the end value of a killed run); and
`DEV_VOL_TARGET=pigeon-target-<name> DEV_SCCACHE=0 bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<name>` when the summary prints
`HOST-STEP-PENDING` (below), whose last line goes into the gate report; the census step, `bash tools/guards/key-bans/census.sh due
<merge base>` and, when it exits 0, `census.sh run` and `census.sh selftest`; and after it the public-API rows of the key adapter, `bash
tools/refactor/public-api.sh --keys due <merge base>` and, when it exits 0, `--keys rows` and `--keys plants` (a `due` that exits with
anything but 0 or 1 is a red step). The last two may run beside the gate run. Run `tree-hash.py` on the host just before each of these steps and after the last two: it must
print the `tree hash at start` value of the run, or the step tested another tree. Remove `pigeon-target-<name>` when
the change has landed.

**The e2e host step.** A gate run whose diff selects the Docker flows prints
`e2e=1 (<first path>) runners=<all|client>` on its `select` line, then `select: the e2e host step is required (runners=<all|client>): start it now, beside this run`, and ends
`HOST-STEP-PENDING: e2e, runners=<all|client>` with exit 1. It is not green until this step has run on that tree and exited 0. The gate run has no
docker socket, so the step runs on the host, from the root of the linked worktree. The gate job (`.forgejo/scripts/ci-job.sh`) starts it
by itself, beside the gate run, once the run's summary shows `PASS fast-clippy`, together with the host checks. A run that is red before that starts neither; a run with no such stage (no crate in the diff) runs them after it. The command is `run_e2e_host_step` in the same
script, the one place where it is written. It takes the run name (`psNNN`), `HASH`, the `tree hash at start` value of the run, and the scope of the runners (`all` or `client`).

Which flows run. By default every runner (below). A diff that reaches only the desktop client runs only F34 (`e2e/flows/f34_client_chat_backend`), the one flow that runs `pigeon-client`; the other flows drive `pigeon-node`, `pigeon-cli` and the `pigeon-libp2p-client` example and test, and none of them links `pigeon-client`. The selector proves it with two `cargo tree` closures read on each run: the shipped closure (`-p pigeon-node -p pigeon-cli -p pigeon-libp2p-client`) and the closure of `pigeon-client` alone. A changed path selects the client scope only when it sits in a workspace member of the second closure that the first does not hold (`apps/client` source, tests and assets, never a build shape); the scope stays `client` only when no other path selects the host step. A path in the shipped closure (a crate that `pigeon-client` shares with the node or the cli, `crates/node` itself), `Cargo.lock`, a manifest or build script, `Dockerfile`, `vendor/`, `e2e/`, `tools/dev/`, the `justfile` or any path no row names selects every runner, as does an unknown closure (either `cargo tree` fails, is empty, lists a malformed workspace line, or lacks its root: `crates/node` and `crates/cli`, or `apps/client`), an empty changed set and an unreadable path: the selection fails closed and never narrows on a doubt. No selection by file type: a CSS file or an asset under `apps/client` is a path of the client member like any other, and the closure, not its extension, decides. The scope reaches the step through the `runners=` word of the `select:` line of the summary, read by `e2e_scope_of` in `ci-job.sh`: only the exact word `client` on the one and only select line narrows, a missing, edited or repeated line is every runner. The gate of a milestone always runs every runner. In the client scope the step runs F34 alone and holds the lock for the length of one flow.

What it does and why. `flock` on one lock file in the git common directory, the same for every checkout of the repository (a linked
worktree and the main checkout of a gate alike): one e2e on the daemon at a time (fixed project, network, subnet and DHT address); a second
step waits for the lock and never shares or skips. The step takes the lock once and holds it for all its runners; it waits for nothing else, never for the container of the gate run. It checks the tree hash at its start and at its end. The step refuses, exit 1, when `../scratch` or the artifacts folder is missing. Every runner runs, by glob, with no name list and no
skip list, each exactly once (scope `all`): the harness (skeleton, F01, F08a), then each `e2e/flows/*/run.sh` (F04, F05, F06, F09, ...; the own entries of F01 and F08a are named `solo.sh`, so the glob never lists them, and the harness ends red when F01 or F08a, or the result file of its last canary scan, is missing in a real-mode run: `ck_flows_ran` in `e2e/harness/checks.sh`), in glob
order except that F06 (`f06_link_device`) comes last. The order is one pure function, `gs_e2e_runner_order <runner>...` in `tools/dev/guards-select.sh` (the scope is the variable `GS_E2E_SCOPE`, never an argument, because `ci-job.sh` is read from the base commit and calls it with runners only: `client` keeps only the F34 runner, unset or any other value keeps every runner, and the step refuses, exit 1, when it keeps none), which the command sources (the
runners are tree scripts that run on the host already: no new trust) after the start hash check; the step prints `e2e host step: scope <scope>, runners <n>: <names>` before the first
runner, and a tree with no F06 folder is not an error and drops no runner. F06 comes last, when the
gate run beside it is most often over; its bound is 720 s (`.config/nextest.toml`).
`env -i` with an allow list: a runner gets no variable of the maintainer's shell, so nothing narrows or bends the run (`E2E_SKIP_BUILD`,
`E2E_ALLOW_STALE_IMAGES`, `E2E_NODE_MODE`, `E2E_NODES`, `E2E_KEEP`, `E2E_CAPTURE_GRACE`, `E2E_HEALTH_DISABLE`, `E2E_DHT_*`, `E2E_SUBNET`,
`E2E_RUN_ID`, `CANARY_ORACLE`, `PIGEON_NODE_IMAGE`, `TMPDIR`, a stray `DEV_*` other than the one kept below, and every other name stay out). Kept: `PATH` (the tools) and `HOME`
(the Docker client configuration and the `./dev` home); `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG` and `XDG_RUNTIME_DIR` when set (the
way to the daemon); `DEV_MIN_FREE_GB` and `CARGO_BUILD_JOBS` when set (the session's disk floor and build cap for the `./dev` calls of the runners,
never lower or wider than the session's); `DEV_SCCACHE` when set (the compiler-cache switch of the same `./dev` call: the stage gate sets 0 there, so the builds of those flows compile from source; unset leaves the default of `./dev`, on). Each runner builds its images from the tree and checks the inputs digest. The values the step sets are the
variables of the command itself. The private tags (`pigeon-node:psNNN-e2e`, `pigeon-cli:psNNN-e2e`, the sidecar and tool images) and the container prefixes
(`pigeon-psNNN-<flow>`) keep the images and containers of two trees apart. The image builds have no shared target cache (the
`/build/target` BuildKit cache mounts, shared by every checkout through a fixed id, let cargo reuse crates another tree compiled and gave a
false green), so each build compiles the dependency closure of its own tree in its layer; only the content-keyed registry and git download
caches are shared. A build after a source change compiles the whole closure: measured on the 16-thread dev box, 2.0 minutes for the node image at 4 cargo jobs (the cli image builds with 8). The F09 tool image starts from the builder stage of the cli image (tagged `pigeon-psNNN-f09-tool:builder` by the F09 runner, which removes the tag in its own cleanup), so its own cargo call compiles only what the cli build did not. The artifacts (logs, pcap, snapshots) go to `scratch/e2e-psNNN/`, never into the tree. The
step only reads the tree: the hash at its start and end must both equal `HASH`, or the step is void and exits 1 (any edit of the tree during the
run voids it, and so does one after). The evidence for the gate report is, per runner, the `exit` line (its last log line) and the
`built from this tree (inputs sha256` or `building` line: never a full log. Every runner gets the volume
`pigeon-<name>-e2e-other`, which no gate run uses: a runner that builds `/w` through `./dev` (every flow of `e2e/harness/sdk_flow.sh`: F06, F07, F29, F30, F31 and F34) would otherwise
recreate `/target/prebuilt` or swap test binaries on the volume of a mutant scope and give a false verdict, or leave output of the compiler cache in it.
A red runner is a red step, and the gate run it belongs to is red: rerun the gate run (never one runner alone); an edit of
the tree needs a new gate run. When the gate run ends red, the job stops the host checks at once and the runner loop (no further runner starts, the running one
ends with its own teardown) and waits for that runner, bounded at 15 minutes. Afterwards remove the images `pigeon-node:psNNN-e2e`, `pigeon-cli:psNNN-e2e`,
`pigeon-secret-service:psNNN-e2e`, `pigeon-psNNN-f09-tool:e2e` and, after a step killed before its trap ran, `pigeon-psNNN-f09-tool:builder` (the F09 runner removes that tag itself; the stale sweep removes no image) with the volumes `pigeon-target-<name>` and `pigeon-<name>-e2e-other`. The gate runs the same command;
`just e2e` and each `run.sh` alone take no selector and run what they run.

Anything that creates a container from a cli, node or tool image beside a run (a hash check with `docker create`) uses `docker rm -v`, and every `docker run` uses `--rm`: the images declare `VOLUME`, so a `docker rm` without `-v` leaves anonymous volumes, and the harness of a run in its step fails on a new dangling volume. Check `docker volume ls -qf dangling=true` afterwards.

A cancelled or killed step (no trap ran) never turns the next one red: the harness runner (`e2e/harness/run.sh`, `stale_sweep` in `e2e/harness/stale.sh`) first
removes the containers, volumes and networks that carry the compose label of its fixed project `pigeon-e2e` or that are named by the prefixes of the harness (`pigeon-e2e-`,
the F01 and F08a prefixes, `pigeon-skeleton-`, `pigeon-pcapread-`), and does the same in its exit trap (not with `E2E_KEEP=1`). Every list carries one of those
filters; nothing else on the daemon is touched. Its cases and planted-bug control are the group `stale_sweep` of `e2e/harness/selftest.sh`. The sweep assumes one
e2e run at a time on the daemon, as the step's lock already guarantees: a second harness run started by hand beside a running step removes the stack of the step.
The runners of the single flows (`e2e/flows/f01_create_identity`, `f04_unlock_with_factor`, `f05_change_password`, `f06_link_device` (through its `flow.sh`, which `f07_revoke_device` shares), `f08a_recover_identity`,
`f09_verify_fingerprint`) call `stale_sweep - <their prefix>` before their preflight and in their exit trap, so a flow run by hand after a killed run starts clean.

### Per-card input

A change supplies its paths, whether it needs the daemon pass and its acceptance rows and nothing else: no script, no stage list and
no mutant scope (the generated scopes are computed from the diff, "Group-run mutants"). The place is fixed:
`<worktree root>/scratch/mutants/PS-<number>/` (mounted read-only at `/scratch/PS-<number>/`). The recipe copies the folder into
`<run>/input/PS-<number>/` before anything runs, reads only the copy, refuses a link or a special file, refuses a hand mutant input (`hand.list`, `hand-daemon.list` or a
`patches/` folder: the run has no hand stage) and prints the sha256 of every file. A named change with no folder, or a
folder with no `card.list`, is refused at the preflight, never run as "no daemon". The maintainer or the security reviewer writes `card.list`, and the review of the change
records its sha256. The reviewer matches the `scope:` lines that the run prints (one per package that owns a changed `.rs` file, with its test package: the package itself) and the
`mutants listed:` count of each against the packages of the diff of the change.
The path record of a change (`nogit:<p1>,<p2>`), kept by the issue tracker, is the only source of `paths.list`; nobody writes the file
by hand. `bash .forgejo/scripts/ci-submit.sh <worktree> PS-<a> ...` reads each record from the issue tracker (read-only) and writes
`<worktree root>/scratch/mutants/PS-<a>/paths.list` from it, replacing any file there; `STUDIO_CI_PATHS_ONLY=1` writes the files and stops before
any push, which is the way to prepare a run by hand and the check that the record covers the tree. An entry that ends in `/` becomes the files under it that the tree changed, a deleted file and an untracked file
included; an exact entry stays. The script refuses, before any push and before any write, an issue tracker that does not answer or does not know the change, a change with no
record, a record that is not `nogit:` and a comma list or that holds a newline or another control character, an entry the grammar below refuses, an entry that names a path outside the worktree (an absolute path, a `..`
component, a link that leaves it) or a file or folder that is not in it, a folder entry without the trailing `/`, a record that names no file of the worktree, a change folder under `scratch/mutants` that is a link, a change named twice, and a changed
or untracked file of the worktree outside the union of the records, naming each such file. After the lists are written and before the push it runs the subcommand `sync` of `tools/dev/product-artifact-check.sh` of the submitted worktree, on that worktree,
and refuses, with its output, a gated item that the marker list does not name; a worktree without that script is refused too. `card.list` is not derived from anything (above). The script prints the sha256 of each
`paths.list` it wrote to the maintainer's terminal; the maintainer keeps that line with the review of the change, and the reviewer matches it against the sha256 that the run prints. The container cannot reach the issue tracker, which is why the
script writes the file on the host before the run; its self-test is `tools/dev/ci-submit-selftest.sh`.

| File | Content |
| --- | --- |
| `paths.list` | Required. The change's own paths, one entry per line: an exact file, or a folder ending in `/`, of the characters `[A-Za-z0-9._/-]`. Refused (a red `select` stage that halts the run): a missing file, no entry, an empty line, an absolute path, a `.` or `..` component, `//`, a glob character `*?[`, whitespace, a carriage return, a NUL byte, any other character, a duplicate. The admitted set is the union over the changes of the run; a changed path outside it refuses the tree ("What the diff selects") |
| `card.list` | Required: exactly one of the rows `none` and `daemon`, and any number of `accept` rows. `none`: the change has no code whose killers need the Secret Service (a change without product code carries only this row). `daemon`: the change touches code whose killers need the Secret Service, so every generated scope whose test packages hold a daemon test gets a second, daemon pass on the same diff (below); the run is red when a `daemon` change gets no daemon pass at all. A change names no mutant scope, path, package or filter: the scopes are computed from the diff of the whole set, and no row can narrow or widen them. `accept <id> <pkgs> <filter> <default\|ignored\|release-ignored>`: one acceptance row, nextest only (`--run-ignored only` and `--release` for the other two modes), a gate stage. `#` lines and empty lines are ignored |

Grammar (closed, the regexes of the recipe; no row text reaches `eval` or `sh -c`): `id` is `[A-Za-z0-9._-]{1,64}`; `pkgs` a comma list of `pigeon-<dir>`; `filter` one nextest
filterset without whitespace. Any other row, a change with both `none` and `daemon` (or neither), and a second `daemon` row are refused at the preflight, one line each, before any stage.
The daemon pass of a scope is a literal in the recipe, never per change: `MUTANTS_RUN_IGNORED=only`, the test set of the Secret Service stage
(`ms_daemon_filter` reads the one `SS_FILTER` of `tools/dev/secret-service/run.sh`) and `CARGO_TARGET_<TRIPLE>_RUNNER=/w/tools/dev/secret-service/session.sh`; its one
test at a time is the `daemon` row of the thread table ("Test threads of a gate run" below). The daemon pass adds to the default pass, it never replaces it: both run on
the same diff and a mutant is red only when neither pass killed it (`ms_join`, "Group-run mutants"), so a plain test still kills what it reaches and a daemon test kills
what only the Secret Service reaches. The daemon pass tests only the mutants that the default pass of the same run did not kill (`survivors` below). Which packages get a daemon pass is computed, not chosen: the scopes whose test packages hold at least one test of the daemon filter.

### Several changes in one run

`just group-run PS-<a> PS-<b> ...` (and `bash .forgejo/scripts/ci-submit.sh <worktree> PS-<a> PS-<b> ...`) tests the changes of one linked worktree
once: one selection over the union of their paths, one build, one test pass, one set of lanes, then the own scopes of each change. The run
costs the shared stages once, so a batch costs far less than the sum of its changes (the measured batch is in "Where the time goes"). The
rules that keep it honest:

- The tree is the base plus the diffs of the changes together; a changed path that no change lists is refused (item 1 above), and a path that
  two changes list is one path in one tree: changes in a batch have non-overlapping paths. Changes that live in different worktrees are not
  one batch: the run reads one tree, so the maintainer first brings the changes into one worktree (`git merge --ff-only` of the stage
  branch and the own commits of the changes, never a copy).
- **A red stage names its change or its changes.** After the ledger the run prints one line per change, `card PS-<a>: GREEN in every stage` or
  `card PS-<a>: RED: <stages>` (the `CI-CARD` lines of `.forgejo/scripts/ci-job.sh`). A stage whose name holds a change name (`accept-PS-<a>-x`, `sweep-PS-<a>-x`) is that change's; a mutant stage is named after its package
  (`mutants-pigeon-store` the verdict, `pass-pigeon-store` and `pass-pigeon-store-daemon` the passes, `tar-pigeon-store`), judges the one tree and belongs to every change. A red `card-review` belongs to the changes whose packages
  or dependents hold a failing test: the run reads the failing tests from the log, takes the closure of each change (the packages that
  its own paths select by the class table, plus every dependent, through `cargo tree`), and implicates every change on any doubt (a test
  that no closure holds, an always-on test, a failure that the log does not name, a count that differs from the nextest summary). Every other red stage
  (the sweep, the guards, `deny`, the crate tier) belongs to every change, because it judges the one tree. The per-change line is an index into
  the ledger and never a second verdict: the exit status and the line `group-run: GREEN` are those of the whole run, so a change is accepted on a green
  run of its own batch, or on a later run of the changes that were red.
- The per-change lines tell the maintainer which change to send back and which stages to read; they do not turn a red run into evidence. A run is evidence
  only when it is finished, read-only and green ("Run directory and summary"), so the changes that were green in a red batch need a green run
  of their own: the maintainer runs them again without the red change (one batch run, which costs far less than one run per change).

### Test threads of a gate run

The nextest test threads of a stage are a standard nextest parameter (`--test-threads`, or `NEXTEST_TEST_THREADS` for the runs that
cargo-mutants starts), and their values live in one table, `tools/dev/nextest-threads.conf`; `tools/dev/nextest-threads.sh` validates it
and answers for a mode (the justfile holds no thread number). The table has two rows:

| Row | Value | Stages |
| --- | --- | --- |
| `default` | 16 | every stage that is not a daemon pass: the crate-tier test pass (`card-test`), the acceptance rows (`_group-accept`), every default mutant pass |
| `daemon` | 1 | every daemon pass |

16 is the thread count of the host. The thread probe ran five crates at 8 and at 16 and the sets of caught, missed, timeout and unviable mutants
were identical, so the value changes no verdict for a scope that runs alone. A test with a time bound that fails only under load would print a `FAIL` line on a live mutant and count as a kill,
so the load stays the probed one: scopes, and parts of one scope, that run beside each other ("Scopes beside each other" and "Parts of a long scope" in "Group-run mutants") each get the value divided by the number of scopes that may run at once, never below 1 (16 for one scope, 8 for two,
5 for three); a serial pass keeps the table value. The `test-threads = 8` of `.config/nextest.toml` is the default of a bare `cargo nextest run` only: a gate stage always passes the value of this table, and
the memory-heavy tests stay capped by the test groups of that file. One value for every crate, so no scope waits on the
lowest value of its crates and a change of the value is one line.
The table grammar is closed: `default <n>` (a number from 1 to 99 without a leading zero) and `daemon 1`, each key once; any other row, a repeated key or a missing row is a refusal, and `just group-run` refuses to start on an invalid table.
Where the value goes: the crate-tier test stage (`card-test`) and the acceptance rows (`_group-accept`) pass `--test-threads` and print
it, so the flag wins over `.config/nextest.toml`; each mutant scope runs with `NEXTEST_TEST_THREADS=<value>` in its stage
environment, and `summary.txt` has one `threads <package>: <n> (mode ...)` line for each scope (the value after the division for a scope beside others). The `env -i` kept lists stay
without `NEXTEST_TEST_THREADS`, so a value set outside the container is stripped and never used. The stages `card-always-on` and
`card-doc-readers` name no crate and keep the `test-threads = 8` of `.config/nextest.toml`.
Self-test: `tools/dev/nextest-threads-selftest.sh` (a case per class, a planted
bug per rule, and the justfile wiring by its live text).

### What the diff selects

The crates and the extra stages come from the own diff of the changes: the diff of the linked worktree against `branch.<branch>.pigeonBase`
(tracked changes, deletions and mode-only changes included, plus untracked files, `.gitignore` honoured), read by the functions of
`tools/dev/guards-select.sh` that the recipe sources (`gs_group_changed_set` for the set and the refusals, `gs_group_path_class` for
the table below; the docker-free self-test runs the same functions, cases n1 to n10). The base is `pigeonBase` only, never
`refs/heads/main`.

**Refused, never widened.** The `select` stage is red and halts the run before the sweep, so no build stage
runs, when: `pigeonBase` is unset, set twice, not 40 or 64 lowercase hex digits, not a commit or not an ancestor of `HEAD`; `HEAD` is
detached; the diff cannot be read or is empty; any other reason of the guards selector to distrust the set (a `GIT_*` location
variable, an assume-unchanged, skip-worktree or unmerged index entry, a gitlink, an ignored file under `crates`, `apps` or
`tools/guards`, a shallow clone); a `paths.list` is missing or refused ("Per-card input"); or a changed path lies outside the paths
of the changes. Each foreign path is printed (`%q`) into `summary.txt`. Widening would test every crate because of a few stray paths, and dropping the foreign paths would test a tree other than the one
selected. A worktree takes `main` only by `git -C <worktree> merge --ff-only <stage branch>` followed by a new `pigeonBase`
(the new `HEAD`), never by copying files. A `cargo tree` that fails when everything is selected is a red `select` stage too.

**The table** (first row wins; a path that no row names selects everything and asks for the host step cross-ns):

| Path | Selects |
| --- | --- |
| `crates/<x>/...`, `apps/<x>/...` | the package `pigeon-<x>` for the crate tier and `ci-crate-review` (their closure comes from `cargo tree`) |
| `tools/guards/fixtures/clippy-bans/planted.txt` | the package `pigeon-crypto` (its test `clippy_disallowed` reads it) and the families of `guards-card` that read it (the guard tool's self-tests and scan). No full `just guards` and no `just ci-selftest`: no script of `ci-selftest` reads it, and no recipe calls `tools/guards/key-bans/generate.py`, which rewrites it. `just shellcheck` runs through the `tools/...` row |
| `deny.toml` | the package `pigeon-cli`, whose closure runs the stage `product` (`notices check`: `about.toml` must equal `deny.toml`, and the checker's self-test copies the real file), `just guards` and `just ci-selftest` (the guard tool's `deny_*` tests and the checker self-test read it); `just deny offline` and `reuse` run in every run. No `just clippy` of all members, no `fuzz-check` (the fuzz harness reads `fuzz/deny.toml`), no secret-type compile-fail run, no cross-ns or e2e host step. A look-alike path (`deny.toml.bak`) selects everything |
| `.github/workflows/pages.yml`, `.github/workflows/probe.yml` (exact paths) | a document (`gs_group_document_row`): no crate, no e2e host step. `reuse` reads them (`REUSE.toml`); no local stage runs a workflow, since the runner reads `.forgejo/`. The run is `deny`, `reuse`, `flows` and the document readers. Any other path under `.github/` selects everything |
| the light kinds of `e2e/` (closed list, `gs_e2e_light_path` in `tools/dev/guards-select/paths.sh`): `e2e/README.md`, `e2e/flows.yaml`, `e2e/flows/<flow>/<name>.sh`, `e2e/harness/<name>.sh`, `e2e/harness/derive_oracle.py` | `just shellcheck` and the e2e host step, beside `deny`, `reuse` and `flows` of every run; with no crate also `just card-always-on` and `guards-card`, which runs the scan only. Readers: `flows` reads the first two and the flow folders, `shellcheck` the scripts, `reuse` the headers, the host step runs all of them; no image copies one, no script of `ci-selftest` and no self-test of the guard tool opens one. `derive_oracle.py` also selects the package `pigeon-libp2p-client`, whose test `f07_revoke_device` runs it. Any other path under `e2e/` selects everything: `e2e/cli/Dockerfile` (the `product` stage and `ci-selftest` read it), `e2e/compose.yml`, each Dockerfile and what it copies, `e2e/platform/`, a build shape, a deeper folder and every new kind of file |
| `tools/...` other than `tools/dev/` (`tools/guards/`, `tools/flows/`, `tools/refactor/`, and the maintainer's untracked tool folders) | `just guards` and `just ci-selftest`; with no crate at all the gates are `reuse`, `flows`, `just card-always-on` (the tests of `card_always_on`) and, unless `just guards` runs, `guards-card` |
| `fuzz/` (its own workspace) | no crate and no document: `just fuzz-check full offline` (row below), and as for `tools/guards/` with no crate |
| `docs/`, the private notes folders, `design/`, `LICENSES/`, and a `*.md` at the repository root | a build shape first (a file called `Cargo.toml`, `build.rs`, `.gitignore`, `rust-toolchain*`, `clippy.toml` or `.clippy.toml`, or any path through a `.cargo` folder; the list `gs_is_build_shape` of the guards selector): everything. Then `docs/adr/vectors/...`: the package `pigeon-crypto` (its tests read the frozen vectors at run time). Then a path that the guard-family table of the crate tier sends to `self-tests` (today `docs/adr/0004-crate-graph.md`, which the guard tool's test `adr_graph` reads; the table is read, never copied): no document, so a set of changes without a crate takes the no-crate gates of the `tools/` row (`reuse`, `flows`, `just card-always-on`, `guards-card`, which runs the self-tests for it). Anything else is a document: no crate. When every changed path is a document, the gates are `reuse`, `flows` (the registry, generated output, links, language, task ids, private paths) and `just card-doc-readers` (the rows R1 to R6 of "The tests that read a document"), beside `deny offline` and, when a `*.sh` changed, `just shellcheck`; no `guards-card`, no crate tier, no `ci-crate-review`, no node build, no host step |
| a `*.md` anywhere else (`crates/<x>/README.md` is the crate row; a guard or flows fixture under `tools/` is the `tools/` row; `e2e/README.md` is the row of the light kinds of `e2e/`) | no document: its own row, or everything |
| `tools/dev/...` | every workspace member and every extra stage below (the scripts of `tools/dev` are read by the wasm, secret-service, product and fuzz stages), `just clippy` |
| `*.sh`, `dev`, `justfile`, `tools/...`, `e2e/...` | `just shellcheck` |
| `fuzz/...`, `crates/platform/...` (all of the adapter crate: `keystore.rs` and its manifest too), `crates/secret-bus/...` (its bus leaf), every manifest and every other build shape (`Cargo.toml` anywhere, `build.rs`, `rust-toolchain*`, `clippy.toml`, `.cargo/...`: the features of `zbus` unify in the product workspace and the parity check needs them equal), and every path that selects everything (`Cargo.lock`, `tools/dev/...`, an unreadable or unnamed path) | `just fuzz-check full offline`: one trigger for the three targets, because `fuzz/` is one crate that all of them link (`gs_fuzz_for_path` in `tools/dev/guards-select.sh`; the `select` line shows `fuzz-check=0` or `fuzz-check=1`). A document, a crate other than `pigeon-platform` and `pigeon-secret-bus` and `tools/` outside `tools/dev/` select no fuzz run |
| `crates/crypto/...`, the members of its dependency closure (`crates/platform/...`, `crates/proto/...`, `crates/win32/...`), `docs/adr/vectors/...`, every build shape outside `tools/` and `fuzz/` (a manifest of any member, `build.rs`, `.gitignore`, `rust-toolchain*`, `clippy.toml`, `.cargo/...`), and every path that selects everything (`Cargo.lock`, `justfile`, `.config/nextest.toml`, `tools/dev/...`, an unreadable or unnamed path) | the compile-fail run of the secret types in the stage `card-review`: the gate run calls `ci-crate-review-crypto-ui`, which adds `package(pigeon-crypto) & binary(secret_types_ui)` (`card_crypto_ui` of the `justfile`) to `rdeps(<package>)`, so a manifest of a member outside that closure that switches on a feature of `pigeon-crypto` or `pigeon-platform` still compiles the cases (`gs_crypto_ui_for_path` in `tools/dev/guards-select.sh`; the `select` line shows `crypto-ui=0` or `crypto-ui=1` and the first path that set it, `%q`-quoted). The row only adds: `rdeps()` keeps selecting the binary for `pigeon-crypto` and the members it depends on, no stage subtracts it, and no argument or variable turns it off. Build shapes under `tools/` and `fuzz/` belong to workspaces of their own, which never build `pigeon-crypto` |
| the e2e host step (`gs_e2e_for_path` in `tools/dev/guards-select.sh`; below): `crates/<x>/...` and `apps/<x>/...` of a member in the closure of `pigeon-node`, `pigeon-cli` and `pigeon-libp2p-client` (`cargo tree --locked --offline -p pigeon-node -p pigeon-cli -p pigeon-libp2p-client -e normal,build,dev --target all`, read on each run by `gs_e2e_parse_tree`: a workspace line is one with a local path under `crates/` or `apps/`, a registry line or `vendor/yamux` is none), every build shape outside `tools/` and `fuzz/` (a manifest of `sdk-node` or `apps/client` too), `Cargo.lock`, `Dockerfile`, `.dockerignore`, `vendor/...`, `e2e/...` (the registry `e2e/flows.yaml` among them), every path that selects everything (`tools/dev/...`, `justfile`, `.config/...`, a `.github/...` file other than the two workflow files, an unreadable or unnamed path), an empty set, and every crate path when either `cargo tree` fails or lists no `pigeon-node` or `pigeon-cli` (or, for the client closure, no `apps/client`; closure unknown) | the host step "The e2e host step" above: the run prints `e2e=1 (<first path>) runners=<all|client> closure-members=<n>` and ends `HOST-STEP-PENDING: e2e, runners=<all|client>` with exit 1. Not selected (`e2e=0`): `tools/...` other than `tools/dev/`, `fuzz/...`, documents (`docs/...`, the private notes folders, `design/`, `LICENSES/`, a root `*.md`), `deny.toml` and the two `.github/workflows` files above, and a source file of a workspace member outside the shipped closure (`sdk-node`; `apps/client` too, see next). A source file of a member of the closure of `pigeon-client` that the shipped closure does not hold (`apps/client`) selects the host step with `runners=client` (F34 alone, `gs_e2e_client_only`) when no other path selects it. One union trigger serves the other flows (they all drive `pigeon-node` and `pigeon-cli`; F09 adds the example of `pigeon-libp2p-client`, F06 its test); no argument or variable narrows the runner set |
| the paths of `gs_cross_ns_for_path` in `tools/dev/guards-select/paths.sh` (`Cargo.lock`, `Cargo.toml`, `crates/*/Cargo.toml`, `apps/*/Cargo.toml`, `crates/secret-bus/*`, `crates/platform/*/cross_namespace.rs`, the three runner scripts), `crates/platform/src/keystore/secret_service.rs`, `crates/platform/src/keystore/secret_service/...`, `tools/dev/secret-service/...` | the host step cross-ns: the run ends `HOST-STEP-PENDING` and exits non-zero until it has run. The recipe sources the signed list from `guards-select.sh`; it adds the folders on the right, never narrows it |
| `tools/dev/Dockerfile` | the row of `tools/dev/...`, and `DOCKERFILE-CARD`: the run exits non-zero until the maintainer ran the full `just ci` and `just ci-selftest` on a volume created empty for that run |
| any other path (`Cargo.lock`, `justfile`, `.config/`, a Dockerfile, a path under `e2e/` that is no light kind, a `.github/` file other than the two workflow files, ...) | every workspace member, `just clippy`, `just guards`, `just ci-selftest`, `just shellcheck`, `just fuzz-check full offline`, and the host steps cross-ns and e2e (every run that selects every member ends `HOST-STEP-PENDING` twice) |

A diff of documents and a crate runs the crate tier of the crate and `ci-crate-review`, whose tests include R1 to R6 through `card_always_on`. The table
and this text agree by review (no checker reads this page).

`just deny offline` runs in every gate run. When every member is selected the run adds `just clippy` (its eleven rows: the windows and
darwin rows of `pigeon-platform` with `pigeon-fsio` and `pigeon-secret-bus` (test code included) and the `pigeon-win32` row and the `pigeon-node` and `pigeon-cli` rows alone, in dev and release). The full `just ci`
is not a group-run stage: the stage gate keeps it, and so does a set of changes that
includes a change to `tools/dev/Dockerfile`, which runs it and `just ci-selftest` in the new image on a volume created empty for that run.

### Order, gates and the mutants

1. The tree hash at start (`tools/dev/tree-hash.py` over `/w`, the host tree), the advisory database (stamp at most 1 h old, newest commit at most 7 days old), the copy of the
   input of each change ("Per-card input"; a missing folder or `card.list` is refused) and the refusal of a hand mutant input (`hand.list`, `hand-daemon.list` or a
   `patches/` folder in the change folder: `gs_group_hand_inputs`, whose self-test plants each one). A refusal stops the run before the sweep. Then the selection of "What the diff
   selects", a `select` line in the ledger (red and halting when the tree is refused or `cargo tree` fails), and the generated mutant scopes of
   "Group-run mutants" (`just mutants-scopes`, one `scope: <package> test packages <package> pass default` line each in `summary.txt` (the one test package is the package itself), and a
   `pass daemon` line after the scope check for each scope of a `daemon` change that holds a daemon test; a failing `mutants-scopes` or a `daemon` change with no
   changed `.rs` file of a workspace crate is a red `select` too).
2. The sweep `just ci-crate-clean-only /target`. A red sweep stops every stage after it (a test after a failed clean is a stale green).
   Then the fast stage, the cheap checks, before any heavy stage. First `deny` (`just deny offline`): it is the stage itself, not a copy (its ledger row is the evidence, and `just ci` and the stage gate run it too, without a stop);
   `reuse` and `flows` stay lanes (item 3).
   Then the cheap checks of the packages of the change; each step is a recipe that a
   later stage runs again, and no step is evidence (the later stages are): per generated scope `fast-diff-<package>`
   (`just mutants-diff`, exit 65 on an empty diff) and `fast-list-<package>` (`just mutants <package> default list`; it stops before the baseline and any build;
   a package that lists 0 mutants, because its changed `.rs` files hold only tests, `cfg(test)` code or deletions, gets no further stage and the summary says
   `scope: <package> lists 0 mutants`, unless its diff adds a line that names `mutants::skip` (spaces around `::` too): that is the red row `<package>:skip-attribute`, never a quiet drop,
   `ms_diff_skips`), the outputs of the package in `/target/mut` removed before and after the pair;
   then, when the diff selects packages, `fast-fmt` (`just card-fmt`, `cargo fmt --check`) and `fast-clippy` (`just card-clippy`: the
   `lint-oracle` first, then `--all-targets -D warnings` on the selected packages only; their dependents stay in the crate tier).
   The guard tool's self-tests are no fast step: they run once, in the stage `guards` of the guards lane (item 3), and a red one makes the run red and
   blocks the mutants like every red gate. **Stop rule:** the first red step ends the
   run: it prints `group-run: STOPPED at <step> after <n> s: no later stage starts` and every later stage of the chain, the fast steps after it
   included, is `SKIP` with the reason `the fast stage is red: <step>` and a `SKIPPED` ledger line; the lanes (reuse, flows, shellcheck, guards) are not
   started and have no line at all, the e2e host step is not started either, and `mutants: skipped (red)` is printed. The run stays red because the red step has its own non-zero line. A red `deny` (a new advisory, a licence) ends the run
   after seconds; it is fixed by a dependency change or by a reviewed `deny.toml` change, never by moving `deny` back to a lane. The closing sweep, the tree hash at the end and the summary still run, and the
   summary ends `group-run: RED: <step> <the skipped stages>`. After the first sweep this is the only stop before the mutants (the stop of the mutant scopes is item 5 below): the heavy gates keep going
   after a red one, so one run still shows every heavy red. A green fast stage changes nothing after it: the later stages keep their order,
   their logs and their gates. The first sweep comes first, so no fast step reads a build older than the sweep.
3. The gates: one build and one test pass, the other stages beside them. The **chain** is every stage that builds in `/target`, one
   after the other: the crate tier `just ci-crate-group <packages>` (`fmt`, `clippy`, `members`, `doc`, and `product` or `notices-check`, `wasm` when the closure selects them: the stages
   of `just ci-crate` without `test`, `guards`, `reuse`, `flows` and `secret-service`, which are stages of this run); `just clippy` when every member is selected;
   `just fuzz-check full offline`; the acceptance rows (`accept-<change>-<id>`); `node-prebuild`; `card-rows` (every row of the always-on union listed, which builds each
   test binary of the workspace once); and `card-review`, the one test pass of the run (the nextest run of `ci-crate-review <packages>`: the dependents' tests). The **lanes** run beside the chain, each as its own stage with its own ledger line, because they read no build output of `/target` or write a
   target folder of their own: `shellcheck` (when selected); `groups-check` (Python over every source file; the test pass waits for it); `reuse` and `flows`;
   `guards-card-selftest` (the selector's self-test, bash and git, only when the full `guards` do not run: `ci-selftest` runs it otherwise) and `ci-selftest` (when the diff changes `tools/`: bash self-tests that build no workspace crate; any cargo call of them lands in the guards folder, never the chain's, so it needs no sweep and waits for no guards); the **guards lane**, which
   sweeps and builds in `/target/guards-lane` (`CARGO_TARGET_DIR`; the guard tool's `cargo clean -p pigeon-guards` deletes by target name in `deps/`, and in a folder of its
   own it reaches no test binary of the chain): `sweep-guards-lane`, then `guards` when the diff changes `tools/`, else `guards-card` (the families the
   changed files can turn red); and `secret-service`, which runs from the test binaries of the chain beside
   `card-review` (`tools/dev/secret-service/run.sh` runs `cargo nextest run --workspace --run-ignored only`: the same feature set as the review, so it builds nothing
   again). With no crate in the diff `reuse`, `flows`, `just card-always-on` stand in for the crate tier, and for a diff of documents only `reuse`, `flows` and
   `just card-doc-readers`. No check is dropped: the review mode's own `clean` is the sweep before it (nothing between them edits the tree, and the tree hash at the
   end proves it) and its own `clippy` ran as `fast-clippy` and in the crate tier on the same packages and every dependent. The test pass does not start when
   `groups-check`, `node-prebuild` or `card-rows` is red (`SKIP` lines). The run waits for every lane before the mutant decision; a lane that
   died before its ledger line or whose process failed is a red stage (`<stage>:process`), so no lane can go missing.
4. The scope check (`scope-check-<package>`), one `gate` stage per generated scope, after the last gate (`ci-crate-review`) and before the mutant decision: `cargo nextest list` of the
   test packages of the scope must list at least one test and no `cross_namespace` (the host-only test: selected inside the container it fails the baseline). For a `daemon` change, a second listing with `--run-ignored only` and the daemon filter decides which scopes get a
   daemon pass: none listed means no daemon pass for that package (the default pass decides it); a scope that removes the prebuilt node lists without the node-driving tests (`tools/dev/mutants-node-tests.txt`); a listed one is checked by `scope-check-<package>-daemon` like the default one, and a
   change that says `daemon` with no daemon pass at all is the red gate `daemon-pass`. It runs after the review so that the list reuses the build the review left on the volume (about
   40 s per scope saved), and nothing between the review and the check writes `/target` or `/w`. It runs whenever the diff has a generated scope: with no crate
   selected, and after a red gate too. A red scope check is a red gate: it blocks every mutant stage (`mutants: skipped (red): a gate is red`, every `diff-`,
   `mutants-` and `tar-` stage `SKIPPED`), and a green one changes nothing. The cost that this order accepts: a scope that selects no test is found after the gates, not before them, and does not halt them; no mutant runs on it, and the sweep before each scope stays. The list still holds the compile-fail tests, which the mutant stage leaves out: a package with no other test passes this check and ends red in its baseline.
5. The mutants, only when every gate is green and the free disk of `/target` holds `DEV_MIN_FREE_GB` plus 2 GB per scope (each generated
   scope counts, and a split scope counts once per part); otherwise each mutant stage is `SKIP` (red) and the reason is printed. Generated scopes of the diff (the scopes with no daemon pass run beside each other in their own
   build directories, "Scopes beside each other" in "Group-run mutants"),
   each with a sweep before it (`sweep-<package>`, `sweep-<package>-daemon`) and a proof that the
   environment of the stage holds no `RUSTC_WRAPPER` and the container only `lo`. Each pass of a package is the stage `pass-<package>` (`pass-<package>-daemon`): green when
   `cargo-mutants` finished (exit 0, 2 or 3), red for any other status (4 baseline failed, 28 test files kept, a mutant build ended by a signal of rustc, its linker or cargo, or an `oom_kill` counter that cannot be read or that rose (run again), 65, 66, 67). A refusal of the recipe with exit 2 (its arguments, the environment, the configuration, the daemon settings, the test mount; every one before cargo-mutants) is read as a finished pass by `pass_script`, so its `pass-<package>` row is green; the outputs of the package are removed before its passes, so the `mutants.out` that the refusal leaves missing turns the `evidence` row red (exit 1). The refusals with 66 and 28 above stay red on the `pass-<package>` row. A mutant stage that ends red with no verdict stops every later scope (`no_verdict_stop` in the recipe). The triggers are a sweep, diff or tar stage whose exit is not 0, an environment proof that fails (the row `<package>:environment`, reason `the mutant environment of <package> is not clean`), a pass whose status is not 0, 2 or 3, a kill-rule read that exits with anything but 0 (the row `<package>:evidence`, exit 1 for an unreadable folder, or `<package>:disk-full`, exit 28 for a disk-full mark), and a join that exits with anything but 0 or 1. Each later mutant stage, the join of the same package included, is then a SKIPPED row (red) with the first reason printed (`<stage> ended with no verdict (exit <n>)`), and no `tar-<package>` stage runs for that package or a later one (a tar needs a join that ended 0 or 1); the closing sweep, the tree hash and the summary still run. A finished pass with survivors is no such stage: its join `mutants-<package>` exits 1 and is red with the verdict, and the later scopes still run, so one run shows every survivor. After each pass the recipe prints the
   `mutants listed:` count, the sha256 of the diff, the logs without a `Compiling` line, the caught logs with no `FAIL` line, the caught logs whose
   `TIMEOUT` line makes the kill rule refuse them and the logs with a disk-full mark (a review cites them). When every pass of the package finished, the stage
   `mutants-<package>` is the verdict: `ms_join` over the `mutants.out` of each pass, red when a mutant has no kill in any pass (a MISSED row, a TIMEOUT row, a caught row that the
   kill rule refuses, in every pass; a mutant that every pass found unviable is no row; the first pass, all its parts together, with other mutants than `<package>.list`, a later pass that lists other mutants than the first, or an unreadable folder is status 2, red), and `/target/mut/<package>/survivors.txt` lists the red rows; with a pass
   that did not finish there is no verdict and `mutants-<package>` is red (a SKIPPED row: the pass stopped the later stages). Then the stage `tar-<package>` tars `<package>` (both passes and `survivors.txt`), `<package>.list` and
   `<package>.diff` of `/target/mut` into `<run>/<package>.tar`; it is red when its exit code is not 0. Red means red: nothing in the recipe marks a row as killed by
   inspection, covered by a row of the same pass, or equivalent; the only join is a kill of the same mutant by the other pass, so a survivor is a missing test. The
   outputs of the package in `/target/mut` are removed before and after the passes of each scope. Every generated scope runs in full: no verdict is reused from an earlier run.
6. The closing sweep `just ci-crate-clean-only /target prebuilt` (its post-check proves no workspace output or mutant artifact is left;
   nothing builds `/w` after the mutants, so there is no second `ci-crate-review`), the tree hash at the end, and the summary.

Every stage runs as a fresh process under `env -i` with the names of the `ci` recipe's list (without the compiler-cache names);
no `TRYBUILD`, `GIT_*` (but the `safe.directory` pair that `./dev` sets), `JUST_*` or wrapper variable reaches a stage. A stage log
holding `No space left on device`, `os error 28` or `ENOSPC` makes the run red, also when the stage itself passed.

### Run directory and summary

`/runs/<changes>-<UTC time>/` is new for every run (`mkdir` without `-p`; a name that exists is refused) and nothing in it is ever
overwritten: `summary.txt` (the lines the recipe printed), `ledger.tsv` (kind, stage, exit code or `SKIPPED`, seconds), `logs/<stage>.log`,
`input/<change>/`, `snapshot-start.txt` and `snapshot-end.txt`, `changed.z`, the tars. The summary ends with one line per stage
(PASS, FAIL with the exit code, or SKIPPED), the seconds per stage and in total (the 45-minute target of a normal change is read there),
and `group-run: GREEN` or `group-run: RED: <stages>`. A red fast stage adds one line before the first skipped stage,
`group-run: STOPPED at <step> after <n> s: no later stage starts` (`n` is the time since the recipe started; it begins with neither `group-run: GREEN` nor
`group-run: RED`, and the verdict stays that of the ledger: the first non-zero line of the fast stage, `gate deny` or `gate fast-<step>`, is the cause). It is also red when the tree hash at the end differs from the start. Exit 0 only on GREEN
(not while `HOST-STEP-PENDING` (cross-ns or e2e) or `DOCKERFILE-CARD` stands). The run directory is made read-only (`chmod -R a-w`, an EXIT trap set right after the `mkdir`) on every exit, a refusal after the directory exists included; a
process of the same uid that runs `chmod` on purpose can still rewrite it (a deliberate writer, a residual that no guard holds: "Residual outside the repository").

How a run is marked (`gs_group_run_name`, `GS_GREEN_LINE`, `gs_group_verdict`, `gs_group_run_is_evidence` of `tools/dev/guards-select.sh`):
the run folder is `<changes>-<UTC time>`; the verdict is green only with no red stage and no pending host step. A summary without the
`group-run: GREEN` line and a folder that is still writable are no evidence: `gs_group_run_is_evidence <run folder>` answers status 0 only for
a finished run, read-only, with the `group-run: GREEN` line. A run folder cited as evidence must pass it (`./dev bash -c 'source
tools/dev/guards-select.sh; gs_group_run_is_evidence /runs/<folder>'`, with the run folder mounted at `/runs`). A manual run of one scope
outside the recipe (below, "Reruns and the cold path") is not evidence either.

Negative control (`tools/dev/guards-select-selftest.sh`, in `just ci-selftest`): `ev1` (a run is evidence only when finished, read-only and
green, whatever its summary says), `ev2` (the run name), `gr1` (every refusal before the first stage), each with the planted bugs that must turn it red.

### Where the time goes

The profile of a gate run on one tree: a diff of 10 files in `crates/cli` and `crates/sdk` (two generated mutant scopes, `pigeon-cli` and
`pigeon-sdk` selected), on a warm volume, with the stage logs stamped from the host.

Serial order (the stages one after the other; seconds). The first column is an instrumented run at a host load average of 22 to 25 (every number is
about 1.3 times a quiet run), the second a runner run of 2026-11-23 (stage seconds only):

| Stage | Sub-step | Loaded run | Runner run |
| --- | --- | ---: | ---: |
| fast | sweep, `fast-fmt`, `fast-clippy` (`lint-oracle` 3, clippy 16) | 21 | 21 |
| crate tier | fmt 0, clippy 3, members 9, doc 1 | 14 | 14 |
| crate tier `guards` | the selector's self-test (bash, no cargo) | 195 | 184 |
| | the guard tool's own self-tests (fmt, clippy, build 7, nextest: 782 tests, one of 60 s) | 83 | 70 |
| | guard scan and `loc.py` | 22 | 17 |
| | `guards` total | 300 | 271 |
| crate tier | `reuse` 4, `flows` 8 | 12 | 11 |
| crate tier `product` | self-tests 12, notices 21, build `-p node -p cli` 32, artifact scan 11, 14 member checks 26 | 103 | 63 |
| crate tier `secret-service` | bans 10, test build `-p` x4 55, nextest of 83 tests (one thread, a keyring daemon each) 93 | 158 | 153 |
| | crate tier total | 969 | 750 |
| `card-review` | clean 5, `nextest-groups-check.py` (Python over 2378 files) 58, node build 11, test build `--workspace` 69, nine row listings 5 | 148 | 97 |
| | nextest run: 3292 tests on 8 threads (the sum of test seconds is 1707, the longest test 93 s) | 381 | 303 |
| | clippy after the clean (a third run of the `fast-clippy` command; not run in the chain-and-lanes order) | 29 | 28 |
| | `card-review` total | 559 | 431 |
| gates | scope check of two scopes (`nextest list` recompiled 14 units) | 27 | 20 |
| mutants | two scopes (sweep and `cargo-mutants`) | 296 | 217 |
| | whole run | 1540 | 1214 |

Targets that one run compiled more than once, counted from the `Compiling`, `Checking` and `Documenting` lines of the stage logs: 39 of
199 units appeared in two or more sub-steps, every workspace crate 16 to 19 times (`pigeon-net` 19) and the `libp2p` family 12 to 16 times. The builds were
(1) `fast-clippy`, (2) the crate tier's `members` and `product` member checks, (3) the product build, (4) the Secret Service test build with `-p` for four packages, (5) the node build, (6) the review's
test build for the workspace, (7) the clippy of the review after its clean, (8) the scope check's listing after the review. The test targets were built
twice (4 and 6: the same crates under two feature sets, `-p` for four packages against `--workspace`).

Chain and lanes (this order; seconds, the same tree, every stage green):

| Stage | Where | Seconds | Beside |
| --- | --- | ---: | --- |
| `sweep`, `fast-diff`, `fast-list`, `fast-fmt`, `fast-clippy` | chain | 17 | |
| `card-tier` (`fmt`, `clippy`, `members`, `doc`) | chain | 78 | `groups-check` 60, `reuse` 3, `flows` 8, `deny` 2, `guards-card-selftest` 193, the guards lane 346 |
| `node-prebuild` | chain | 4 | |
| `card-rows` (the one test build of the workspace) | chain | 55 | |
| `card-review` (the one test pass: 3320 tests) | chain | 277 | `secret-service` 95 |
| `scope-check` of two scopes | chain | 12 | |
| `mutants` of two scopes with their sweeps | chain | 148 | |
| whole run | | 594 | |

The same tree in the serial order, back to back with that run: 1240 s (`card-tier` 607, `card-review` 412, scope check 19, mutants 184). The
host load average was 4 to 16 during the serial run and 4 to 8 during the chain-and-lanes one. Targets compiled more than once in the chain-and-lanes run: 28 of 197 units, all of
them checks (`members`, `product`, `fast-clippy`) or a build of another profile; every test target is built once, by `card-rows`, and
`card-review` and `secret-service` run from that build.

Measured on that tree, every run green in every stage (the e2e host step is pending in each, as for any diff that selects it):

| Run | Order | Host load average (start to end) | Seconds |
| --- | --- | --- | ---: |
| runner run of 2026-11-23 | serial | not recorded | 1449 |
| instrumented | serial | 22 to 25 | 1920 |
| quiet | serial | 4 to 16 | 1240 |
| quiet | chain and lanes | 8 to 4 | 594 |
| loaded | chain and lanes | 19 to 21 | 827 |
| loaded, 3 changes (the diff above, a comment in `crates/store`, a comment in `crates/net`: four packages and their dependents tested) | chain and lanes | 23 to 20 | 918 |
| loaded, the diff above and a comment in `tools/dev` (every member selected, the full `guards`, `shellcheck`, `fuzz-check`, `clippy`, `ci-selftest` after `guards` in one lane) | chain and lanes | 26 to 23 | 1504 |
| loaded, the diff above and a comment in `tools/flows` (`guards`, `ci-selftest` as lanes of their own, no mutant scope) | chain and lanes | 17 to 13 | 788 |

The chain-and-lanes order takes 41 to 48 percent of the serial time on this tree (594 against 1240 and 1449, 827 against 1920 at the same high load), and
three changes in one run cost 1.11 times one change at the same load, but the two extra changes were comment-only with no mutant scope: the mutant stages are not a shared cost, so a batch of changes with scopes costs the sum of their scopes on top of the shared stages. The test threads of `pigeon-cli` at 16 (a probe of the thread table) took
345 s for `card-review` under a load average of 16 to 27, against 300 s at 8 threads under 19 to 25: no win was shown on that CPU-bound pass, and the table gives one value to every stage (16, "Test threads of a gate run").

## Group-run mutants

A gate run proves the tests of a security-scope change with mutants: a changed copy of the code must make a named test fail.
One entry point exists, and no other is evidence: generated rows (operators such as a replaced return value, a swapped comparison,
a deleted `!`) run by cargo-mutants 27.1.0, through the recipes `just mutants-scopes`, `just mutants-diff` and `just mutants` (the scope is
computed from the diff, never chosen). In a gate run `just group-run` calls them for every package of the diff ("Group run: `just
group-run`" above); the call lines of this section are for a security reviewer repeat run, a probe and a control outside a gate run. They run
through `./dev` on the own target volume of the run, from the root of the linked worktree, with the compiler cache off and the network off.
Logic that cargo-mutants has no operator for is covered by a targeted test, named in the review; a hand mutant input in a change folder is refused at the preflight.

The recipes never write the host tree: cargo-mutants runs in copy mode (`--in-place` is forbidden). The host tree is therefore never "in
flight", and a killed run leaves nothing to revert. A `cargo mutants` started by hand, with other flags, is not evidence. The maintainer proves
the host tree stayed intact with the tree hash: `python3 -I tools/dev/tree-hash.py <worktree> <snapshot file>` at the start
and at the end of the gate run prints the full sha256 of `HEAD`, the diff against `HEAD` and every untracked file; the two
values must be equal, and the same call after a `docker kill` in the middle of a pass must also print the start value.

### Generated rows: `just mutants-scopes`, `just mutants-diff` and `just mutants`

The scope is computed, never chosen. The gate run lists the packages that own a changed
`.rs` file of the diff against `branch.<branch>.pigeonBase`, and tests every mutant of every one of them with the tests of the mutated package only. A row that
only a dependent's test kills is MISSED: the fix is a test in the package, never an `exclude_re` entry (its reason, "no test can tell this mutant apart", would be false). A change cannot
shrink it: it has no path list, package list or filter. `ms_scope_packages` leaves out `apps/client/`, and `tools/dev/mutants.toml` is the one place of every other exclusion.

```sh
DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-<name> ./dev just mutants-scopes
DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-<name> ./dev just mutants-diff pigeon-crypto
DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-<name> ./dev just mutants pigeon-crypto default
```

`mutants-scopes` prints one line `<package> <test package>` per package (the test package is the package itself), sorted, and nothing when no changed `.rs` file belongs to a workspace
member. The files are `git diff --name-only <base>` (tracked changes, deletions and mode-only changes included) plus the untracked files (`.gitignore` honoured,
never `--exclude-standard`: a new file named in `.git/info/exclude` would vanish and its mutants would never run), kept when they end in `.rs`; the members come from
`cargo tree --workspace --depth 0` (`name`, `(path)`); a file belongs to the package whose directory is a whole leading run of its path components (`crates/store/` is
not `crates/store-extra/`). A `tests/` file counts: cargo-mutants lists no mutant for it, so its package then lists 0 mutants. The test set of a mutant is the tests of the mutated package, so a
`pigeon-store` mutant is killed by a test of `pigeon-store` or it is MISSED. The functions are in `tools/dev/mutants-scope.sh` (sourced, with a docker-free self-test,
`tools/dev/mutants-scope-selftest.sh`: a planted bug for each rule).

`mutants-diff <package>` writes `/target/mut/<package>.diff`, the diff that cargo-mutants reads (`--in-diff`), and prints the
base and the sha256 of the file.

- The package is `pigeon-<dir>` and a workspace member; its directory comes from `cargo tree` and is checked (`[A-Za-z0-9._/-]`, not absolute, no `..`) and used only
  inside an array. A narrower scope does not exist: no cargo-mutants `--file` or `--re`.
- The base is never an argument. The recipe reads `branch.<branch>.pigeonBase` (written once when the worktree is created) and refuses a value that is absent, is not 40 or 64 lowercase hex digits or is not an
  ancestor of `HEAD` (`ms_base`). A base that only the caller supplies would let a later ancestor shrink the diff without a word.
- The diff is `git diff <base> -- :(top,glob)<dir>/**/*.rs` with the pinned flags `--no-color --no-ext-diff --no-textconv --no-renames --text
  --src-prefix=a/ --dst-prefix=b/ --no-relative --diff-algorithm=myers --no-indent-heuristic -U3 --ignore-submodules=none`
  (the hunk boundaries decide which lines are in the diff), plus, for every untracked `.rs` file of the package listed with
  `git ls-files --others --exclude-per-directory=.gitignore`, `git diff --no-index -- /dev/null <file>` with the same
  flags (exit 1 is a diff; any other non-zero exit fails the recipe).
- An empty diff is exit 65 `NO-MUTANTS`, never a pass. 65 is no cargo-mutants outcome code.

`mutants <package> <mode> [list|iterate]` runs cargo-mutants on that diff. `mode` is the pass, `default` or `daemon` (below); the third argument is empty, `list` or `iterate` (below); `list` lists the
mutants of the scope into `/target/mut/<package>.list`, prints their count and the sha256 of that file and stops: no baseline, no build, and no test-set environment (the
list reads no test set, so a daemon list needs no `MUTANTS_RUN_IGNORED`); the `fast-list-<package>` stage of
the gate run uses it, and a count of 0 is a plain line there (the gate run gives that package no mutant stage):

```sh
TMPDIR=/tmp-tests CARGO_INCREMENTAL=1 \
  /opt/cargo-mutants/bin/cargo-mutants mutants \
  --config tools/dev/mutants.toml --in-diff /target/mut/<package>.diff --package <package> \
  --test-tool nextest -j 1 --copy-target=false --copy-vcs=false --output /target/mut/<package>/<mode> \
  -- -E 'not (binary(/_ui$/))' --tool-config-file pigeon-mutants:/target/mut/<package>/<mode>/priority.toml --no-tests=fail --fail-fast
                                        # node removed: -E 'not (binary(/_ui$/) | <node set>)'; daemon mode: -E '(<daemon filter>) & not (...)' and, at the end, --run-ignored only
```

- `iterate` is for the owner pre-check only and is never evidence. `mutants <package> <mode> iterate` adds `--iterate` to the one cargo-mutants call above, before `--output`, and changes nothing
  else: cargo-mutants reads the earlier `/target/mut/<package>/<mode>/mutants.out` and skips the mutants that it caught or found unviable, so the owner's second round, after the tests for the survivors of the
  first, reruns the survivors and every mutant that the first round did not test (the list and the count the recipe prints stay the full scope). cargo-mutants counts any non-zero test exit as caught and
  a build that a signal ended as unviable, so before the call the recipe reads that folder with the kill rule (`tools/dev/mutants-evidence.py`, `ms_signal_deaths`): a missing or unreadable folder, a
  disk-full mark, a log with no `Compiling` line, a caught row that the kill rule refuses, or an unviable row whose build a signal ended or that crashed the compiler is exit 2 and no cargo-mutants call: run the full scope. After the call the recipe reads the new folder with the same rule (the exit codes below). When no mutant is left to test, cargo-mutants ends 0 and writes no `outcomes.json`, so the call ends 1: there is nothing to read. Without `iterate` the call line is the one shown, byte for byte.
- `survivors` is the daemon pass of `just group-run` and nothing else: `mutants <package> daemon survivors`, with `MUTANTS_RUN_ID` set (the run directory name; every pass of the run gets it). The default pass writes `<pass folder>/stamp`,
  `<MUTANTS_RUN_ID> <sha256 of the diff>`; the daemon pass refuses (exit 2, no cargo-mutants call) a default pass whose stamp is missing or holds another run or another diff sha256, and an unviable row that a signal ended
  (`ms_signal_deaths`; the default pass itself is exit 28 for it). It reads the default `mutants.out` with `MS_SURVIVORS=1 ms_join` (the red rows on that pass alone, and also a caught row whose log has no `Compiling`
  line: the kill rule of `tools/dev/mutants-evidence.py`), writes every other mutant of `<package>.list` into `<package>/daemon/mutants.out/caught.txt` and passes `--iterate`, which skips them (cargo-mutants 27.1.0 reads `caught.txt` of
  the earlier output folder): the pass runs the survivors only and costs their share of the scope, not the whole scope. With no survivor the recipe writes `<package>/daemon/skipped`, prints
  `daemon pass skipped` and exits 0 with no baseline and no build; `group-run` then drops the daemon pass of that package from its join and its tar (`pass-<package>-daemon skipped` in the summary). `ms_join` accepts a later pass that holds
  fewer mutants than the first and refuses one that lists another mutant; the verdict (red when no pass killed a mutant) and the list and count lines (the full scope) are unchanged.
- Incremental builds. Every pass builds with `CARGO_INCREMENTAL=1`, which the recipe sets itself (the environment never decides; the cache of compiled crates, which cannot hold an incremental build, is off: `DEV_SCCACHE=0`, and the
  recipe refuses a compiler wrapper). rustc then keeps its incremental cache in `<target directory of the pass>/debug/incremental` and reuses, from one mutant to the next, everything that the mutation did not change; before this,
  each mutant recompiled the whole mutated crate (about 80 percent of the time of a `pigeon-sdk` mutant was its build). Why the verdicts stay sound: a verdict is the exit status of the tests that ran on the mutant build and the kill
  rule (`tools/dev/mutants-evidence.py`: a `FAIL` line that stands before every line of a hung test when the log holds a `TIMEOUT` line), never a property of the build; the cache is keyed on the content of the sources and of the dependency metadata, so a changed source invalidates exactly the
  queries that read it and a cache that cannot be validated is dropped and the crate is compiled in full; it is the default of every dev-profile build, so the baseline, the card tier and every developer build already run on it;
  cargo-mutants 27.1.0 sets nothing against it. A cache that went wrong could produce a binary that does not match the mutated source: if the tests then pass the row is MISSED (red), and a failure that no test printed is refused by
  the kill rule. Or it could crash the compiler (`internal compiler error`, `unstable fingerprint`): cargo reports exit 101 and cargo-mutants lists the mutant as unviable, which the join drops as no row, so the recipe reads the
  log of every unviable mutant after the pass for `internal compiler error`, `thread 'rustc' panicked`, `unstable fingerprint` and `query stack during panic` (`ms_signal_deaths`, beside the signal texts) and any hit is exit 28
  `SIGNAL-DEATH`, no verdict: run again (the sweep drops the cache). The one residual is a rustc miscompile that fails a test which the mutation would not fail; it is the compiler path of every other stage of the gate too. The cache never crosses a scope: it lives in the target directory of its
  scope, and the sweep before each pass (`cargo clean -p` of every workspace package) removes the folders of the workspace packages (47 entries, 2.2 GB after a `pigeon-sdk` pass; three `build_script_build-*` folders of 2.7 MB each stay). Measured
  on one diff (`pigeon-sdk`, 37 mutants, a loaded machine, load average 13 to 21 in both runs): the pass took 1413 s with `CARGO_INCREMENTAL=0` and 8 test threads and 754 s with `CARGO_INCREMENTAL=1` and 16; both found 22 caught and 15
  unviable. The build of a mutant took a median of 27.6 s in a gate run of the same diff (`CARGO_INCREMENTAL=0`) and 10.8 s with the cache (the sum of build seconds fell from 748 to 395, of test seconds from 186 to 153; the baseline took
  41 s of build and 126 s of tests, then 49 s and 141 s). `just group-run` never passes `iterate`, and its verdicts are the only ones that count.
- No nextest filter in the default mode but this one: the compile-fail tests (`binary(/_ui$/)`, the test binaries that use trybuild) are left out of the baseline, of every mutant and of the owner's
  pre-check alike; every other non-ignored test of the mutated package may kill. Why: such a test compiles small programs against the signatures and the visibility of the crate, and a mutant changes what a
  function does and neither of the two; the test has run in `card-review` before the mutants start; and it was the longest test of most baselines (`pigeon-sdk`, 2026-12-22: 424 of 486 s). The recipe prints how many
  tests it leaves out, and `tools/dev/mutants-scope-selftest.sh` is red when a trybuild test has another name, when a binary named `_ui` uses no trybuild or when it includes a module (which could hold another kind of test). That self-test runs with `ci-selftest`, so a change of a crate alone does not start it; a wrong name can only make a pass longer or a mutant MISSED, never a kill. A line whose only proof is a compile-fail test is
  a MISSED mutant and red: its owner names the `_ui` test, and then a normal test is added or the security reviewer judges the row. The filter never gets wider. A package whose only tests are
  compile-fail tests ends red in its baseline (`--no-tests=fail`, exit 4), never green. The recipe passes one `--package` and no `--test-package`: the cargo-mutants default test set is the mutated
  package. `--in-diff` keeps every mutant inside the diff.
- The exclusions are the file `tools/dev/mutants.toml`, which the recipe passes with `--config tools/dev/mutants.toml` (the clippy-cfg guard refuses every entry of a `.cargo` folder, so the file does not live there; the recipe never passes `--no-config`; it passes no `--exclude`,
  `--exclude-re`, `--file`, `--re` or `--timeout` either). The grammar is closed and checked by `ms_config_check` before any stage (the preflight of `group-run`, and
  both `mutants` calls): the one key `exclude_re`, one single-quoted regex per line, and above each entry the comment `# reason: <why> (card PS-<number>)`; any other key
  (`examine_*`, `exclude_globs`, `skip_calls`, a timeout key), an entry without that comment, a tab, a carriage return or a blank line inside the array is refused. The file is
  under `tools/`, a gate path (`.forgejo/gate-paths.txt`): a change of it needs the approval of a technical lead or security reviewer. Its entries are listed in the file, each with its reason.
- One baseline, the one of cargo-mutants (`baseline.log` of the pass). It builds and runs the mutated package, unmutated, in its copy of the tree (no `.git`, no target), with the
  arguments after the `--` that every mutant run gets (the filter without the compile-fail tests and the node set, the priority file, `--no-tests=fail`, and in daemon mode the daemon filter and `--run-ignored only`).
  A test that fails only in the copy (an input that `/w` has and the copy lacks), a copy that does not build and no selected test end cargo-mutants with exit 4 before any
  mutant runs: never a mutant, never a green scope. The recipe has no baseline of its own. cargo-mutants takes the test timeout of a mutant from that baseline: 5 times its test
  seconds, at least 20 s (it prints `Auto-set test timeout to <n>s`). The recipe passes no timeout flag: the baseline and every mutant run are the same test set, the bound cargo-mutants was
  designed for. A row over the timeout is still TIMEOUT, never a kill, and is red: it is never answered with a `--timeout` flag or a literal number, and `--baseline=skip` is never passed.
- Test temp files on the tmpfs. `./dev` mounts a tmpfs at `/tmp-tests` (6 GiB). When it exists the recipe first refuses (exit 2, no cargo-mutants call) unless `/tmp-tests` is a tmpfs mount point, not a symlink, owned by root with mode 1777 (`ms_tmp_mount_check`: a folder of the recipe user in it would be an ancestor that the data-directory test of `pigeon-platform` refuses in any mode), then empties its contents (`find /tmp-tests -mindepth 1 -delete`; a failing empty is exit 2),
  exports `TMPDIR=/tmp-tests`, and so the test processes of cargo-mutants' baseline and of every mutant run write their files there, not on the container disk (fsync on the disk was most of the
  test time of a pass: the same 2281 `pigeon-sdk` lib tests took 382.6 test-s on the tmpfs in the crate tier and 3451.8 on the disk in one gate run). The copy of cargo-mutants lives there
  too (it is made in `TMPDIR`; about 55 MB of source, `/target` is not copied). The recipe
  prints the free bytes of `/tmp-tests` and the bytes of the regular files of that directory before and after cargo-mutants (file bytes, not `du -sb`: tmpfs counts 20 bytes per directory entry,
  and tests keep empty lock files by design, `pigeon-cli-argon2-slot-<n>.lock`). More file bytes after than before, with a cargo-mutants status of 0, is exit 28 `DISK-FULL-RISK`: tests keep
  files, and a full tmpfs reads as a kill when the error is not printed; run again after a cleanup, never a kill. With a non-zero cargo-mutants status that status stays and the growth is
  printed. On exit 28 the kept regular files are listed (size and path, at most 20 lines). A test mount that cannot be emptied is exit 2, never a run on the container disk. The exit trap empties the contents again; `/tmp-tests` itself stays. With `MUTANTS_TMP_SHARED=1` (empty or 1, else exit 2; set by `group-run` for scopes that run beside each other, "Scopes beside each other" below) the call keeps the mount check and `TMPDIR=/tmp-tests` but neither empties nor counts: the stages around the scopes do.
- Scopes beside each other. In a gate run the scopes with no daemon pass run at the same time, at most `scopes_parallel` (3, a literal of `_group-body`) at once. The scope with the most
  listed mutants starts first (a tie goes by name), and as soon as one ends the next largest starts, so no slot stays free while a scope waits. Each runs
  in a target directory of its own, `/target/mut-<package>`: its first stage `seed-<package>` is `cp -a --reflink=always /target/debug` into it (a copy-on-write clone on btrfs, so it costs no space until a file is
  written), and the sweep, the node build, cargo-mutants and the incremental cache of that scope all work there (`CARGO_TARGET_DIR` is in the environment of its stages) and it is removed at the end of the scope, so a scope
  beside others writes nothing of a mutant build into `/target`. What a scope writes of its verdict stays per package in `/target/mut/<package>*`, so the evidence, the join and the tar are the stages of a serial run, with the same names
  in the same ledger (their order in it follows the clock). Each scope runs one job and gets the thread value of its mode divided by the number of scopes that may run at once: 2 for two scopes, 3 for three or more (at least 1; "Test threads of a gate run"). That share is fixed before the first scope starts and
  stays when fewer are left, so the scopes together never run more test threads than one alone, and the share of a scope never changes inside its pass. They share `/tmp-tests`: the stage `tmp-tests-before` empties it (and removes the `/target/mut-*` folders that a killed run left), each pass runs with
  `MUTANTS_TMP_SHARED=1`, and the stage `tmp-tests-after` lists the regular files with bytes that stayed, empties it, and is exit 28 `DISK-FULL-RISK` when there were any (the same rule as the one per call, for the group). A scope
  with a daemon pass runs after them, alone, in `/target`: the daemon tests of the Secret Service run one at a time in a container. Every scope runs alone, one after another in `/target` as before, when fewer than two scopes qualify,
  when a gate is red (the stages are then `SKIPPED` rows) or when the reflink copy fails (it is probed once, on the `CACHEDIR.TAG` of `/target`, so a filesystem without reflinks never copies 10 GB). A stage that ends red with no verdict
  stops the later stages of its own scope only; the other scopes of the group go on, so one run shows every scope. A scope that exits non-zero or dies of a signal is a red `<package>:process` row, also when it ended before the recipe waited for it. The `oom_kill` counter is the one of the container:
  a kill while the scopes run is exit 28 for each pass that was running; run again. Measured on the three scopes of one diff (`pigeon-core` 24 mutants, `pigeon-sdk` 37, `pigeon-store` 86; a machine with a load average of 12 to
  35 from other jobs): the mutant phase took 886 s (core 251 s, store 598 s, sdk 878 s), against about 1850 s for the same scopes one after another with `CARGO_INCREMENTAL=0` and 8 threads (135, 589 and 1114 s plus the sweeps); caught and
  unviable counts were identical (23 and 1, 63 and 23, 22 and 15). The container peaked at 4.3 GB of memory (`memory.peak`, page cache included) and the volume lost 4.3 GB at most; the three seeds took 1 s each once the volume was warm.
  The pass of the longest scope is slower beside the others (878 s against 754 s alone), so a long scope sets the wall time of the phase.
- Parts of a long scope. A scope with no daemon pass that lists more than 200 mutants runs as one part per 200 mutants, at most 3 (`ms_parts`: 201 give 2 parts, 401 and more give 3), so that one long package no longer sets the length of
  the phase. The parts are planned from the count of the `fast-list-<package>` stage, before the disk floor. Four packages are never split, because their tests share a fixed name outside a private temp directory, and a test of one part could
  then fail on a live mutant of another, which is a false kill: `pigeon-cli`, `pigeon-crypto` and `pigeon-crypto-primitives` (the lock files `pigeon-cli-argon2-slot-<n>.lock` and `pigeon-crypto-argon2-heavy.lock`; two parts would also wait for each other, and a long wait is a TIMEOUT) and `pigeon-node` (a test
  that listens on the ports 31000 to 31009). A test of any other package uses no fixed file, port, socket or lock name outside a private temp directory: a test that needs one puts its package on the list of `ms_parts`.
  A part is a unit of "Scopes beside each other", with the same share of the threads and build jobs, and one split scope alone in the diff is enough to run units beside each other. When they cannot run beside each other
  (a red gate, no reflink copy) no scope is split. What is shared: the gate run removes the old outputs of the package and writes the diff (`diff-<package>`) and the full list (`list-<package>`, without `--shard`)
  once, before the first part starts, and no part writes or removes them. What a part owns: the tag `<package>-<k>of<n>` (k from 0) in the name of every stage, log, evidence file and `:process` row, the build directory `/target/mut-<package>-<k>of<n>` with its own seed,
  sweep, node decision and incremental cache, one baseline, and the pass folder `/target/mut/<package>/default.<k>of<n>` with its `stamp` (`<MUTANTS_RUN_ID> <sha256 of the diff> <k>/<n>`).
  The recipe takes the part from `MUTANTS_SHARD=<k>/<n>` and passes it as `--shard <k>/<n>` to the run call only, never to the list call (cargo-mutants gives each part a consecutive range of the list and does not check that all parts ran). It refuses (exit 2, nothing started, `/tmp-tests` untouched)
  any value but `0 <= k < n <= 3`, the daemon mode, a third argument, a missing `MUTANTS_RUN_ID` or `MUTANTS_TMP_SHARED`, and a missing full list; so an owner's check never splits a scope.
  The verdict comes after the last unit ended, one stage `mutants-<package>` per split scope, each in a process of its own (one that dies is a red `<package>:process` row). It gives no verdict (exit 2, red, no `tar-<package>` stage) when a part has no finished pass, when a ledger row of a part is red or `SKIPPED`,
  when a stamp names another run, another diff or another part, or when the mutants of all parts together are not exactly the names of the full list, each as often as there: a lost, a doubled or a foreign mutant, the first 5 printed.
  An unsplit scope is held to the same names. A red row of a part carries the label `default`, so the rows of a split and of an unsplit scope read the same, and `summary.txt` has the full count and the count of each part
  (`scope: <package>: <n> mutants listed; in its <n> parts: <n> <n> <n>`). A part alone is no evidence.
- OOM kills. The container is one cgroup. The recipe reads the `oom_kill` line of `/sys/fs/cgroup/memory.events` (`ms_oom_kills`: anchored, exactly one such line) before a pass (not for `list`, which stops earlier and reads no counter) and again after cargo-mutants, the node check and the test-file check above. A counter that cannot be read is exit 28, before the pass (no cargo-mutants call is made) as after it (fail closed, never skipped). Any change of the counter over the pass is exit 28 `OOM-KILL` whatever the cargo-mutants status: a test process that the OOM killer ended fails like a killer and no mutant caused it, so the pass has no verdict; run again. Without a cgroup namespace of its own (or without cgroup v2) the file cannot be read, so every pass is exit 28 by design.
- Order of the tests of a mutant pass. Under `--fail-fast` a mutant costs the time until its first killer fails, so the likely killers start first. nextest (0.9.149) starts a higher priority first, the default is 0, and
  for each setting the first override that matches a test decides. `ms_node_priority <set file> <package> [<modules> [<tests>]]` writes the overrides of the default profile, in this order:

  | Priority | Tests | Why |
  | --- | --- | --- |
  | -100 | the tests that drive the node (`tools/dev/mutants-node-tests.txt`) | the slowest, and the last hope of a kill |
  | -50 | the `argon2-heavy` and `nested-cargo` filters of `.config/nextest.toml`, also those of a changed module | one of them holds a thread for many seconds |
  | 100 | the tests directly in a changed module or in its `tests` module (`test(/^a::(tests::)?[^:]+$/)`) | they call the mutated code itself |
  | 95 | the other tests below a changed module | a parent module such as `client` holds hundreds of them |
  | 90 | the integration tests that the diff changes | written with the mutated code |

  Every other test keeps 0. The two rows of a changed module are written only when there is one, the last one only when an integration test changed.
  `ms_mutated_modules <diff> <package dir>` reads the changed `.rs` files of `/target/mut/<package>.diff` under `<package dir>/src/` and prints
  `test(/^a::b::/)` for `a/b.rs` and `a/b/mod.rs` (no term for `lib.rs` and `main.rs`). `ms_changed_tests <diff> <package dir>` does the same for `<package dir>/tests/`:
  `binary(=x)` for `x.rs`, and `binary(=b) & test(/^a::/)` for `b/a.rs` when `b/main.rs` exists (no term for a folder without `main.rs`). The file is
  `/target/mut/<package>/<mode>/priority.toml` (the output folder of the pass, so the tar of the pass holds it), passed to nextest as `--tool-config-file pigeon-mutants:<file>` after the `--`, so the baseline of cargo-mutants and every mutant run order the tests alike
  (lower than `.config/nextest.toml`, so the groups and the time bounds of that file still apply). The tests are only ordered, never excluded (the exclusion of a removed node is the other use
  of the set, above). Under `--fail-fast` (nextest waits for the tests already running, so a `FAIL` that runs beside a `SIGABRT` is logged) a `FAIL`
  of a test of the mutated module ends the mutant before a test that aborts in-process (a `SIGABRT` line is no kill) or hangs (a `TIMEOUT` line)
  starts.
  Every argument is checked and enters the script once, through `quote()`.
- One job. The recipe passes `-j 1`, a literal, and refuses `CARGO_MUTANTS_JOBS` with every other `CARGO_MUTANTS_*` variable. With `--copy-target=false` and one `CARGO_TARGET_DIR` every job builds its own copy of the tree into the
  same folder. cargo hashes a workspace member by its path inside the workspace, so the copies produce the same artifact names: the jobs overwrite each other's test binaries and the verdicts are wrong, with no error and no lock message
  (measured with cargo-mutants 27.1.0 on 52 mutants of `pigeon-net`: 48 caught, 2 missed and 2 unviable with six jobs, against 40, 3 and 9 with one). Six jobs with a target folder each gave the right verdicts and took 277 s against 104 s: each
  job builds the dependencies cold. Speed comes from the scopes beside each other, each in a target directory of its own. A daemon pass needs one job for a second reason: its tests assume one test at a time per container
  (`session.sh` `ss_kill_keyrings` kills every `gnome-keyring-d*`, and `/tmp/pigeon-foreign-uid/bytes` is one global counter). `mutants <package> daemon` needs `MUTANTS_RUN_IGNORED=only`, except for `list`.
- Copy mode, `--copy-target=false` (the target is a folder on the volume of the run, not a copy) and `--copy-vcs=false` (the copy takes no `.git`, so no test in the copy can
  write into the real repository, and a test that needs `.git` fails the baseline of cargo-mutants). `--gitignore` stays at its default: cargo-mutants 27.1.0 refuses it together with
  `--copy-target` (exit 1), so the pair fails closed. The recipe passes no timeout flag and never passes `--in-place`, `--timeout`, `-t`, `--timeout-multiplier`, `--minimum-test-timeout`,
  `--build-timeout`, `--build-timeout-multiplier`, `--test-package`, `--test-workspace`, `--exclude`, `--exclude-re`, `--file`, `--re`, `--skip-calls`, `--no-config`, `--config-file`
  or `--baseline=skip`.
- Fail-fast. A generated row passes `--fail-fast` after the `--`: nextest stops the run of a mutant at the
  first failing test. The log of a row holds its first killer, and the test that
  kills a mutant is not part of the evidence (the row is caught or it is red). Every mutant run and the baseline of cargo-mutants get `--no-tests=fail --fail-fast`. The recipe prints `mutants: fail-fast: on`, and the evidence file of the scope `fail-fast: on`. The kill rule
  below applies; under fail-fast a log holds one or more `FAIL` lines, never zero for a real kill. A mutant that makes a test hang or abort
  while another test fails has two outcomes. Under `--fail-fast`
  a test that has not started when the first `FAIL` is logged never runs, so the log can hold the `FAIL` line only and the row counts
  as a kill: it is a real assertion that failed on a green baseline, so the kill is real, but the hang is not seen. When the hanging test
  had already started, the log holds the `FAIL` first and the `TIMEOUT` later: the same kill, by the same `FAIL`. A log with a
  `SIGABRT` line first and no `FAIL` line is listed under "no FAIL" and is no kill, and it is red (the join, `mutants-<package>`).
- The recipe refuses a non-empty `RUSTC_WRAPPER` or `CARGO_BUILD_RUSTC_WRAPPER` (run with `DEV_SCCACHE=0`) and any set `CARGO_MUTANTS_*` variable (exit 2: cargo-mutants reads its
  flags from them, and the recipe passes every flag itself). Before cargo-mutants runs it counts the
  mutants of the scope, with the same flags and `--list`, and keeps that list in `/target/mut/<package>.list`; a count of 0
  is exit 65 `NO-MUTANTS` (the gate run does not start a package that lists 0 mutants). cargo-mutants never builds the
  prebuilt node. The prebuilt-node step (the one implementation is `tools/dev/prebuilt-node.sh`, sourced by the recipe, with its
  docker-free self-test `tools/dev/prebuilt-node-selftest.sh` run by `ci-selftest`) comes after the sweep and before cargo-mutants. It removes
  `/target/prebuilt` (`rm -rfv`) and then decides, from `cargo tree --locked --offline -p pigeon-node -e normal,build --all-features
  --target all --prefix none --format '{p}'` read from the swept tree (today the local part of the closure is `pigeon-crypto`, `pigeon-net`,
  `pigeon-node`, `pigeon-platform`, `pigeon-proto`, `pigeon-win32`, `vendor/libp2p-quic`, `vendor/libp2p-relay`, `vendor/libp2p-tls` and `vendor/yamux`):
  the scope KEEPS a node only when both hold, else it has none. (a) The mutated package, never a test package, is not a package of the closure
  (exact name, so a `pigeon-cli`, `pigeon-sdk`, `pigeon-core` or `pigeon-store` scope passes). (b) No file of the scope diff (`+++ b/<path>`)
  is in the dependency information cargo wrote for the node just built (`/target/debug/pigeon-node.d`): a `#[path]` or `include!` in a closure
  crate can put a file of another crate into the node, and the package list does not show it. The log prints, per scope, `mutants: node closure: <packages>`, `mutants: scope <package>: <inside | outside>; diff files in the
  node dep-info: <none | files | not read>` and `prebuilt node: KEEP` or `prebuilt node: REMOVE (<reason>)`. A scope that keeps the
  node builds it there with `just node-prebuild` from the swept tree (never a node already on the volume: a killed pass or an earlier run
  could have left a mutant one) and prints `prebuilt node kept: sha256 <hash>`; the hash lives in the recipe, never in a file. It is checked before
  and again after cargo-mutants (`prebuilt node unchanged after ...: sha256 <hash>`), on a regular file with one link in a real
  directory. A changed, missing, linked or replaced node prints `PREBUILT-CHANGED <before> <after>` and exits 67, above any cargo-mutants
  status, so no evidence is written and the stage is red. cargo-mutants writes only its output folder and its copy under `TMPDIR` (`/tmp-tests` inside `./dev`), and cargo
  writes only its own layout in the target directory, so the hash is the proof and not this argument. A cargo tree that fails or lists no
  `pigeon-node`, an empty or missing dep-info, or a node that does not build is exit 66 before cargo-mutants (a refusal: never 0, 2, 3 or 4,
  which the gate run reads as evidence). A scope that removes the node (its package inside the closure) leaves the node-driving tests out: the baseline of cargo-mutants and every mutant run of that scope use `-E 'not (binary(/_ui$/) | <set>)'` (with the daemon filter in front for a daemon pass), the set being the one expression of `tools/dev/mutants-node-tests.txt` (read by `ms_node_filter`; a gate file, defined once), and the scope check of the gate run lists the same tests. The recipe prints `mutants: node removed: <n> node-driving tests of <package> are left out`. Why a set and not the unmutated node: against an unmutated node, a killer of a mutated test-side library (an encode step, a domain or KDF label) fails on the version skew and would count as a false kill. Both errors fail closed: a node-driving test missing from the set fails the baseline of cargo-mutants (exit 4, a red stage; the nextest output shows `no pigeon-node at /target/prebuilt/pigeon-node`, a red stage) and an extra test only removes killers (a missed row, red). A mutant whose only killer is a node-driving test survives that scope and needs a test of the
  mutated code that does not drive the node. A scope that keeps the node runs every test, and a generated scope outside the closure runs its node-driving killers in the generated row, and a
  survivor there is a missing test. The set was found by running the workspace tests with no prebuilt node (412 tests fail with `PIGEON_NODE_BIN is not set`) plus the 2 daemon tests that drive the node; a new node-driving test is added to the file in the change that adds it.
- The exit code of cargo-mutants passes through in a call with `MUTANTS_RUN_ID` (a gate run, whose verdict is the stage `mutants-<package>`) and in the daemon mode. A default call without it, the
  owner's check, ends with the verdict of the gate on its new folder: 2 with the printed rows when the kill rule refuses a row (a full call joins its folder with `ms_join`; `iterate`, whose folder holds fewer mutants
  than the list, reads the folder with `mutants-evidence.py`, and there a log with no `Compiling` line is refused too), 28 when a log holds a disk-full mark, and 1 when the folder cannot be read or, for the full call, does
  not match the list. The codes of cargo-mutants: 0 every mutant caught, 2 a mutant missed, 3 a timeout, 4 the baseline of cargo-mutants
  failed (a red stage); 65 no mutants; 66 the prebuilt-node decision could not be made; 67 the kept node changed; 28 test files stay in `/tmp-tests` after a green cargo-mutants, or a mutant build was ended by a signal (rustc, its linker or cargo killed) or crashed the compiler (an internal compiler error): cargo-mutants lists it Unviable, `ms_signal_deaths` finds it; run again), or the `oom_kill` counter of the cgroup cannot be read or rose over the pass (all red stages). The verdicts are the files of `/target/mut/<package>/mutants.out`: `caught.txt`, `missed.txt`, `timeout.txt`,
  `unviable.txt`, `outcomes.json` and `log/*`. An unviable mutant is never a kill. The maintainer copies them out with
  `./dev tar -C /target/mut -cf - <package> <package>.list > <scratch>/<package>-mutants.tar` (the mutant list goes with them; the verdicts of a pass are under `<package>/<mode>/mutants.out`), and they go with the volume when it is removed. Every
  KILLED or SURVIVED log must hold a `Compiling` line: `grep -L Compiling mutants.out/log/*` prints nothing for them.
- A row whose log holds `No space left on device`, `os error 28` or `ENOSPC` is ERROR: it runs again after a cleanup and is
  never a kill or an unviable mutant, because a full disk makes a test fail and a build break for a reason that is not the
  mutant. `grep -lE 'No space left on device|os error 28|ENOSPC' mutants.out/log/*` prints nothing,
  and a review cites it next to the `Compiling` and `FAIL` greps. `./dev` checks the free disk only before the container
  starts, so this grep is the check for a disk that fills during the run.
- A caught row counts as a kill only when its log file holds at least one `FAIL` line and, if it also holds a `TIMEOUT` line, the first
  `FAIL` line stands before the first `SLOW`, `TERMINATING` or `TIMEOUT` line (`not_a_kill` in `tools/dev/mutants-evidence.py`). The kill is that `FAIL`:
  a test that hung, was ended by the time limit or was stopped is never a kill. cargo-mutants counts any non-zero test exit as caught, and its test timeout (5 times its
  own baseline, at least 20 s) can be later than the 120 s that the `slow-timeout` of `.config/nextest.toml` ends a hang with (exit
  100, no `FAIL` line), and an out-of-memory kill or a signal death also exits 100 without a `FAIL` line. A row without such a `FAIL` is TIMEOUT
  or ERROR, never a kill. A review also runs, next to the `Compiling` grep, a grep that lists every file of `caught.txt` whose
  log has no `FAIL` line; it prints nothing for a kill. In a gate run the
  evidence file of the scope holds these lists, the `Compiling` list and the disk-full marks, printed by
  `python3 -I tools/dev/mutants-evidence.py <mutants.out>`: it is the one implementation of this rule; its exit status is 0 clean, 28 a disk-full mark (the gate run records
  `<package>:disk-full`) and 1 or any other non-zero value when it cannot read a file (a red `<package>:evidence` row, never a
  silent pass). Its self-test, `tools/dev/mutants-evidence-selftest.sh`, runs in `just ci-selftest` with a planted bug for each
  check and each exit status; a later caller imports the module.
- The output folder is one per package and pass (`/target/mut/<package>/<mode>`, for a part `default.<k>of<n>`): `mutants` for a second run of the same package and pass renames `mutants.out` to `mutants.out.old`
  and a third deletes it. Copy `mutants.out` out after each run, before the next call for the same package and pass. `mutants` prints the
  sha256 of the diff it reads, which ties its log to the line of `mutants-diff` (a second call of `mutants` without `mutants-diff` reads
  the old diff).

**Daemon killers** (the Secret Service rows: ignored tests, one test thread, the session of
`tools/dev/secret-service/session.sh` as the cargo target runner). Three settings, all in the container environment of one call:

- `MUTANTS_RUN_IGNORED=only`: the one opt-in of this tooling. It must be empty or exactly `only`, else `just mutants`
  refuses (exit 2); it appends `--run-ignored only` after the `--`. nextest has no environment variable for this flag.
- `NEXTEST_TEST_THREADS=1`, a documented nextest variable.
- `CARGO_TARGET_<TRIPLE>_RUNNER=/w/tools/dev/secret-service/session.sh`, the documented cargo variable that
  `tools/dev/secret-service/run.sh` also sets.

Use the wasm image (`DEV_WASM=1`, which carries the daemons) and set them with `./dev sh -c`:

```sh
DEV_WASM=1 DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-<name> DEV_SCRATCH=<dir> ./dev sh -c \
  'export MUTANTS_RUN_IGNORED=only NEXTEST_TEST_THREADS=1 "CARGO_TARGET_$(rustc -vV | sed -n "s/^host: //p" | tr a-z- A-Z_)_RUNNER=/w/tools/dev/secret-service/session.sh"
   exec just mutants pigeon-platform daemon'
```

This runs one generated daemon pass.

### Reruns and the cold path

These jobs belong to the same recipes (`just mutants-diff`, `just mutants`), on a throwaway volume `pigeon-<name>-mut-<n>` and never on the volume of the worktree:

- A security reviewer repeat of one mutant outside a gate run: `just mutants-diff <package>` and `just mutants <package> default` (copy mode,
  never `--in-place`), with `DEV_VOL_TARGET` a clone of the
  volume of the worktree or an empty volume, removed afterwards.
  It is never acceptance evidence for the change.
- The cold path when the disk has no room to clone a warm volume: the same two recipes on an empty throwaway volume with `DEV_SCCACHE=0`,
  `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` (a one-crate cold build fits in about 11 GB free).
- A decision that only matters on a case-folding file system has no writable folding path in the container (`/tmp` is overlayfs on the btrfs disk,
  `/scratch` is read-only, `/w` is the host tree): it is proven by a permanent negative fixture that runs on `/w`, never by a
  mutant row.

### Stage order and the group volume

The gate run order is the one of "Group run: `just group-run`", "Order, gates and the mutants": tree hash at the start; the
sweep; the fast stage (`deny`, the mutant inputs per package, `card-fmt`, `card-clippy`; a red step stops the run, "Order, gates and the mutants" item 2); the gates (the chain: crate tier, extras, acceptance rows, node build, `card-rows`, `card-review`; the lanes beside it: `shellcheck`, `groups-check`, `reuse`, `flows`, `guards`, `secret-service`); the scope check of each generated scope (it reuses the
build that `card-review` left, and writes nothing on `/target`); only after a green gate and with the
disk floor, the generated scopes with a sweep before each; the closing sweep `ci-crate-clean-only /target prebuilt`;
tree hash at the end. A mutant after a red gate is never run, and no `ci-crate-review` runs after the mutants: the one test pass is the
`card-review` before them (on the build that the sweep before it forced), and the closing sweep and its post-check purge every mutant artifact.

Crates built from `/tmp` share `/target` with the build of `/w`, and an uplifted binary (for example
`/target/debug/pigeon-node`) may hold the last mutant's build. So after the mutant stages only the sweep (the closing one) runs on
the volume of the run, nothing builds `/w`, and `pigeon-target` is never refreshed from the volume of a run between the start of the mutant
stages and the end of the closing sweep. The risk is wider than the uplift: cargo takes a `/w` source older than its artifact as
fresh, so a build of `/w` on that volume reuses the artifact of the crate a mutant last built (probe T9). What makes the stage
order safe is that the clean of `ci-crate-clean-only` (the sweep before each scope and the closing one) runs `cargo clean -p` of every
package whose source is null and then sweeps its fingerprints and checks that none is left (the justfile, "Review mode").

The guards lane builds in its own folder of the same volume, `/target/guards-lane` (it is swept like `/target`, so the guard tool's `cargo clean -p pigeon-guards`, which deletes
by target name in `deps/`, cannot reach a test binary of the chain). The warm volume holds that build (the rebuild of "Warm volume" builds the guard tool and its dependencies there), so the first run on a clone takes the 345 to 400 s of a warm folder,
not the 844 s that a cold one measured. The folder keeps the build between runs and
holds 3.8 GB on a warm volume, on top of the rest of `/target`.

A stopped stage is run again whole: there is no resume, defer or skip, and no per-row disk check (`./dev` keeps its own `DEV_MIN_FREE_GB`).

### Probe facts (cargo-mutants 27.1.0, nextest 0.9.149)

Run on a warm clone of `pigeon-target` (a throwaway volume), `DEV_SCCACHE=0`,
`DEV_DOCKER_ARGS='--network none'`, the exact production call. Tools: cargo-mutants 27.1.0 (`/opt/cargo-mutants/bin`, off `PATH`),
cargo-nextest 0.9.149, GNU bash 5.2.15, mawk 1.3.4, GNU patch 2.7.6, just 1.59.0, shellcheck 0.11.0 (the script passes
`shellcheck -x -s bash`). The probe logs are kept outside the repository.

- T1, copy mode. cargo-mutants builds in `/tmp/cargo-mutants-<name>.tmp` and writes the artifacts to `/target`
  (`--copy-target=false`). Every mutant log has a `Compiling <pkg> v<version> (/tmp/cargo-mutants-...tmp/<dir>)` line and the
  baseline log has its own (3 lines for `pigeon-proto`; `grep -L Compiling` over the mutant logs prints nothing). `/w` gets no
  `mutants.out` (0). `--output <dir>` fails when `<dir>`'s parent is missing, so `mutants-diff` creates `/target/mut`.
- T2, cost, real crates. `/w` is 55 MB; `cp -a /w` takes 1 s and `diff -rq --no-dereference /w <copy>` 0-1 s, so the compare after
  every row is cheap. `pigeon-proto`, filter `payload_envelope`: 4 mutants in 8 s (3 caught, 1 unviable), volume +29 MB.
  `pigeon-node`, filter `nonce_source`: 1 mutant in 26 s (baseline 16 s build), volume +347 MB. Growth for both: 376 MB, well under
  1 GiB.
- T3, trailing arguments. `-- -E <filter> --no-fail-fast` (`--fail-fast` for a default scope) reaches nextest for the baseline and every mutant. A `--in-diff` whose
  `+` lines differ from the source (even by a trailing space) is refused by cargo-mutants with exit 5, "Diff content doesn't match
  source file", and no mutant runs.
- T4, flags. `--in-diff`, `--package`, `--test-package`, `--test-tool nextest`, `-j`, `--copy-target`, `--no-config`,
  `--output`, `--list` exist as written above.
- T5, nextest. Exit codes: 0 pass, 4 no test run, 100 a test failed, 101 the build failed. Line formats: `FAIL [` for a failed
  test, `SIGABRT [` for an abort (a log with only an abort has no `FAIL [` line, so an abort-only log is no kill),
  `TIMEOUT [` for a timeout, `SLOW [` for a test past its slow period, `TERMINATING [` for one that nextest is ending. A mutant whose log holds both a `TIMEOUT` line and a `FAIL` or `SIGABRT` line is
  listed by cargo-mutants as caught, never as a timeout, so a generated row is checked in its log: it is a kill only when its first `FAIL` line stands before the first of the three.
  `--run-ignored` has no environment variable.
- T6, packages. `--package a,b` is read as one package name: 0 mutants and exit 0. A repeated flag
  (`--package a --package b`) finds the mutants of both; the recipe passes its one package. A diff that adds a comment only finds 0 mutants (exit 0), which
  the recipe turns into exit 65.
- T7, the uplift. `sha256(/target/debug/pigeon-node)` was `e0ea9483...96ca` before one copy build of a `pigeon-node` mutant
  and `e7d8289d...0963` after (size 47980056 to 48245912 bytes): the uplift is overwritten. The rule of "Stage order" stays.
- T9, smoke. `just mutants-diff` on a diff with changes: base and sha256 printed, exit 0; with none: exit 65. `just mutants`
  with a missing or empty diff: exit 2; with a scope of 0 mutants: exit 65; with a bad list argument: exit 2.
- Open check for the parity run (not measured): a later `just mutants` scope on the same volume must show `Compiling` in its
  baseline log for every crate an earlier scope mutated; otherwise it could link against a still-mutated crate.
- T10. `just shellcheck-scan`: exit 0.

## Card worktrees

A linked worktree is a git worktree of the main tree. It sits next to the
main one at `<main>-wt/ps-<number>` (for example `../new-pigeon-swarm-wt/ps-<n>`),
on a branch of its own, cut from the branch checked out in the clean main tree
(a stage branch, or `main`). `./dev` is tracked, so every worktree has its own
copy, and that copy behaves like this:

- **Mount.** The worktree it belongs to is mounted at `/w`, exactly like the
  main tree. A source path is `/w/...` in every tree, so the compiler-cache
  keys (see "Compiler cache") of the same source match across trees.
- **Own target volume.** Unless `DEV_VOL_TARGET` is set, the default target
  volume of a linked worktree is `pigeon-target-<name>` (`pigeon-target-ps<n>`
  for `ps-<n>`); the main tree keeps `pigeon-target`. Two worktrees never share
  build artifacts. The registry, git and compiler-cache volumes stay shared.
- **No cross-tree runs.** `./dev` refuses to run when the current directory is
  in another tree of the same repository (the main tree, or another linked
  worktree), before any docker call: the `./dev` of the tree you are in is the
  one to use. A directory outside every tree keeps working. Trees are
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
  (main or a linked worktree) ends it with a refusal, and a nested repository
  of another project or an unclassifiable `.git` file is stepped over. A
  submodule of a linked worktree whose gitdir lies under the main tree's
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
  refused for the `./dev` of every other tree, so a linked worktree that lost
  its `.git` in a cleanup cannot run the main tree's `./dev` against the main
  tree and its volume.
- **No guessing.** A `.git` that is neither a directory nor a link to a
  worktree of a main tree (a foreign or unknown gitdir), a `.git` that is a
  symlink, and a tree inside a `-wt` folder that is not a worktree (its `.git`
  was deleted, or it holds a real `.git` directory) make `./dev` refuse to run;
  it never falls back to the main tree's `pigeon-target` volume. A tree
  without any `.git` outside a `-wt` folder keeps the plain defaults.
- **Limits.** The target volume name keeps only the letters and digits of the
  worktree folder, in lower case: `ps-<n>`, `ps_<n>` and the same name in upper
  case (one outside `<main>-wt`) all get `pigeon-target-ps<n>`. Only the
  maintainer's worktree script makes linked worktrees, always as `<main>-wt/ps-<number>`;
  a hand-made worktree folder is not supported. A folder outside every tree whose `.git` file names the main
  tree's own `.git` (not `.git/worktrees/<name>`, so hand-made metadata that
  git never writes) is not a tree of the family: the main tree's `./dev` runs
  there as from any outside folder, on the main tree at `/w`.
- **Links to private files resolve in the container.** The maintainer's checkout
  holds private, untracked files (gitignored). A linked worktree links to them
  with absolute symlinks to the main tree, which would
  dangle inside the container (only the worktree is mounted at `/w`). `./dev`
  mounts the target of each such link read-only at its host path, so the links
  resolve and a command in the container cannot write through them. A link
  that points anywhere but at the same path of the main tree, that does not
  exist, or that is not a plain absolute path (`..`, `:`, relative) is refused,
  so nothing else is ever mounted. `./dev @where` lists the mounts as
  `studio_mount=<path>:ro`.
- `./dev @where` prints the tree kind, the `/w` mount and the target volume.
- Git does not work inside the container of a worktree: its `.git` file points
  to a folder outside the mount. Commands that need git (commits, `git worktree`)
  run on the host.

The worktrees are made and removed by the maintainer with a script that is not
part of the product tree (`create`, `remove` and `list`). `create` refuses a
main tree that is not clean and one with a detached HEAD (it reads the branch
checked out there), an existing branch or folder (compared case-insensitively,
as on APFS), a symlinked `<main>-wt` and a private path that is tracked in that
branch; it writes an absolute gitdir into the worktree whatever
`worktree.useRelativePaths` says and checks that `./dev` can classify it.
`remove` refuses a worktree with changes, one whose current directory is
inside it (by identity, so an other-case spelling does not help; a current
directory it cannot resolve is refused too), one with private outputs that were
not integrated (content or file mode), one with ignored files that nothing
covers, or whose branch is not merged into the branch checked out in the main
tree. Git deletes ignored files together with a worktree and `git status` does
not show them, so `remove` lists them (`git status --ignored`) and lets only
these go: the links to private files while each is still the symlink `create`
made (its target is the same file as the path in main; an editor that saves
through a rename turns the link into a regular file that holds the edit, and
that is refused), the copied private notes folders and `spikes/`, and build
output and system files named `target`, `node_modules`, `__pycache__` or
`.DS_Store`. Those four names match at any depth (`.gitignore` ignores
`target/` at any depth too), so a file under `docs/security/target/` is lost
with the worktree and never shows in `git status`: keep deliverables out of
folders with those names. Anything else that is ignored (for example
`e2e/artifacts/`, `docs/security/spikes/`) has to be integrated or moved first;
`--abandon` throws it away on purpose. Paths are compared whole, newlines in a
name included. `remove` assumes that no process is active in the worktree while
it runs: a file written between the scan and `git worktree remove` is not seen,
so end its processes first. An interrupted `create` is cleaned with
`remove --abandon`.

Tests: `bash tools/dev/dev-worktree-selftest.sh` (the `./dev` behaviour, with a
stub docker; the adversarial path forms A (other-case spelling), B (symlinked
`<main>-wt`), C (worktree outside `<main>-wt`), R (relative gitdir), U
(unclassifiable `.git`), N (repositories nested in a tree: a clone, a
submodule-style `.git` file), K (a tree in `<main>-wt` without a gitdir
file, or with a `.git` symlink or directory), Z (a folder the walk, the root
of `./dev` or a parent cannot read back: a name that ends in a newline, a
folder that cannot be entered) and X (a slot in `<main>-wt` that cannot be
classified, and the `-wt` folder itself) are permanent fixtures, each with
a planted-bug control, and the mounts of the private-file links are asserted on the `docker run`
line; `DEV_SELFTEST_SH=/bin/dash` runs the same checks with `./dev` under dash).
The selftest is not in `just ci-selftest`.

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
drops to your uid with `--clear-groups` and the socket is `root:docker 0660`
on the Linux host (the `stat` of the socket tells the group id; Docker Desktop's VM had `root:root`); the later
`-e DEV_GID` wins over `./dev`'s own.
Consequences: files created in the repo by that run have the group of the socket, `docker` on a Linux host
(`ls -l` shows it; the owner stays your uid); the `/w` repo path must not contain spaces (`./dev` splits
`DEV_DOCKER_ARGS` on spaces). `tools/dev/Dockerfile` and `entrypoint.sh` (the
image hash) are untouched.

**Risk: the Docker socket is root-equivalent.** Any process in that `./dev`
container can start privileged containers, mount any host path and read every
volume of the Docker daemon. Use the passthrough only for `just e2e` on your own
machine, never with untrusted code or in a shared session; the compile,
lint and test recipes need none of it. The e2e `tcpdump` sidecar also runs in
the host's network namespace (the daemon's own host, not a VM) with `NET_RAW` (+ `SETUID`/`SETGID`; no `NET_ADMIN`).

`just e2e` is the last recipe of the `justfile` and calls `e2e/harness/run.sh`;
it works from a clean checkout with one command (the harness builds the node
image first). Outputs land in `e2e/artifacts/<run>/` (pcap, logs, the full
`docker build --progress=plain` log, and the stderr of every guarded
command; `E2E_ARTIFACTS=<dir>` moves them). Only one e2e run at a time (fixed
project, network and subnet). `just e2e` runs the harness only (skeleton, F01, F08a); the e2e host step of "Group run" runs every runner
(F04, F05, F06 and F09 have only their own `run.sh`; F01 and F08a run inside the harness, their `solo.sh` runs one flow by hand) and is the e2e step of a gate run and of the gate.

### Platform run network

`e2e/platform/run.sh` builds the network of a run on a real platform (a Windows PC, a Mac): the nodes of the shipped
image on an internal network, and one TCP-only relay that publishes one port per node on one LAN address and
accepts one client address. Its shape, limits, checks and residual are in `e2e/README.md`, "Platform run"; this part
is what the host needs.

- **Two entry points, one network.** The platform's own test run (Windows PC or Mac) uses `run.sh up` with a
  `hardware` client: any unicast address on no host interface and no Docker network. A run of two instances
  of the desktop client on the Mac ("macOS app" below) is another client of the same relay and the same address
  file; it never starts a node of its own. Both use `down` at the end of the run, and one set of nodes serves one client
  run at a time.
- **Docker on the host.** Native Linux Docker only (the published ports, the `host` network of the capture and
  the source address of a container on the edge network are measured on a native Linux daemon).
  `up` needs `docker` and `docker compose` on the host shell (the same ones the harness uses), the `./dev` image
  is not involved, and nothing is installed on the host.
- **Source address.** A host process arrives at the relay as the host's own address, another Docker network as the
  gateway of the edge network, and a container on the edge network under its own address; `up` refuses a client that
  is any of the first two (the relay would admit or refuse the wrong machine) and the `n1` and `n2` checks prove
  the refusals.
- **The host firewall is not edited.** If the LAN client cannot reach the bind address, its p1 check fails and the
  run stops; opening the port for the client is the host owner's decision, not a step of this script.
- **Disk and containers.** The run needs no disk beyond the images and the volumes of the nodes (a few MiB each) and
  one capture file; it counts its containers against the spawn cap of 8 and `up` refuses above it.
- **Cleanup.** `run.sh down --prefix <prefix>` removes every container, volume and network of the prefix and fails if
  something is left. It selects containers and networks by the `<prefix>-` name only (never by the compose project
  label, which a container inherits from its image), so a prefix that another run's prefix extends with a hyphen also
  matches that run (choose prefixes where neither extends the other), and removes the run's own capture image
  `<prefix>-capture:e2e`;
  the node and relay images stay (`docker image rm` of them is the host owner's call, they are shared tags).

## macOS app

How to put the desktop client into a macOS app bundle. It is a development build for the Mac that builds it:
Apple has not signed it, and the app keeps its notice "Development build, test accounts only". macOS code is built only on a
Mac, because the `./dev` image carries no Apple SDK ("What is in the image"). What a Mac has proven so far, and what is still open, is in
[the macOS part of the desktop client rules](security/desktop-client.md#1-scope-and-status).

**Not opened from the Finder yet.** On a Mac (Apple silicon, macOS 27.3) the commands below made and signed the app, the last time on
2026-12-25. The program of an earlier build refused a wrong argument when it was started from a terminal. On 2026-12-25 the one block
under "Bundle and signature" ran whole on a Mac and ended with exit 0. Its last line, the `echo`, was added after that and has run only
on Linux, with stand-ins for the build and for the tools of macOS. On the Mac the block ran as a zsh script, with a scratch folder as
the home, and used dependencies of an earlier build: it has not run from zero, and nobody has pasted it by hand. On each of the days
2026-12-23, 2026-12-24 and 2026-12-25 the app was also started twice on an empty profile, with no account: the window came each time,
the app quit when asked, and macOS wrote no crash report. What the page in the window showed was not checked. Not tried: a start from
the Finder, an account in the window of this app, and any other version of macOS. For all of these, "Start" says how the app is built
to behave, not what was seen.

**Build it on the Mac that uses it, and never pass it on.** The signature names no author, so whoever receives a
copy cannot tell who built it, and the program holds paths of the build account. A bundle that was made on the same Mac has no quarantine mark, so macOS is expected to open it. macOS puts that mark on a copy that arrives by download and is expected to stop it; that is the right
answer, and this guide has no step around it.

### Build inputs

| Input | Version | Why the build asks for it |
| --- | --- | --- |
| Command Line Tools | 27.3.0 | `clang`, `swiftc`, `ld`, `make`, `git` and the macOS SDK; `perl` ships with the system. `pigeon-macos` compiles its Swift part (`crates/macos/swift`) with `swiftc`, always through `/usr/bin/xcrun`. `rusqlite` with `bundled-sqlcipher-vendored-openssl` compiles SQLCipher and OpenSSL (`openssl-src` needs `perl` and `make`); `aws-lc-sys` and `objc2-exception-helper` compile C with `clang` |
| macOS SDK frameworks | the SDK of the Command Line Tools (`xcrun --show-sdk-version`) | `wry` and `tao` link WebKit, AppKit, Foundation, CoreFoundation and CoreGraphics, `muda` links AppKit, `pigeon-platform` links Security. There is no GTK, `webkit2gtk`, `libsoup` or `libxdo` on macOS |
| `protoc` | 21.12 (`osx-aarch_64`), the same release as the 3.21.12 of the Linux image | the prost build scripts of `pigeon-proto`, `libsignal-protocol` and `spqr`; `PROTOC` names the binary. The release file `protoc-21.12-osx-aarch_64.zip` has the SHA-256 `96839af0caed64352442fc8236f4bdf7c1cd6efcfaa98fa5db37307a73fc7c70`; compare it before you unpack it. |
| Rust toolchain | the channel of `rust-toolchain.toml`, profile `minimal` with `clippy` and `rustfmt` | the release build of the client compiles through `clippy-driver`, so `clippy` is not optional. `rustup-init` 1.29.3 for `aarch64-apple-darwin` has the SHA-256 `63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f`; compare it before you run it. |

Homebrew, `cmake` and `pkg-config` are not needed (`aws-lc-sys` builds with `clang` on `aarch64-apple-darwin`). Set
`RUSTUP_AUTO_INSTALL=0`, as the Linux image does: a `rust-toolchain.toml` that names another version then fails instead of
downloading one.

### Build

When somebody else named the commit to build, compare its tree hash first; the two must be equal in every character:

```sh
git rev-parse 'HEAD^{tree}'
```

The build, the check of what was built and the bundle are one chain of commands, in the next part. It stops at the first failure.
A plain `cargo build --release -p pigeon-client` is a compile error by design ("Product builds through clippy-driver").

### Bundle and signature

Close the app first. Run the block from the root of the checkout, with `cargo` and `protoc` on the `PATH` and `PROTOC` set. Beside the
build itself it uses only tools that ship with macOS
([ADR 0020 section 4.1](adr/0020-distribution.md#41-macos) says why not `dx bundle`). It replaces the app in the `Applications` folder
of the home; the signature is the last change, because any later change to a file breaks it.

```sh
APP="$HOME/Applications/Pigeon Swarm.app"
(
  set -euo pipefail
  rm -f target/release/pigeon-client
  bash tools/dev/product-artifact-check.sh build --release -p pigeon-client
  test -x target/release/pigeon-client
  version=$(cargo pkgid --locked -p pigeon-client | sed 's/.*[#@]//')
  work=$(mktemp -d)
  mkdir "$work/AppIcon.iconset"
  for size in 16 32 128 256; do
    sips -z "${size}" "${size}" docs/assets/logo.png --out "$work/AppIcon.iconset/icon_${size}x${size}.png"
    double=$((size * 2))
    sips -z "${double}" "${double}" docs/assets/logo.png --out "$work/AppIcon.iconset/icon_${size}x${size}@2x.png"
  done
  rm -rf "${APP:?}"
  mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
  cp target/release/pigeon-client "$APP/Contents/MacOS/pigeon-client"
  cp apps/client/macos/Info.plist "$APP/Contents/Info.plist"
  cp -R apps/client/macos/en.lproj apps/client/macos/es.lproj "$APP/Contents/Resources/"
  plutil -replace CFBundleShortVersionString -string "$version" "$APP/Contents/Info.plist"
  plutil -replace CFBundleVersion -string "$version" "$APP/Contents/Info.plist"
  iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$work/AppIcon.iconset"
  rm -r "$work"
  codesign -f -s - -o runtime "$APP"
  echo "Done, the app is built and signed: $APP"
)
```

The build prints `product-artifact-check: ok: <n> artifacts, none with test-support, no marker name in a workspace file`. When the
build or its check fails, the block ends there: no bundle is written, and an app of an earlier run stays as it was. The program of an
earlier build is removed first, so it is never packed in place of the new one.
After a failure do not go on to the checks below: they would look at the earlier app and could pass.

Only the last line, `Done, the app is built and signed:` and the path of the app, means that the block worked. The block
prints it only when every step before it went well. These lines before it are normal and are no failure:

- warnings of the compiler during the build; one of them says that a package has code that a future version of Rust will reject;
- lines of the icon tool, `sips`, after the `product-artifact-check: ok` line;
- `replacing existing signature`, from `codesign`.

The icon comes from `docs/assets/logo.png` and from no other picture. Apple silicon runs no unsigned code, so the bundle gets
an ad-hoc signature (`-s -`), with the hardened runtime and no entitlement. The bundle has one program. If a framework or a second program
is ever added, it is signed on its own before the bundle; `--deep` is never used to sign.

Check the result:

```sh
APP="$HOME/Applications/Pigeon Swarm.app"
(cd "$APP" && find . ! -type d | sort)
plutil -p "$APP/Contents/Info.plist"
codesign --verify --strict --deep --verbose=2 "$APP"
codesign -dvvv "$APP"
codesign -d --entitlements - "$APP"
```

- The files are exactly these six: `Contents/Info.plist`, `Contents/MacOS/pigeon-client`,
  `Contents/Resources/AppIcon.icns`, `InfoPlist.strings` in `Contents/Resources/en.lproj` and in `es.lproj`, and
  `Contents/_CodeSignature/CodeResources`.
- `plutil` prints the 15 fields of [rule 37](security/desktop-client.md#212-no-switch-weakens-protection) and no other.
  `LSMinimumSystemVersion` is the major version of the only Mac on which this app was checked. It is not a protection: a
  direct start of the program ignores it. It is lowered only after the checks ran on that older version.
- `--verify` prints `valid on disk` and `satisfies its Designated Requirement`.
- `-dvvv` prints `Identifier=io.github.haskou.pigeonswarm.dev`, `flags=0x10002(adhoc,runtime)`, `Signature=adhoc` and
  `TeamIdentifier=not set`; the last command prints no entitlement key.

If the app does not start under the hardened runtime, that is a defect to fix, never a reason for an entitlement or for
leaving `-o runtime` out.

### Licence texts beside the app

This build is not passed on ("Build it on the Mac that uses it" above): somebody else who tests the app builds it on their own
Mac with the steps of this chapter, from a checkout that holds these texts. The app starts and works without this folder. It
collects, beside the bundle, the licence texts that any later copy of the app needs; the files and the signature of the bundle
stay as checked above. The texts are not all that such a copy needs: whoever hands on the program also owes its source under
section 6 of the AGPL (`LICENSE`), and this folder does not give it.

```sh
TEXTS="$HOME/Applications/Pigeon Swarm licences"
mkdir -p "$TEXTS"
cp notices/pigeon-client.txt "$TEXTS/third-party-notices.txt"
cp LICENSES/OFL-1.1.txt apps/client/assets/fonts/*.license "$TEXTS/"
ls "$TEXTS"
```

`ls` prints exactly these four files: `InterVariable.ttf.license`, `LiberationMono-Regular.ttf.license`, `OFL-1.1.txt` and
`third-party-notices.txt`. The last one lists the crates of the client for Linux and macOS ("Third-party notices" above);
the other three are the licence and the copyright lines of the two fonts inside the program, which are not crates.

**Test accounts only.** The code hash of an ad-hoc signature changes with the code, and macOS refuses a new build the
Keychain entry that an earlier build made. So this build stores no key in the Keychain: the password alone protects the account, the
app says so, and a later build needs only the password to open the account.

### Start

A double click in the Finder opens the app on the default profile folder of the user (rule 22 of the
[desktop client rules](security/desktop-client.md#25-two-instances-and-the-shared-key-store)). A second double click brings the running app to the
front. A second profile needs a folder of its own, given as a full path whose parent folder exists; the app makes the folder itself, closed to
other users:

```sh
open -n -a "$HOME/Applications/Pigeon Swarm.app" --args --profile-dir "$HOME/second profile"
```

`-n` asks for a second instance; without it macOS brings the first one to the front and drops the argument.

The app remembers no folder between starts. Whoever uses a second profile gives this whole command at every start, with the same
path. A start without the argument, such as a double click or the Dock, opens the default folder, `Library/Application Support/Pigeon Swarm`
in the home, and never the second one. While the app runs, a double click only brings a running window to the front, whichever
profile it shows. A path with a typing error is not refused when its parent folder exists: the app makes a new, empty profile there.
This follows from the code of the app (`apps/client/src/args.rs`, `apps/client/src/start_folder.rs`) and from the manual page of
`open`. On 2026-12-23, on macOS 27.3, the app was started twice by `open` with `--args --profile-dir` and a folder of its own, with no
account: the window came, the folder was closed to other users and held only the lock file of the app, and the default
folder was not made. A second profile beside a running app (`-n`) and a double click were not tried.

`--profile-dir` is the only argument of the app, and `--args` comes last, because everything after it goes to the app. The log goes to standard
error only, which a start from the Finder does not keep; `open --stderr <file>`, before `--args`, keeps it.

macOS asks for the local network permission when the app first connects to a node there. The answer can be changed in System Settings,
Privacy & Security, Local Network. The signature identifies one build only, so macOS may ask again after a new build.

### The address of a node

The first run asks for a node: `<name or IPv4 address>:<port>`, or the long form `/ip4/<address>/tcp/<port>/p2p/<node id>`.
The nodes for a run on a Mac come from the Linux machine ("Platform run network" above): `run.sh up` prints one long
address per node. The app shows the ID of the node that answered; compare all of it with the `/p2p/` part of that line
before you use the node. The lines hold addresses of the local network: keep them out of the repository.

Only written results go back from the Mac to the Linux machine. A profile folder, a recovery seed, a password and a
picture of the screen stay on the Mac and are deleted there.

## The security chip on a Mac

The tests of the Swift part of `pigeon-macos` (`crates/macos/src/sys/chip/tests.rs`) need Apple silicon with macOS 26 or
later, so every other run ignores them. The block below builds the tests twice, as a debug and as a release program, and
signs both the way the app is signed. The second program then loads the key files that the first one wrote, as after an
update of the app. That row comes before the rows of the changed files. Run it from the root of the checkout, with `cargo` on the `PATH`,
after `cargo fetch --locked --target aarch64-apple-darwin`; the block itself uses no network. It uses new throwaway keys and one
temporary folder, which it deletes at the end, and it installs nothing.

```sh
(
  set -euo pipefail
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  mkdir "$work/keys"
  export CARGO_TARGET_DIR="$work/target" PIGEON_CHIP_TEST_DIR="$work/keys"
  build() {
    cargo test -p pigeon-macos --lib --no-run --locked --offline "$@" 2>&1 | tee /dev/stderr |
      sed -n 's/^ *Executable .*(\(.*\))$/\1/p'
  }
  items() { security dump-keychain "$HOME/Library/Keychains/login.keychain-db" 2>/dev/null | LC_ALL=C awk '/^ *"svce"<blob>="pigeon-swarm/ { n++ } END { print n + 0 }'; }
  run() {
    "$work/$1" --ignored --nocapture --test-threads=1 "sys::chip::tests::$2" 2>&1 | tee "$work/log"
    grep -q "^test result: ok. $3 passed" "$work/log"
  }
  echo "tree: $(git rev-parse 'HEAD^{tree}')"
  git status --short
  sw_vers
  xcrun --sdk macosx swiftc --version
  cp "$(build)" "$work/first"
  cp "$(build --release)" "$work/second"
  for program in first second; do
    codesign -f -s - -o runtime -i io.github.haskou.pigeonswarm.dev "$work/$program"
    codesign -dvvv "$work/$program" 2>&1 | grep -E 'flags=|^CDHash='
    otool -L "$work/$program" | grep -E 'CryptoKit|swift'
  done
  find "$work/target/debug" -name libpigeon_chip.a -exec ar -t {} +
  before=$(items)
  run first chip_ 3
  run first new_keys_ 1
  run first written_keys_ 1
  run second written_keys_ 1
  run first changed_key_files_ 1
  after=$(items)
  echo "keychain items: $before before, $after after"
  test "$before" = "$after"
  echo "Done, the security chip passed every test"
)
```

Only the last line, `Done, the security chip passed every test`, means that the block worked. Before it:

- `git status` prints nothing: the tree is the commit.
- Each program has `flags=0x10002(adhoc,runtime)`, and the two `CDHash` lines differ.
- `otool` names `CryptoKit`. A library with `@rpath` in its path must have `weak` at the end of its line; without it the
  program does not start.
- `ar` names one object file for `chip` and another one for `software_keys`.
- `chip-row: raw rows = 4 of 4`, and two `chip-row: changed ciphertext byte` lines with `another result`.
- The sizes of the two key files, and the longest time of the probe, of `create` and of `derive`.
- Two `chip-row: same results in process` lines, with two process numbers.
- Eight `chip-row: changed P-256 file` lines and eight `chip-row: changed ML-KEM file` lines, one changed byte each. Each
  names the step that refused the file, `another result` or
  `ended the program`: CryptoKit stops a program that loads some of these files, so each one is asked in a child process that
  ends without a crash report. `the same result` is the one outcome that is a failure.
- Then two lines with a changed byte in both files, both exactly `Decapsulation`: the ML-KEM key is used before the P-256
  file is loaded. After them `chip-row: changed key files = 18 of 18`.
- The number of Pigeon Swarm entries in the login keychain is the same before and after. An entry under another name would not show.

No window and no question may appear while the block runs. `security dump-keychain` without `-d` reads names only, never a stored
value, and the block prints only the number of our entries. The output names the home folder. Replace that path before you send
it to anyone.

### The chip through the crates of the app

The second block asks the same chip through `pigeon-platform` and `pigeon-crypto`: the time limit, the classes of the errors
and the whole set-up of a hardware key, whose ML-KEM-1024 secret `pigeon-crypto` makes itself and compares with the answer of
the chip. It needs the build inputs of "macOS app" above, with `PROTOC` set, and the same `cargo fetch` first. It uses
throwaway keys, writes none of them to a file and deletes its temporary folder.

```sh
(
  set -euo pipefail
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  export CARGO_TARGET_DIR="$work/target"
  build() {
    cargo test -p "$1" --lib --no-run --locked --offline 2>&1 | tee /dev/stderr |
      sed -n 's/^ *Executable .*(\(.*\))$/\1/p'
  }
  items() { security dump-keychain "$HOME/Library/Keychains/login.keychain-db" 2>/dev/null | LC_ALL=C awk '/^ *"svce"<blob>="pigeon-swarm/ { n++ } END { print n + 0 }'; }
  run() {
    "$work/$1" --include-ignored --nocapture --test-threads=1 "$2" 2>&1 | tee "$work/log"
    grep -q "^test result: ok. $3 passed" "$work/log"
  }
  echo "tree: $(git rev-parse 'HEAD^{tree}')"
  git status --short
  sw_vers
  cp "$(build pigeon-platform)" "$work/platform"
  cp "$(build pigeon-crypto)" "$work/crypto"
  for program in platform crypto; do
    codesign -f -s - -o runtime -i io.github.haskou.pigeonswarm.dev "$work/$program"
    codesign -dvvv "$work/$program" 2>&1 | grep -E 'flags=|^CDHash='
  done
  before=$(items)
  run platform keystore::security_chip::mac_tests::real_chip_ 2
  run platform key_files::refusal_error::settings_tests:: 2
  run crypto hardware_key::real_chip_tests::real_chip_ 1
  after=$(items)
  echo "keychain items: $before before, $after after"
  test "$before" = "$after"
  echo "Done, the crates of the app and the security chip agree"
)
```

Only the last line, `Done, the crates of the app and the security chip agree`, means that the block worked. Before it:

- `chip-row: presence = NotEnforced` and `chip-row: remove = Ok(AbsentFinal)`.
- `chip-row: damaged ML-KEM key file = Some(KeyLost(KeyRejected))`.
- `chip-row: encapsulated secret equal twice` and `chip-row: opened again`, each for `new root key` and `existing root key`.
- For each of these two set-ups four `chip-row: changed` lines (`ciphertext`, `P-256 key file`, `ML-KEM key file`, `check`),
  all with `the key is lost`: the check of the locator refuses each before the chip is asked, and the program lives.
- The number of Pigeon Swarm entries in the login keychain is the same before and after.

What the first block says of windows, questions and the home folder holds here too.
