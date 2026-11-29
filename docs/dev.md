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
- Mounts a 6 GiB tmpfs at `/tmp-tests` (mode 1777). The card-tier recipes `card-test`, `card-always-on` and `card-doc-readers` run nextest
  with `TMPDIR=/tmp-tests`, because fsync on the disk was most of the test time (730 tests: 83.6 s on disk, 22.1 s on
  tmpfs). Mutant copies, target dirs, `just test` (the milestone gate) and the `#[ignore]` measurements stay on disk.
  An owner run can use it too: `./dev env TMPDIR=/tmp-tests cargo nextest run -p <crate>`.
- Sets `CARGO_BUILD_JOBS=8` by default (16-thread, 32 GiB host). A session that
  runs several builds at once sets a lower value in its environment; override per
  call: `CARGO_BUILD_JOBS=2 ./dev cargo build` on a host with little memory.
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
output first (`cargo clean -p` and a fingerprint sweep), and the producer does
the same on every group run before its card tier (`just ci-crate-clean-only
/target`, "Group-run mutants"). Measured on 2026-11-11 before the sweep:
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
`[profile.dev]` (`./dev` already passes it, 0 bytes), a clone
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
3b. sweeps `pigeon-target-next` in one `./dev` container: `just ci-crate-clean-only`
   (`cargo metadata --locked`), the review sweep of the justfile, reused and not
   copied (`cargo clean -p` of every package whose source is null,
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
refuses a volume without it (message: the build did not finish, run it again without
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
the rebuild keeps its own content; it is not touched. Self-test, run through `./dev` (it needs `just` and `python3`),
with planted-bug controls (a busy check, a room check or a completion-marker
check that never refuses, a build that does not fail the run, a sweep failure
that does not stop the run before the marker, a workspace fingerprint left under
`debug`, `tests/trybuild` or `keylint-ws`, an orphan left behind, a live
executable or a proc-macro `.so` deleted; the sweep runs for real on a fixture
target folder with a fake `cargo`):
`./dev bash tools/dev/warm-target-selftest.sh`.

## CI recipes

`./dev just ci` runs every stage, prints a FAIL line for each red stage, and exits 1 when any stage was red. Each stage
starts under `env -i` with a literal list of names (see "The stage runner" below). Run a
stage alone while iterating:

| Recipe | Checks |
| --- | --- |
| `./dev just guards` | The gate: architecture rules of spec section 2.2 (crate graph, ADR 0004) as the three families below, always all of them, in this order, with no selector, variable or environment read on the path: `guards-self-tests` (the guard tool's own fmt, clippy and tests), `guards-scan` (the guard tool over the real workspace, which it reads as the tracked files of `git ls-files`: an untracked file is not scanned by a local `just guards`, and the gate tree is a checkout, so a file counts once it is tracked; then the file-size counter `tools/refactor/loc.py --limit 400 crates apps`, which prints a `WARNING` line for a non-test Rust file over 400 lines and never fails), `guards-keylint` (the key-type lint, below). `just ci` keeps it as its `guards` stage |
| `./dev just guards-card` | The same families on the card tier (stage `guards` of `ci-crate` and `ci-crate-group`; no parameters): the selector's own self-test first, then `guards-scan` always and the other two families only when the changed files can turn them red, and inside the keylint family its `selftest`, `audit` and `currency` stages only when the changed files are their inputs ("Guard families on the card tier" below). The gate is `guards`, never this |
| `./dev just clippy` | `-D warnings`, nine plain rows, each reading code the others cannot reach (see "Clippy rows" under "Per-target checks"): the workspace with `--all-targets`; `pigeon-platform` on `wasm32-unknown-unknown`; `pigeon-node` and `pigeon-cli` each alone (no dev targets, so no dev-dependency feature is switched on), in the dev and in the `--release` profile; `pigeon-platform` on `x86_64-pc-windows-msvc` and `aarch64-apple-darwin` (`--all-targets --no-deps`); `pigeon-win32` on `x86_64-pc-windows-msvc` with `--all-targets`. It depends on `lint-oracle`, which runs first: no row starts when the oracle is red |
| `./dev just lint-oracle` | The compiler oracle of the clippy rows (`tools/dev/lint-oracle.sh`, "The compiler oracle" under "Clippy rows"): five planted crates per (target, profile, all-targets) tuple of the rows, run with real cargo in the environment it inherited, and the exact text of the `clippy` and `lint-oracle` recipes. `just clippy` runs it first |
| `./dev just deny` | `cargo deny`: licences compatible with AGPL-3.0-only, RustSec advisories, duplicate versions, sources (`deny.toml`) |
| `just deny offline` | The same three `cargo deny` runs with `--offline`, over the advisory database that the host fetched before (the form `just group-run` uses, which has no network; "Group run: `just group-run`"); any other argument is refused |
| `./dev just group-run PS-NNN ...` | The producer's group run, one fixed call line with a network-less container ("Group run: `just group-run`"): tree hash, preflight, sweep, gates, then the generated mutants of each card, one run directory with a log per stage and the seconds per stage |
| `./dev just product` | The product binaries (`pigeon-node`, `pigeon-cli`) are built without tests, benches, examples or `--all-features`, so the `test-support` features of `pigeon-crypto` and `pigeon-platform` (switched on by dev-dependencies) cannot be unified into them. `tools/dev/product-artifact-check.sh` has six subcommands (the sixth, `notices`, is the third-party notices check, see "Third-party notices"). `build` runs `cargo build --locked` with the JSON message format and fails when a workspace artifact was built with `test-support`, when `pigeon-crypto` or `pigeon-platform` was not built at all (an empty log never passes), when a `compiler-artifact` line lacks `package_id` or a parsable `features` array, or when a built library or binary contains the mangled name (`<length><name>`) of a `test-support` item (`PAC_MARKERS`). `scan` refuses a `cargo` line that builds (`b`, `build`, `install`, `rustc`, `r`, `run`, after any `+toolchain` or `-option`) with `--tests`, `--test`, `--all-targets`, `--all-features`, `--benches`, `--examples` or the feature. `wiring` checks that the `product` recipe body runs the checker `build`, `scan` and `sync`, each alone on its line with plain arguments (no `\|\|`, `;`, `&`, `$`) and with no other line in the body, and that each product Dockerfile is a closed list: only the instructions in `PAC_DOCKERFILE_INSTRUCTIONS`, no exec-form `RUN`, no `cargo` word in a `RUN`, and every `RUN` has a shape in `PAC_DOCKERFILE_RUN_PATTERNS` or `PAC_DOCKERFILE_RUN_EXACT` (the build `RUN` is `bash tools/dev/product-artifact-check.sh build --release -p <package> && install ...` and nothing else; a new `RUN` needs its shape added there in a reviewed change). Comments never count. `sync` lists the items gated by `feature = "test-support"` in `crates/crypto/src` and `crates/platform/src` and fails when one is neither in `PAC_MARKERS` nor in the reviewed exclusion list (`PAC_SYNC_EXCLUDED`, with a reason each): add the name of every new `test-support` item to one of them. Negative control: `bash tools/dev/product-artifact-check.sh build --all-targets -p pigeon-node` must exit 1 naming the feature. The checker's own tests with planted bugs (every marker, malformed logs, scan and wiring escapes, sync) run first (docker-free: `bash tools/dev/product-artifact-check-selftest.sh`) After that, every workspace member is checked ALONE with `bash tools/dev/product-member-check.sh`: one `cargo check -p <member> --locked --lib --bins` per member (`--lib` or `--bins` only when the member has that target; a member with neither is skipped with a reason), no dev targets and no feature switch. Cargo unifies features per invocation, so `cargo check -p a -p b` or a workspace clippy would compile a name gated behind a feature that only `b`, or a dev-dependency of `b`, enables into `a`; a product crate calling a test-support-only constructor would stay green. The member check reports every failing member and fails when no member was checked; its own tests (stub cargo, docker-free: `bash tools/dev/product-member-check-selftest.sh`) run before the build, and `wiring` requires both lines in the `product` recipe. `wiring` also requires the line `notices check` once, alone, and no other `notices` line in the body. Negative control: a call of `TemporaryIdentity::generate_with_registration_id` planted in `crates/node/src` fails this stage (E0599 for `pigeon-node`) while `cargo clippy --workspace --all-targets` passes. |
| `./dev just notices` | Rewrites `notices/pigeon-node.txt` and `notices/pigeon-cli.txt` with cargo-about, offline and locked ("Third-party notices"). Run it after every `Cargo.lock` change and commit the files. |
| `./dev just notices-check` | The same generation into a temporary folder: exit 1, naming the file, when a notices file is stale or missing, when a required text is missing, or when `about.toml` `accepted` differs from `deny.toml`. It is the line `notices check` of the `product` recipe, so `just ci` and the group run hold it; its negative controls are in `tools/dev/product-artifact-check-selftest.sh` (`just ci-selftest`). |
| `./dev just test` | `just node-prebuild` (the node the node-spawn tests run, below), `just test-split-check`, then `cargo nextest run --workspace` twice: `-E 'not group(nested-cargo)'` (`ci`) and `-E 'group(nested-cargo)'` (`ui`), see "Prebuilt node and the two passes". Capped for the 7.5 GiB VM: 4 tests at a time, at most 2 real-Argon2id tests and 1 nested-cargo test among them (see "Test memory: nextest threads and groups"). `tools/dev/nextest-groups-check.py` runs first and fails when a nested-cargo test is not in its group; its own tests with planted heavy tests run in `just ci-selftest` (docker-free: `bash tools/dev/nextest-groups-selftest.sh`) |
| `./dev just shellcheck` | Shell lint: the pinned `shellcheck` over `dev` and every shell script under `e2e/` and `tools/` (see "Shell lint" below); the stage's own tests, with planted bad scripts, run first |
| `./dev just reuse` | REUSE 3.3 compliance of the repository (`tools/guards/reuse-lint.sh`: scope list, negative controls; `e2e/artifacts` and `e2e/.cache` are left out) |
| `./dev just wasm` | Crypto on the web target (spec §2.2.2 gate G1): `cargo test --target wasm32-unknown-unknown -p pigeon-crypto` on Node 22 or later and in headless Chromium, with real libsignal cryptography. Runs in a derived image that `./dev` selects by itself (see "The wasm stage" below); the checks' own tests run first |
| `./dev just flows` | Flow registry `e2e/flows.yaml` against `e2e/flows/` and the flow table of `e2e/README.md` (`tools/flows/check_flows.py`), no generated output in the tree, Markdown and HTML links resolve (`tools/flows/links_gate.py`: `lychee` offline with `tools/flows/lychee.toml`, so local targets exist and `#fragments` match a heading slug or an `id`, in Markdown and in `site/*.html`; external links are allowed, never fetched; the wrapper adds the rules lychee passes silently: an undefined `[text][label]` or an unused `[label]: target`, an empty or absent scope entry, a file that is not UTF-8 or has glob characters in its path, a `<base>` element, a target outside the repository, an exit code of lychee that disagrees with its report, a `.lycheeignore` in the root, an HTML link that lychee skips silently: in `script`, `noscript`, `pre` or `code`, with `rel=nofollow`, a `prefix` attribute or a disabled stylesheet), no Spanish or unknown file types in README, CONTRIBUTING, SECURITY, docs, `design/`, `site/`, `e2e/flows.yaml` and `e2e/README.md` (`site/` is a required scope; `.figcraft` and images are binary), no internal card ids in README, CONTRIBUTING, SECURITY and the top-level `docs/*.md` (`check_card_ids.py`), `site/check_site.py` static checks; the checkers' unit tests run first |
| `bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card>` | Host only (needs Docker and the caller's `./dev` image; it starts containers, so it cannot run inside `./dev`): the Secret Service adapter against a bus in another pid namespace. A step of every slice end and every gate, and of the card tier of a card that touches `zbus`, `rustix`, `nix` or the bus adapter ("The cross-namespace test" and "Host steps at the slice end and the gate" below). Not part of `just ci` |
| `just public-api <package>` | Host only (needs Docker). Prints the public API of one crate, one item per line, sorted, for a before/after diff of a refactor: `just public-api pigeon-crypto > before.txt`, refactor, `just public-api pigeon-crypto > after.txt`, `diff before.txt after.txt` (empty = same API). Uses `cargo-public-api` 0.52.0 and `nightly-2026-10-01` (rustdoc JSON is nightly-only), both pinned in `tools/refactor/Dockerfile`, a derived image built on first use on top of the `./dev` image (main image untouched; first build takes several minutes). The nightly is the `minimal` profile for the host triple only (no `rust-docs-json` component, no cross-target rust-std), and `cargo-public-api` builds in its own folder that the same layer removes, so `/target` of the image stays empty. Build output goes to its own volume `pigeon-target-refactor`. Without `just`: `bash tools/refactor/public-api.sh <package>`. `PUBLIC_API_ARGS` overrides the default `--omit blanket-impls,auto-trait-impls` |
| Generated clippy sets (removed 2026-11-02) | Gone: `just clippy-sets-check`, `just clippy-sets-regenerate`, the `clippy-sets*.sh` scripts, the `[[generated]]`, `[[generated-closure]]` and `[[generated-stamp]]` tables of `tools/guards/clippy-bans.toml`, the `pigeon-guards clippy-sets` command and their tests. All 51 generated blocks were staged (`applies-to = "none"`) and none was applied, so they banned nothing, while every `Cargo.lock` change turned `just guards` red. Every `clippy.toml` of the repository was byte-identical before and after the removal. The `[[ban]]` entries and the reviewed pin table are unchanged, and the list reader still refuses a table it does not know, so a leftover `[[generated]]` fails `just guards`. The pinned nightly of `tools/refactor/Dockerfile` stays for `just public-api` and the key-type lint |
| `just loc [--limit N] [dir ...]` | Non-test code lines per Rust file under `crates/` and `apps/`, largest first; files over 400 code lines print a `WARNING` line and never fail. A file over 400 is a review prompt to check for several responsibilities; a split needs a named responsibility, never the number alone. Blank lines, comment and doc lines (`//`, `///`, `//!`, block comments) and test code (`#[cfg(test)]` items, files they declare, `tests/` and `benches/` directories) are not counted. A parse problem or an empty scan is an error, never a zero. Tests run in `just flows` (`tools/refactor/test_loc.py`). `guards-scan` runs it as its last line with `--limit 400`, as a warning (no Rust wrapper) |

## Coverage report: `cargo llvm-cov nextest`

Every milestone gate carries a line-coverage report of the product code
(`.studio/guides/gates-and-milestones.md`, "Coverage report"). It is a report, not a
threshold, and it has no recipe: it is the standard `cargo llvm-cov` run inside `./dev`, on a
throwaway volume, in a heavy slot (`.studio/guides/docker-resources.md`), once on the gate
tree. No e2e run and no other build may run beside it. The first report is
`internal/gates/M1.4-coverage.md`.

```sh
DEV_VOL_TARGET=pigeon-<card>-cov DEV_MIN_FREE_GB=60 DEV_SCCACHE=0 ./dev bash -c '
set -uo pipefail
python3 -I tools/dev/nextest-groups-check.py || exit 1
cargo llvm-cov clean --workspace || exit 1
eval "$(cargo llvm-cov show-env --sh)"
just node-prebuild || exit 1
export PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node"
status=0
cargo nextest run --workspace --locked --no-fail-fast --no-tests=pass -E "not group(nested-cargo)" || status=$?
cargo nextest run --workspace --locked --no-fail-fast --no-tests=pass -E "group(nested-cargo)" || status=$?
exit $status' > ../scratch/<card>-cov-run.log 2>&1
```

The two reports come from the profile data that run left in the volume (13 s each; the
volume stays until both are written, then `docker volume rm pigeon-<card>-cov`). The
per-function list is the `functions` array of the JSON: a function no test executes has
`count` 0 for every instance (a generic has one entry per instantiation, summed by file and
first line):

```sh
for kind in lcov json; do
  DEV_VOL_TARGET=pigeon-<card>-cov DEV_MIN_FREE_GB=60 DEV_SCCACHE=0 ./dev bash -c \
    'eval "$(cargo llvm-cov show-env --sh)"; cargo llvm-cov report --'$kind > ../scratch/<card>-cov.$kind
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
- `DEV_SCCACHE=0` as in the group run (no compiler wrapper in front of the llvm-cov wrapper).
- A node child that the harness kills (`Drop` of `NodeProcess` kills it) and a process that ends in
  `std::process::abort()` write no profile: a function reached only there shows as unexecuted.
  A `const fn` that only a `const` item evaluates shows as unexecuted too. The gate report names
  each such row with its reason.

Measured on 2026-11-21, 16 threads and 32 GiB, load about 8 from other work, volume
`pigeon-ps1444-cov`: build 4 min 5 s cold (node 2 min 8 s, test targets 1 min 57 s); the whole
run on the built volume 18 min 2 s (`ci` pass 8446 tests in 667 s, `nested-cargo` pass 46 tests
in 374 s, 2 slow); 23 GB in the volume after the run; 8492 tests, all passed.

## Residual outside the repository

The guards and the gate scripts hold against a careless contributor (the T1 class of ADR 0004 section 10): a shape that such a contributor can produce is an escape, it fails the gate and is closed in code, and so is a fact that the diff cannot show (dependency or macro output, feature unification, the compiled set, shipped artifacts). They cannot hold what runs before or beneath them, or a deliberate writer to the repository, and they are not read as a proof about these. A check-gaming edit of a gate file is held by the `GATE-CHANGE` verdict, the approve of the security-lead or the technical-director and the diff-tree hash of ADR 0004 section 10, row 8; a check-gaming shape in product source is held only where a compiler-level holder sees it, and every other such shape (the module-tree reference shapes that the tracked-file walk no longer follows) is row 6 of that section. Three things sit outside the repository, and a change in one of them changes what every row runs: the host shell that starts the wrapper (`./dev` forwards into the container the names of its own list, and it appends `DEV_DOCKER_ARGS` raw to `docker run`, so `-e RUSTFLAGS=...` set there reaches the container; a shell function or alias on the host that replaces the wrapper or `docker` itself runs before any file of the repository), the Docker daemon (its configuration, a registry mirror, an image tag that is rebuilt under the same name), and the base images that the Dockerfiles pin by digest (trust in a base image is trust in its publisher at that digest). Five more are named in ADR 0004 section 10: the fetches of an image build (the rustup components, targets and toolchain installs, `cargo install` and the apt mirrors in the four Dockerfiles `tools/dev/Dockerfile`, `tools/guards/keylint/Dockerfile`, `tools/refactor/Dockerfile` and `tools/dev/wasm/Dockerfile` are not pinned by digest, and a digest-pinned base image does not cover them), the named volumes (the extracted registry source is not re-verified), an edit of a gate file (the `justfile` stage list and recipe bodies, `deny.toml`, `clippy.toml`, a script no self-test reads: no test pins them, so one edit turns nothing red, in the working tree or at the gate; review holds it, and the two-step lane has one reviewer), the Forgejo gate executor (the runner as the host user, the token file that can write a commit status, the reused volumes, the host steps that run scripts of the head tree with the Docker socket; "Done evidence and the Forgejo gate executor" below), and a `--cap-lints` flag in the environment of the build (`--cap-lints allow` or `warn` in `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` or `CARGO_TARGET_<host>_RUSTFLAGS` lifts `forbid(unsafe_code)` for every member, `deny` does so for a source that carries `allow(unsafe_code)`, and only code or configuration on the gate can set it; the files of the repository that can carry it (the `justfile`, `dev`, the Dockerfiles, everything under `tools/` and `e2e/`) are gate paths, so an edit of one needs the `GATE-CHANGE` approve and is row 6, the "edit of a gate file" row, whatever the spelling of the flag, and a cargo configuration file is refused anywhere by the clippy-cfg rule while `tools/guards/keylint/lib-holders.sh` requires the root configuration to decode empty; every other route of the environment, a flag held in a file that an exported variable names, and a configuration file in `CARGO_HOME` or `.cargo`, is refused at the clippy stage by the compiler oracle `tools/dev/lint-oracle.sh`, a dependency of the `clippy` recipe: a flag that reaches `CARGO_ENCODED_RUSTFLAGS` of a build script is refused whatever its kind, a profile flag needs a cargo that accepts unstable features and the `stable` case refuses such a cargo, and every stage starts with no `JUST_` variable, so no variable can skip the oracle (code that a shell of the gate runs from a file or a variable is the "edit of a gate file" row); a compiler wrapper is held there for caps and lint lowering only, and its other flags are the "edit of a gate file" row; what sets the environment of the outer `just ci` process itself (the host shell, `DEV_DOCKER_ARGS`, for example `JUST_DRY_RUN` or `JUST_JUSTFILE` on that one process) is the host shell row; ADR 0004 section 10, rows 1, 6, 7 and 8, names the closing card of each). They are accepted as residual only by a decision recorded in that ADR with the user's sign-off on each row, not by a guard; the milestone gate runs on the Forgejo runner in a checkout of the milestone tip with a new target volume (the milestone mode of the job, "Done evidence and the Forgejo gate executor" below) so that it does not rely on the state of the working tree or of an earlier build.

## Key-type lint: libsignal key types only inside `crates/crypto/src/keys`

`just guards` ends with `just guards-keylint` (the library `tools/guards/keylint/lib.sh` and its parts, with one justfile recipe per stage), a rustc driver (spec section 2.2, spec section 3.13.7, plan decision D8 A6). It reads the type-check results of every body and item of every workspace member and refuses any type that reaches a libsignal key type outside `crates/crypto/src/keys`. A text scan or a clippy `disallowed-types` row cannot hold this: `bytes.try_into()?` names no type, and clippy sees only the types a line spells.

**What it checks.** The key types are the libsignal rows of `disallowed-types` in `crates/crypto/clippy.toml` (`PublicKey`, `PrivateKey`, `KeyPair`, `IdentityKey`, `IdentityKeyPair`, `kem::Key` with any arguments, `kem::KeyPair`); there is no second list. Per body (typeck results of the root owner, so closures, `async` blocks, constants, statics and inline constants are included): the type of every expression, pattern, binding and local, the generic arguments of every path and method call (`check::<PublicKey>(bytes)`), the adjusted types (auto-deref and overloaded deref targets) and the pattern adjustments (on the pinned nightly every peeled type lies inside the type of the pattern itself, so this channel is a guard for a later compiler and no fixture reaches it alone), and the types a coroutine holds across an `.await`. Per item: fields, aliases, constants, statics, associated types, function signatures, `impl` headers, generic defaults, where-clauses and the bounds of `impl Trait`. Every type is walked (`Ty::walk`: generic arguments, references, tuples, arrays, function pointers, trait objects, closure arguments, so `Option<KeyPair>` and `Result<PublicKey, _>` count) as the compiler recorded it and again after normalization, with an opaque `impl Trait` revealed to its hidden type. Inside or outside is decided by the module and the source file of the item that owns the body, never by the span of an expression. The adapter is the library of the package `pigeon-crypto` (entry `src/lib.rs`, a normal build or `--test`) at `crates/crypto/src/lib.rs` below `KEYLINT_ROOT`, and its folder is the `src/keys` next to that file; every other unit is outside, whatever its crate or folders are called (an integration test named `pigeon_crypto` with a `keys` folder, or another package whose library is called `pigeon_crypto`, is checked like any other code). A key row that no longer resolves, or that names an alias, a function or anything but a struct, enum or union (with modules on the way), fails the run. Macros and files: a macro written in the adapter but invoked elsewhere is outside; a file pulled into the adapter with `#[path]` or `include!` from outside `src/keys` is outside; there is no exemption for tests, file names, `#[allow]` or `cfg(test)`. Findings are errors of the driver diagnostic context, not lints, so `#[allow]`, `#[expect]` and the suppression of lints in external macros cannot hide them. It does not claim: the contents of the adapter newtypes (a field is not walked), libsignal containers as values (their key getters are bans in `clippy-bans.toml` and their results are caught here), dyn-erased values, code inside libsignal, and edits inside `src/keys` (the digest test of `crates/crypto/tests/it/keys_digest.rs`).

**How to run it.** The driver needs the pinned analysis nightly with `rustc-dev`, `llvm-tools` and `clippy`, which the `./dev` image does not carry (and must not gain: editing `tools/dev/Dockerfile` rebuilds everyone's image). It runs in a derived image, built on the host from the `./dev` image and the recipe in `tools/guards/keylint/Dockerfile` and `pin.env`:

```sh
bash tools/guards/keylint/image.sh   # on the host; prints pigeon-ps796-nightly:<./dev image tag>; first build takes minutes
./dev just guards                    # ./dev selects the image by itself
DEV_WASM=1 ./dev just ci             # the wasm image is built on top of it
```

`./dev` uses the derived image for `just guards`, `just guards-keylint`, `just guards-card`, `just ci`, `just ci-crate` (`DEV_KEYLINT=1` forces it, `DEV_KEYLINT=0` forbids it; `KEYLINT_IMAGE_REPO` renames the repository). It never builds it: when the image is missing, or was built from an older recipe (`Dockerfile` or `pin.env` changed), `./dev` stops and prints `bash tools/guards/keylint/image.sh`, so the lint cannot pass in an image that lacks the driver. The selection is `tools/dev/keylint-image.sh`; its docker-free test is `tools/dev/keylint-image-selftest.sh` (`just ci-selftest`). Products never use the image: they build on the stable toolchain. In any other image the `toolchain` stage fails with the reason, because a lint that cannot run never passes. `KEYLINT_STAGES="build"` (a subset of `selftest toolchain cargo-config build workspace release-clippy audit doctests merge currency`) runs part of it while iterating (an unknown stage name is refused with exit 2, and a subset run ends with a `PARTIAL` line naming the skipped stages and exit 3, so it never reads as a pass of the lint); `./dev` passes `KEYLINT_STAGES`, `KEYLINT_TARGET` and `KEYLINT_WS_TARGET` into the container; `KEYLINT_TARGET` and `KEYLINT_WS_TARGET` move the two build folders (default `/target/keylint` and `/target/keylint-ws`, in the card volume). The first run builds libsignal and the other dependencies for the nightly (`check` for `--all-features` and for default features, plus the build the doctests need): expect many minutes, then a warm volume makes it fast.

**Stages.** `selftest` (docker-free checks of `lib.sh` and `image.sh` with planted bad input, and the scan of the shell scripts under `tools/guards/keylint`, `tools/dev` and, when present, `tools/studio` by `shell_pipes.py`: every grep that stops at its first match (`-q`, `-l`, `-L`, `-m` and their long forms) must name its input (a file, `<` or `<<<`), because under `pipefail` a reader that stops early kills the writer of a pipe and a match reads as no match; every function that reads a pipe (after a `|`, or in the body of a group, loop, `if` or `case` that follows one, unless the call has a `<` redirect of its own) must be on the reviewed list in `lib.sh` with a drain proof in `selftest.sh`, and a listed function that is no longer piped into is refused; a text the scan cannot read to its end (an unterminated quote or substitution, a nesting deeper than the limit, a shell that reads its script from input) is a problem, never a pass; `tools/studio` is no part of a clean checkout, so it is scanned only when the folder is there and a link that does not resolve is refused) then `toolchain` (the pin equals the nightly of `tools/refactor/Dockerfile`; `rustc -vV` reports the pinned commit; the three components are installed) then `cargo-config` (cargo decodes the configuration of the repository root, with the stable and with the pinned cargo, and must print `{}`; planted configurations must each be refused; below) then `build` (`cargo fmt --check` on stable, build and `clippy -D warnings --all-targets` on the nightly under `held_cargo`, the driver's `--keylint-pin` equals the pinned commit, the planted crates of the unstable gates, and the driver's own tests, in their own target folder: fixture workspaces with a planted violation for every escape, and a control for each fail-closed condition below) then `workspace` (the passes of the plan, below: `cargo check --workspace --all-targets` with the driver as `RUSTC_WORKSPACE_WRAPPER`, for all features and for default features, each in the dev profile and in the release profile, the wasm32 run of `pigeon-platform`, the product and wasm build rows and the release builds of the two shipped binaries; before each pass the members are cleaned so cargo cannot skip a fresh unit; the stage runs the passes and files what each produced, it judges none of it) then `release-clippy` (the clippy rows of `just clippy`, workspace and the wasm run of `pigeon-platform`, in the release profile, and the canary of the stable gates) then `audit` (the audit clippy pass, below) then `doctests` (`cargo test --doc` with the driver as rustdoc's `--test-builder`; every library whose doctests ran must have a report) then `merge` (below) then `currency`.

**How a run is made.** `just guards-keylint` runs `keylint_sequence keylint_just_stage` (`lib.sh`): it validates `KEYLINT_STAGES` and `KEYLINT_PACKAGES`, hides `KEYLINT_RESULT` and `KEYLINT_PACKAGES` from every child (`export -n`), empties the folder of the passes (`/target/keylint-passes`, the folder `KEYLINT_PASSES` names, which must end in `/keylint-passes`), sets the token of the run (`KEYLINT_RUN`) and the stages asked for (`KEYLINT_REQUESTED`), and runs `just keylint-<stage>` for each requested stage, in the order of `KEYLINT_ALL_STAGES`, until one fails. The recipes `keylint-selftest`, `keylint-toolchain`, `keylint-cargo-config`, `keylint-build`, `keylint-workspace`, `keylint-release-clippy`, `keylint-audit`, `keylint-doctests`, `keylint-merge` and `keylint-currency` are entry points only for that sequence: each runs `keylint_stage <stage>` in a bash of its own, which refuses to start outside a run (no token, no folder of passes) and files the marker `stage-<stage>` in the folder of the passes when the stage function returned. `keylint_stage` refuses (exit 2, before anything runs) a shell with errexit or pipefail off and a call that stands where errexit is ignored (after `||` or `&&`, after `!`, in an `if`), because a red command of the stage would not end it and its marker would be filed; `selftest.sh` pins the text of the recipes `guards-keylint` and `_keylint-stage` and plants each of those calls. The stage functions are `keylint_stage_<name>` in `lib-stages.sh`. The library is `lib.sh` and eight parts (`lib-toolchain.sh`, `lib-verdicts.sh`, `lib-holders.sh`, `lib-planted.sh`, `lib-stable.sh`, `lib-passes.sh`, `lib-merge.sh`, `lib-stages.sh`) that its literal source lines name; `selftest.sh` judges each part as its own canonical bash reprint, so a part holds functions and `KEYLINT_*` variables only.

**The plan and the merge.** The passes of a run are the rows of two reviewed tables, joined by `keylint_plan`: `tools/guards/keylint/passes.tsv` (the four workspace passes, the wasm32 run of `pigeon-platform`, and the release builds of `-p pigeon-node` and `-p pigeon-cli`, each alone: the Dockerfile and the CLI image build each alone, and cargo unifies features per invocation, so code under `cfg(not(debug_assertions))` that depends on the feature set of one binary is compiled only by its own build) and `macro-origin-runs.tsv` (the product artifact, member-alone and wasm rows, compared with the recipes as below). Each row of `passes.tsv` is validated (`keylint_plan_row`: seven non-empty fields, a closed kind, triple, profile and feature set, a gate that is `-` or `pigeon-*` packages, and the one shape of each kind), the two tables and the member plan are read with their status checked, and a member plan with no member is refused: a row that no run reads would otherwise stay green. The tuple of a pass is `triple|profile|features|units` (`keylint_tuple`; the units are the packages and targets of its cargo arguments): a pass is removed only when its tuple equals another's, and the plan refuses a repeated tuple or name (`keylint_plan_duplicates`, in the `workspace` stage before any pass runs and again in the merge). On the current tables no two tuples are equal, so no pass was removed. Each pass writes `$passes/<name>/` with its `tuple`, the coverage `basis`, the driver `reports/`, a `graph.json` for a row that has a unit graph, and, only after it succeeded, `ok` with the token of the run. The `merge` stage reads results, never the text of a recipe or a script: (1) the marker of every earlier requested stage carries the token of this run (a stage that did not run to its end, or an earlier run's marker, fails) and a stage that runs planted controls or judges rows (`cargo-config`, `build`, `release-clippy`) reports how many verdicts it judged, which must equal its table: a passing verdict counts itself (`judged_*`, `lib-verdicts.sh`), so a verdict replaced by `true`, a dropped call or a control that silently stopped is a smaller count, not a green stage. The counts are `root-config-channels` (2: the stable and the pinned cargo) and `planted-cargo-configurations` (the rows of `cases.tsv`) for `cargo-config`; `build-runs` (3: the held build, the held clippy and the test build, each judged from its verbose cargo log: every compile line starts with the wrapper of the holder, the driver and the helper were compiled in this run, the clippy compiled the test targets, the test run compiled the driver) and `planted-crate-runs` for `build`; `release-rows` (2: the workspace row and the wasm row, each judged from its cargo log as a run over the release profile) and `canary-verdicts` (one per cell of `cells.tsv`, one more per cell with a proof) for `release-clippy`; (2) every planned pass has its folder with the tuple the plan says, the token of this run, reports and a basis, and no other folder exists; (3) every pass reports every unit of its expected set (`pigeon-keylint coverage`: `cargo metadata` for the feature set of a workspace pass on a whole-workspace run, the unit graph cargo plans for the arguments of the pass for every other pass), with no report for another unit; (4) the union judgements (`macro-origin`, `adapter-sites`, `suppression-sites`) run once over the reports of every pass. The driver reports are judged only here, never per pass. Planted controls of the merge (`keylint_merge_controls`, over the trees of `fixtures/merge`): a missing unit, a duplicated tuple, a pass that ran as another tuple, a pass of an earlier run and an unlisted macro crate each turn their tree red with their own message, and each of the three checks that carry the merge is skipped or inverted in a copy of its function, which must then let the planted tree through (the coverage skipped, the tuple comparison inverted, the macro-origin judgement skipped); the controls judge their own number (12: 7 of the plan half and 5 of the units half), which the merge compares with the count it ran. The planted workspace `fixtures/release-alone` (a key type behind `cfg(all(not(debug_assertions), not(feature = "cli-surface")))`, a feature only the cli crate turns on) is refused by the release build of the node crate alone and by no other row of the plan (`driver/tests/shipped_branch.rs`). A run without the `workspace` stage has no pass to judge, and the merge then reads the markers only.

**The adapter rules (spec section 3.13.7, the typed key funnel).** Two checks hold what the digest of `crates/crypto/tests/it/keys_digest.rs` cannot, in place of the Rust-source rules that `tests/keys_inputs/` and `tests/keys_clippy_rows.rs` used to carry.
- *Definition-site check.* In the `workspace` stage the driver enumerates every macro expansion of the crate (bang, attribute and derive; every link of a chain) and every item owned by the `keys` module. An expansion whose call site is in `src/keys` must resolve to a macro of a trusted origin (the adapter defines none, see below): `std`, `core` and `alloc` (crate name and source path under the sysroot) and the registry crates of `tools/guards/keylint/trusted-macro-crates.toml` (the macro is defined in the locked crates.io source under `$CARGO_HOME/registry/src`, with the same name and version in the root `Cargo.lock`). The name of a macro never decides. **The adapter defines no macro** (criterion 16): the parser pass refuses every `macro_rules!` and `macro` item in every `cfg` branch of every file of `src/keys`, and the tokens `macro_rules` and `macro` in any token stream (macro arguments, attribute arguments, the bodies of other macros), because a macro of the adapter can split a `cfg` identifier from its group in a matcher and rebuild the attribute in its body (`#[cfg_attr(all(), $name $predicate)]` called with `cfg (test), (not(debug_assertions))`, or `$pound [$name $predicate]` called with `#`), which no reading of the body or of the call can see. A macro written anywhere in the crate, a sibling `#[macro_export]` or a `#[macro_use]` module included, is not an origin either; only `std`, `core`, `alloc` and the reviewed registry crates are. The review of a new entry of `trusted-macro-crates.toml` checks that the crate's macros never split and rejoin an ident with a tt. The `probes` of the key newtypes (`implements!`) live in the `cfg(test)` module `crates/crypto/src/key_probes.rs`, outside `src/keys`. `include!`, `include_str!` and `include_bytes!` in `src/keys`, an item of the `keys` module defined in a file outside `src/keys` (a `path` attribute), and a `cfg`, `cfg_attr` or `cfg!` predicate outside the closed set (`test`, `feature = "test-support"`, `pigeon_keys_audit`) are errors; `pigeon_keys_audit` is accepted only in the one `cfg_attr` of `src/keys/mod.rs`. The rule is positive: every `cfg` and `cfg_attr` identifier in any token stream of `src/keys` (attribute arguments, macro arguments, the matchers and bodies of `macro_rules!`) must be directly followed by a parenthesis group (`cfg!` may have a `!` first), and an attribute inside a `macro_rules!` body must not start with `$`. A predicate forwarded through a macro (`#[cfg $p]`, `#[$name(..)]` with the name `cfg` passed by the call, `cfg! $p`) is therefore an error, not an unread branch. A parser pass over every `.rs` file of `src/keys` records each macro invocation as `file:offset`, and `pigeon-keylint adapter-sites` requires the parsed invocations and the expansion call sites to match over both feature runs. Findings are driver errors; any condition the driver cannot decide fails the run.
- *Audit clippy pass.* The `audit` stage runs `cargo clippy` a second time on `pigeon-crypto` four times (`audit::PASSES`: the default features and `--features test-support`, each in the dev and in the release profile, and always `--no-deps`, so a workspace dependency such as `pigeon-platform` keeps its own rows while the adapter and the macros expanded in it stay judged; the default-feature runs lint the library alone (`--lib`) and the test-support runs every target (`--all-targets`), because `pigeon-crypto` has a dev-dependency on itself with `test-support` and cargo unifies that feature into any run that builds a dev unit: only the `--lib` runs compile `cfg(not(feature = "test-support"))`, the product itself, and the release runs are the only ones that compile `cfg(not(debug_assertions))`; `--features test-support` and not `--all-features`, because `lint-negative-controls` compiles deliberate violations of every row; a test of the support crate fails when the crate gains a feature nobody classified) with `--cfg pigeon_keys_audit` (which removes the one `cfg_attr(not(pigeon_keys_audit), allow(...))` of `src/keys/mod.rs`) and a generated `clippy.toml`: the committed one without the rows whose `reason` carries the adapter tag (the key bans). The generator reads its output back and fails unless it is exactly the committed file minus those rows, and it refuses a tagged row whose path does not start with `libsignal_` (a free-text edit of a `reason` must not switch a non-key ban off inside `src/keys`). The adapter therefore has to satisfy every other row of `crates/crypto/clippy.toml` (the `argon2`, `password_hash` and `ml_dsa` rows, for instance) without a suppression. `tools/dev/clippy-conf-dir-selftest.sh` names the Rust helper that sets `CLIPPY_CONF_DIR` for this pass as its one exception. The cfg is declared in the `unexpected_cfgs` check-cfg of the root `Cargo.toml`.
- Adding a trusted registry crate or changing the closed cfg set is a reviewed change: the security lead reads the macros that would then run inside the adapter.

**The randomness rules (ADR 0013 section 3.1 rule 4, section 3.8).** The same driver judges two more things in every unit it analyses (`tools/guards/keylint/driver/src/random.rs`), each with its own error prefix `randomness:` so a key finding never hides one. *Rule V*: a value of a generator type (`GENERATOR_TYPES`: `rand_core::OsRng`, `getrandom::SysRng`, `rand::rngs::ThreadRng`, the mock `rand::rngs::mock::StepRng`) in the type-check results of any body or item is an error, except in the body of a draw function of `DRAW_SITES` that lists that generator (matched by owner path, `{impl#N}` included, and by the file of its span; closures and inline constants of that body belong to it, a nested `fn` item does not). clippy's `disallowed_types` sees only spellings of the type name; a glob, a full path, a struct literal, an alias and an inferred `Default` name no type and are found here by the type the compiler recorded. Every loaded crate of the generator's crate name is searched, because two versions of `rand_core` both define `OsRng`. *Clause (c)*: every local `impl` of a trait that a crate named `rand_core` defines must match one row of `RNG_IMPL_SITES` (package, file, trait, self type), once; test units are judged too, so the replaying test double of the ACVP known-answer tests is a row. A draw row whose listed generator resolves in no loaded crate, and a unit that loads `rand_core` but resolves no trait of it, are fatal. The data of both rules, `DRAW_SITES`, `GENERATOR_TYPES` and `RNG_IMPL_SITES`, is one file, `tools/guards/keylint/support/src/random_sites.rs` (consts only; `tools/guards` includes it with `#[path]`, so the lexical scans and the driver read the same rows, and a change to it selects the driver on the card tier). Each unit report carries a `random` section (the draw functions and approved implementations it matched), and the helper's `adapter-sites` step fails a row that no unit saw, in both directions. The draw functions keep a fn-level `#[expect(clippy::disallowed_types)]` and one written generator type inside the body, so the suppression-site digest pins each draw body. The fixtures are `tools/guards/keylint/fixtures/random` (real `rand`, `rand_core` and `getrandom` at the locked versions, built offline; a line that ends with `//~ RAND` must be reported and no other line may be) and its folder `no-generator` (the fail-closed control); the clippy side is the `rand-spellings` member of `tools/guards/fixtures/clippy-bans`. `tools/guards/tests/clippy_bans.rs` holds the fixture lock versions equal to the repository lock and `GENERATOR_TYPES` equal to the type entries of `clippy-bans.toml`.

**Release-profile code (criterion 15).** Code under `cfg(not(debug_assertions))` is compiled by no dev-profile run, so the type lint, the clippy rows and the audit pass would never see it. The `workspace` stage therefore also runs the workspace check with the driver in the release profile (all features and default features; the macro coverage of the adapter is judged over all four runs), `release-clippy` runs the clippy rows of `just clippy` with `--release` (the same two commands as the `clippy` recipe), and the audit pass has the release runs above. The mechanism is the compiler, not a spelling rule: a build script or a proc macro can switch a cfg on the profile without writing `debug_assertions`, and the release profile compiles that too. `passes.tsv` has the two release workspace passes and the two release-alone rows, and the `merge` stage compares what ran with that plan (a pass that did not run, or that ran as another tuple, fails it). Cost: two more workspace checks, two release builds of the shipped binaries, one more workspace clippy and three more crypto clippy runs per `just guards`.

**Macro origin: every macro that expands in a member comes from a reviewed crate (holder H-MO).** The text rule for the `clippy` cfg atom reads files, and a procedural macro of a dependency writes none: it can join an identifier from pieces (`paste`), build a `cfg(not(clippy))` from input, or tell a nightly from a stable compiler (`rustversion`), so the code clippy reads would differ from the code the product builds. The driver therefore judges, in every unit of every member (libraries, binaries, build scripts, tests, examples and benches), every local expansion: bang, attribute and derive macros, and every link of an expansion chain. An expansion whose definition is local to the unit (a `macro_rules!` of the unit's own crate) or lies in `core`, `alloc` or `std` of the sysroot is not judged. Any other must resolve by origin to a row of `tools/guards/keylint/expanded-macro-crates.toml`. Origin is not the macro's name or the crate name it prints: it is the definition file, which must be under the package directory of a crates.io source package in `$CARGO_HOME/registry/src`, and the package must be an entry of the root `Cargo.lock` with the registry source of the row and the checksum of the row. A path package (also one with the name and version of a row), a macro defined in a build-generated file, a proc macro of another member, a re-export under another name, a glob or an absolute path to the macro, and a chain whose outer macro is reviewed and whose inner one is not, are each refused (fixtures `f1` to `f10`, `tools/guards/keylint/fixtures/macro-origin/`, run by `driver/tests/macro_origin.rs`; `f1` to `f5` and `f10` also compile under plain stable `clippy -D warnings`, which is what proves the gap is real). `f11` is the set of tests of `support/src/macro_origin/tests.rs` that plant a changed, stale, duplicate, malformed and unlisted row against a locked package; `f12` is the tests of `tools/guards/src/clippycfg/tests.rs` that plant a tooling lock with a new dependency edge, an unlisted lock, a stale row and a joiner.

**String literals (the string channel of H-MO).** A reviewed macro can still turn text of a member into tokens: it can parse a string of its input (`syn::parse_str`, `.parse::<T>()`, `meta.value()?.parse`, `LitStr::parse`, `Ident::new`, `TokenStream::from_str`, `format_ident!`) and print the result into a type, path, const-generic or attribute position. libp2p-swarm-derive does it with the `to_swarm` string of a `#[behaviour]` attribute (`syn::parse_str` into `type ToSwarm = ...`), so `cfg(not(clippy))` can be spelled inside a string where no identifier of the file names it, and stable clippy passes the file. No guard reads string literals: a string that a dependency macro turns into tokens is a deliberate shape, not a careless one, and is row 6 of ADR 0004 section 10 (closed by the M5 hardening work). What holds the product build is the key-type lint, whose rules V and K1 judge the product-profile build for generators and key types, and the rows of `expanded-macro-crates.toml`, each of which states what its macros convert and where the output goes; a reviewer of a new row reads that position. The clippy-cfg rule reads the identifier `clippy` inside an attribute or a `cfg!`, `cfg_select!` or `cfg_if!` call only (`tools/guards/src/clippycfg/scan.rs`; comments and strings skipped, `clippy::` paths allowed).

A row is `package`, exact `version`, registry `source`, lock `checksum`, `class`, `reason` and `evidence`; the file is parsed strictly (an unknown key or class, a second row for the same package and version, a non-registry source, a malformed checksum, an empty reason or evidence, and a row for `paste`, `pastey` or `rustversion` are refused, and so is an empty file). The classes are `proc-macro` (a procedural-macro crate whose macros expand in member code), `declarative` (a library whose `macro_rules!` macros expand in member code) and `expansion-closure` (a crate in the lock closure of a reviewed procedural-macro crate: it is loaded when the macro runs, so a procedural-macro row brings a row for every package of its closure). The `reason` states what the macros can and cannot do and the `evidence` names the hits of the fixed risky-pattern list (`clippy`, `format_ident`, `Ident::new`, `parse_str`, `from_str`, parsing into a token stream, `env::`, `env!`, `option_env!`, `std::fs`, `include_`, `current_exe`, `args(`, `SystemTime`, `Instant`, `RUSTC_WORKSPACE_WRAPPER`, `CLIPPY`, `rustc_version`, `version_check`, `autocfg`) read at their lines, with the build script and its directives named; a grep that finds nothing is not evidence. The judgement of the union of every run is made once by `pigeon-keylint macro-origin` in the `merge` stage: an expansion without a row, a row whose version, source or checksum differs from the lock (changed), a row nothing expanded (stale), a duplicate or malformed row, a closure package without a row, a run that expanded nothing locally, and rows that differ between runs all fail the run itself, not only a test.

The driver runs in the dev and release profiles of the workspace (all and default features), on `pigeon-platform` for wasm32, in the doctests and, as built, in every product and wasm row: the `workspace` stage also runs, as passes of its plan, `cargo check --locked` for the artifact build of the justfile `product` recipe (dev and release), each member alone as `tools/dev/product-member-check.sh` does (`pmc_plan`: `--lib` and `--bins`, no feature switch) the two wasm test targets of `tools/dev/wasm/wasm-test.sh` and the release builds of `pigeon-node` and `pigeon-cli` each alone, each with a clean slate of the members and a report required. Cargo unifies features per invocation, so these builds expand macros that no workspace run does (fixture `f10`). The list of rows is `tools/guards/keylint/macro-origin-runs.tsv`, compared with the recipes by `keylint_macro_runs_verdict` in `lib-verdicts.sh` before anything runs (a row without a recipe and a recipe without a row both fail, and so does a line of the `product` and `wasm` recipes that builds or runs something the rows are not derived from: an added cargo command, a renamed script, a feature switch; `tools/dev/wasm/wasm-test.sh`, `checks.sh` and `image.sh` are pinned by SHA-256 (`KEYLINT_WASM_SCRIPT_SHA256`, checked by `keylint_wasm_scripts_pinned` at the start of the `workspace` stage), because a rule over the lines of a shell script cannot see every way it builds something, so a change of one of them moves the digest in `lib-verdicts.sh`; `selftest.sh` plants each), and every driver run is started in one place per kind of pass (`check_workspace`, `check_wasm_platform` and the doctests stage as `judge`, `product_run` as `judge-product`). The driver refuses to start without the variable: `judge` fails on an unlisted expansion, `collect` only records (the driver's tests use it; the helper refuses to pass a `collect` run). The product and wasm rows use `judge-product`: the macro-origin rule and the key-type rule, without the suppression-site rule, because a product feature set is another set of nodes than the workspace runs compile and the pinned digests of the suppression rule describe those, while the key rule has no pins. The key rule must run on the rows: every workspace run (default features included) builds the dev units, where the dependency of `pigeon-crypto` on itself with `test-support` switches that feature on, so the default workspace runs do not compile `cfg(not(feature = "test-support"))` and a key type held only there (by inference, in a generic argument or across an await) outside the adapter would pass them; the rows, which build each library alone, and the audit pass (`--lib`), compile that shipped branch. Only `product_run` starts a driver as `judge-product`; a workspace pass that ran in that mode files an empty suppression section, and the `suppression-sites` judgement of the merge stage fails it. The key rule on the rows does not feed the adapter macro-site comparison of the workspace runs, which stays fail-closed for an adapter macro call that only a shipped-only branch holds.

*Update procedure for a row.* A new macro crate (or a version bump of one) fails the run with the name, version and where it expanded. Read the release for the same claims the existing rows make (no identifier, path or cfg built from input pieces that reaches an attribute, a cfg predicate or a macro call; no output that depends on the environment, the command line, files, time or the compiler; no cfg written that names clippy; the build script read and its outputs named), apply the risky-pattern list to the source in `$CARGO_HOME/registry/src` (the environment and identity words, and the text-to-token API classes: `parse_str`, `.parse::<T>()` and a typed `.parse()?`, `meta.value()?.parse`, `LitStr` with `.value()`, `.parse` and `parse_with`, `require_str_lit`-style helpers, `from_str` on a token stream, `parse2`, `parse_quote`, `Ident::new`, `format_ident!`, and `stringify!`), read every hit at its line and name it in `evidence` with the position its output reaches (attribute, cfg predicate, macro path, path, type, expression or binding name), write the row with the lock's version, source and checksum, and have the security lead review the diff. Do not add a row to make a run pass without that reading. `paste`, `pastey` and `rustversion` stay without a row: replace the dependency.

*Tooling workspaces (tool lock digests).* The tooling workspaces (`tools/guards`, `tools/guards/keylint`, `tools/dev/selftest`) are not members of the run above. Their holder is `REVIEWED_TOOLING_LOCKS` in `tools/guards/src/clippycfg/locks.rs`, the same family as `REVIEWED_BUILD_SCRIPTS`: the SHA-256 of every `Cargo.lock` that git tracks under `tools/` (outside the exempt fixture trees), each row naming the procedural-macro crates of its lock (`serde_derive` and `thiserror-impl` for the two real workspaces) and stating that the lock holds no joiner and no discriminator. A lock whose bytes changed (a new package, a new dependency edge, another version or checksum), a lock without a row and a row without a lock fail `just guards`, and so does a tooling lock that names `paste`, `pastey` or `rustversion`, whatever its digest. To update: run the tooling build, read what changed in the lock (every new procedural-macro crate with the risky-pattern list above), compute `shasum -a 256 <lock>`, and replace the digest and, if the macro crates changed, the list and the reason in the row. No `cargo metadata` of a tooling workspace is needed for it.

**The unstable gates.** The text rule for the `clippy` cfg atom (`tools/guards/src/clippycfg`) allows `#[allow(clippy::x)]`, and on a compiler that accepts `#![feature(macro_attr)]` or `#![feature(macro_derive)]` a `macro_rules!` attribute or derive receives the item it wraps together with that allowed attribute and can split the atom out of it (`#[cfg(not($head))]` with `$head` bound to `clippy`): the code clippy reads then differs from the code the product builds. Cargo and the environment can open that channel in more ways than any text rule reads (a configuration key in any spelling, an `@argfile`, an `include`, a wrapper, an `[alias]`), so the holders are mechanisms, each with planted crates that fail without every element, and not lists of spellings. Four of them, one per place:

- *The cargo configuration is empty (the `cargo-config` stage, between `toolchain` and `build`).* Cargo reads `.cargo/config.toml` (and the older `.cargo/config`) from the directory it runs in and from every ancestor, plus `$CARGO_HOME/config.toml`, and almost any key changes what a build or a clippy run does: `[alias] clippy = ["run", "-q", "--manifest-path", "<no-op>/Cargo.toml", "--"]` turns every `cargo clippy` into a program that exits 0 (a planted `unwrap` then passes `clippy -D warnings`), `[env] RUSTC_BOOTSTRAP` (plain, forced or crate-scoped `___,pigeon_platform`) lets stable code enable `#![feature]`, `rustflags` (inline, per target, in an `@argfile`), `build.rustc-wrapper`, `build.rustc` and `include` reach the compiler another way. The stage asks cargo what it decodes: from the repository root, in the environment of the run, `RUSTC_BOOTSTRAP=1 cargo -Zunstable-options config get --format json` with the stable cargo of `rust-toolchain.toml` and again with the pinned nightly cargo must print exactly `{}` on stdout and exit 0 (the variable is the command's own requirement, and it opens nothing else). Cargo's stderr is passed through, never swallowed; a failure prints the offending key paths and the files they come from with every value stripped (`keylint_config_offenders` keeps what stands before the first ` = ` and after the last ` # `). Every cargo command of a stage runs from the repository root (`keylint_init` changes into it and each call runs in a `( cd "$root" && ... )` subshell: cargo takes its configuration from the working directory). The stage ends with `check_cargo_config_controls`: planted roots in a temporary folder (`fixtures/cargo-config/cases.tsv`) each judged by the same `check_cargo_config`: an `[alias]` no-op, an `include` of a file with a forced crate-scoped `[env] RUSTC_BOOTSTRAP`, an `@argfile` in `build.rustflags`, rustflags under `[target.wasm32-unknown-unknown]`, `build.rustc-wrapper`, `build.rustc`, an escaped key (`["build"]`), the legacy `.cargo/config` file name, a configuration in the parent of the root, and `CARGO_HOME` pointing at a folder with a `config.toml` each fail with their key named and print no value (every planted value carries the text `PLANTED_VALUE_MARKER`, which must not appear in the output); the clean root passes. The files themselves are refused: the clippy-cfg rule (`tools/guards/src/clippycfg/cargoconfig.rs`) walks the file system below the repository root, whether git tracks a file or not, and refuses every entry (file, directory or link) of a directory named `.cargo`, whatever its name, unless it lies in an exempt fixture tree: a checkout that folds names resolves other spellings to `config.toml` (`.CARGO/Config.toml`; on APFS `con` plus U+FB01 plus `g.toml`), so no name inside `.cargo` is allowed. The directory name is compared ASCII-case-insensitively with its non-ASCII characters dropped (HFS+ ignores U+200C and similar), and a `.cargo` that is a symbolic link is a finding too. A setting that a command needs goes in a manifest, in the justfile or in an environment variable of that command. Fixtures `bad-clippy-cfg` (a config at the root, in a member, in a tooling crate, the legacy name, a `.cargo` link) and `pass-clippy-cfg` (no config at all), and unit tests in `tools/guards/src/clippycfg/tests.rs`, cover each.
- *The nightly keylint workspace* (`tools/guards/keylint`, built and linted by the `build` stage). Every nightly compile of it goes through one function, `held_cargo` in `lib-holders.sh`: `build` and `clippy --all-targets` (a gate in an integration test or an example is compiled by that run only). Every unit it compiles, build scripts and procedural macros included, gets `-Zallow-features=rustc_private` (the `allowed_features` row of `lib.sh`: the one gate the driver uses) as the last compiler argument, which no flag source can widen because rustc keeps the last `-Zallow-features` it is given: `rustc-held.sh` is the `RUSTC_WRAPPER` and appends it, outermost in the chain wrapper, workspace wrapper, compiler. The ablation of this function (every element removed in turn, each run over every row of `cases.tsv` in both modes; table below) decided the element list: an element that no row needs is not in it. The driver binary that the later stages run is the one built under `held_cargo`; the driver's own tests (`nightly_cargo test`) run in a target folder of their own, `KEYLINT_TEST_TARGET` (default `/target/keylint-test`, in the card volume; `./dev` does not forward the variable, so the default applies unless it is set inside the container; `keylint_init` refuses two equal folders), because their fixture tests start child cargos that inherit the environment and a test build relinks the driver. `build` ends with `check_unstable_features`: every crate of `tools/guards/keylint/fixtures/unstable-features/cases.tsv` is copied to a temporary folder (`@HOST@` becomes the host triple) and run under `held_cargo` as `cargo build` and as `cargo-clippy clippy --all-targets` (a row names one or both), and each must be refused with the exact text of its row (`error[E0725]: the feature `macro_attr` is not in the list of allowed features`, with the name of the gate in backticks as rustc prints it; the `-Zcrate-attr` row ends in E0658 because its feature line is not there): N2 and N3 (`macro_attr`, `macro_derive`), `cfg_attr`-wrapped, an integration test, every rustflags source (`build.rustflags`, `[target.'cfg(all())'] rustflags`, `[profile.dev] rustflags` under `profile-rustflags`, `[unstable] allow-features`, `cargo-features` in the manifest with and without `-Zcrate-attr`, `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`), a config `build.rustc-wrapper`, `build.rustc-workspace-wrapper` and `build.rustc` and the same through the environment (`RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTC`), a `build.rs` with a feature under `[unstable] host-config` and `target-applies-to-host = false` without and with `[host] rustflags` widening the list, under `CARGO_BUILD_TARGET=<host triple>` and under a config `build.target`, a procedural-macro crate with a feature under `CARGO_BUILD_TARGET` and under `target-applies-to-host = false`, and a planted clippy-warning crate that the held clippy must still fail with `CARGO_ALIAS_CLIPPY=<no-op>` and with `CARGO=<no-op script>` in the environment; the `ok` crate with `rustc_private` alone must build. The effect is judged, not the text: the planted crates above must each be refused with their exact text, so a `held_cargo` that lost an element, or a keylint compile that bypassed it, fails the `build` stage; the stage files the number of planted runs it judged and the `merge` stage compares it with the rows of `cases.tsv`.
- *Stable code: the clippy runs hold the channel itself.* The `release-clippy` stage runs the workspace row and the wasm row of `just clippy` in the release profile (the workspace with `--all-targets`; `pigeon-platform` on `wasm32-unknown-unknown`) through `held_stable_clippy` in `lib-holders.sh`. `held_stable_clippy` runs from the repository root (cargo reads its configuration from the working directory), sets `RUSTC_BOOTSTRAP=-1` (rustc then refuses every `#![feature]` and every `-Z` flag of every unit, build scripts and procedural macros included, on a stable compiler and on a nightly reached by a toolchain switch; a forced `[env] RUSTC_BOOTSTRAP` in a configuration would beat it, which is why the `cargo-config` stage must hold), empties `RUSTC_WRAPPER` (a wrapper could open the channel for the compiler it starts; the image itself sets `sccache` there), runs the program `cargo-clippy clippy` (`cargo clippy` runs any program that an `[alias] clippy` or the variable `CARGO_ALIAS_CLIPPY` names) with `CARGO` set to the toolchain's own cargo (`cargo-clippy` runs the cargo that `CARGO` names, so a planted one would be started), and first removes every package of the workspace from the target folder, for the host and for the `--target` of the run (cargo's fingerprint ignores `RUSTC_BOOTSTRAP`, so a unit that an earlier run built with the channel open would be reported fresh and never recompiled under the pin; cargo refuses to clean a folder without its `CACHEDIR.TAG`, so the function writes the tag into a folder that lacks it). The two real rows and the canary share the function; the canary judges its effect (a held clippy that lost an element fails the cell it must refuse), and the `merge` stage compares the number of cells judged with the rows of `cells.tsv`. `check_stable_canary` then judges the matrix `fixtures/stable-canary/cells.tsv` (54 cells): three planted crates (`canary-feature` has `#![feature(macro_attr)]` in the crate, `canary-macro-attr` uses a `macro_rules!` attribute and has no feature line, so it needs `-Zcrate-attr` from the environment, `canary-build-script` has the feature in its `build.rs`) on the host and on `wasm32-unknown-unknown`, each under one hostile condition: none (the baseline, refused with no proof), a plain `RUSTC_BOOTSTRAP=1`, a crate-scoped `RUSTC_BOOTSTRAP=___,<crate>`, `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` with the crate attribute, an `RUSTC_WRAPPER` script that opens the channel, `CARGO_ALIAS_CLIPPY` naming a no-op package, `CARGO` naming a no-op script, a `rust-toolchain.toml` in the crate that switches to the pinned nightly, a target folder primed by an unpinned compile, and a run that starts in a subfolder whose `.cargo/config.toml` forces `RUSTC_BOOTSTRAP`. Every cell runs twice: the held clippy, which must be refused with the exact text of the cell (`error[E0554]: `#![feature]` may not be used on the stable release channel`, the nightly variant for the toolchain row, `error[E0658]: `macro_rules!` attributes are unstable`, or cargo's `failed to run `rustc` to learn about target-specific information` when the `-Zcrate-attr` flag is refused while cargo probes the compiler). and the plain clippy of the run with the same environment (the proof column: it must compile, or the no-op must exit 0, so that the condition really opens the channel or empties the lint without the holder; a primed cell is proved before the held run, because the clean slate removes its primed units). A cell whose proof fails is a dead cell and fails the stage. Two rows that one might expect are not cells, and the reason is probed: there is no plain `RUSTFLAGS` row for `canary-feature` and `canary-build-script` (they carry their own feature line, so the flag enables the feature twice and the plain run fails with `the feature has already been enabled`, which proves nothing; every `canary-macro-attr` cell carries `RUSTFLAGS=-Zcrate-attr=feature(macro_attr)` because it cannot compile without), and `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` is a row for `canary-macro-attr` only for the same reason. A `RUSTC=<script>` is not a row: clippy-driver compiles in its own process and never runs the script, so a probe with one fails without any holder. The ablation (every element removed in turn, over all 54 cells; table below) decided the list.
- *Source: the toolchain refuses feature gates.* No source rule reads `#![feature]`: the pinned stable toolchain refuses it in every member (E0554; `RUSTC_BOOTSTRAP` is refused by the `stable` case C24 of the lint oracle and is absent from the `env -i` list of the stages), and the nightly tooling (the keylint driver) lies under `tools/`, a gate path, so an edit of its gates is a reviewed change. A backslash in a TOML basic string of a manifest or cargo config, which can spell a cfg name by an escape, is row 6 of ADR 0004 section 10.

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

**Fails closed** (each has a control in `tools/guards/keylint/driver/tests/fail_closed.rs` or `doctests.rs`): the driver binary missing or not started by a pass of the plan (no `KEYLINT_ROOT` or `KEYLINT_REPORT_DIR`); the nightly of `pin.env` differing from `tools/refactor/Dockerfile`, a different `rustc -vV` commit, or a missing component; an unreadable, malformed or empty key list; a key path that a dependency no longer defines; an adapter crate that does not declare the module `keys` exactly once; a type that cannot be normalized; a unit that never reported (cargo skipped it as fresh); a doctest run that never started the driver; a libsignal revision that differs from the stamp.

**Bumping the nightly.** Change `NIGHTLY` and `RUSTC_COMMIT` in `tools/guards/keylint/pin.env` together with `ARG NIGHTLY` in `tools/refactor/Dockerfile` (the pin shared by `just public-api` and the key-type lint), rebuild the image with `image.sh`, and fix whatever rustc changed in `tools/guards/keylint/driver` (`#![feature(rustc_private)]` has no stability promise). The structure is one driver crate with one module per rule, so a later rule (the planned `cfg` witness check) is a sibling module that reuses the unit, report and coverage code.

## Card tier: `just ci-crate`

`./dev just ci` is the release tier: every stage over the whole workspace. A card
that touches one crate does not need all of it. The card tier has two modes (handbook,
Definition of Done, step 2):

- **Owner mode**, `./dev just ci-crate <package>...` (package names as `cargo -p` takes
  them, for example `pigeon-sdk`): fmt, clippy on the packages you name and everything
  that depends on them (`--all-targets`, which covers the `cargo check --all-targets` of
  the dependents, so an API break costs no round), and the tests of the packages you
  name plus the always-on tests (item 3). It does **not** run the tests of the
  dependents: its output says so, and it is not review evidence.
- **Review mode**, `./dev just ci-crate-review <package>...` (below): the dependents'
  tests, once, by the reviewer, on a forced rebuild.
- **Group mode**, `just ci-crate-group <package>...` (only `just group-run` calls it, "Order, gates and the mutants"
  item 3): owner mode with the stages `fmt`, `clippy`, `clippy-wasm`, `members`, `doc`, `product` and `wasm` only. The stages
  `test`, `guards`, `reuse`, `flows` and `secret-service` are stages of the same run, each once (the test pass is the
  `card-review` stage, the others are lanes beside it): a second run of any of them in the card tier would build or test the same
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
2. **No self-test first.** The card tier has no completeness guard and no anchor checks
   any more (ADR 0004 section 10, row 5): a stage is a standard command or one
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
   | `clippy` | `just card-clippy <set>`: the compiler oracle `lint-oracle` first (ADR 0004 section 10, row 7), then `cargo clippy --locked --all-targets -p <set> -- -D warnings` |
   | `clippy-wasm` | `just card-clippy-wasm`, only with `pigeon-platform` in the set: its `wasm32-unknown-unknown` run, as in `just clippy` |
   | `members` | `just card-members <set>`: `bash tools/dev/product-member-check.sh <set>`: each crate of the set checked ALONE, one `cargo check -p <crate> --locked --lib --bins` each (`--lib` or `--bins` only when the crate has that target), no dev targets and no feature switch, so a name gated behind a feature that only another crate enables cannot compile in a crate that never enables it. Always runs, after `clippy`, whatever the set |
   | `test` | `just card-test package <packages>`: `nextest-groups-check.py`, `just node-prebuild`, then one `cargo nextest run --locked --workspace -E 'package(<package>) \| ... \| <always-on tests>'` with one term per package you named (not their dependents, which are the reviewer's run). Not in the group modes |
   | `doc` | `just card-doc <set>`: `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked -p <set>` |
   | `guards` | `just guards-card`: the selector's self-test, then the guard families the changed files can turn red (below); `guards-scan` on every card. Not in `ci-crate-group` (a lane of the group run) |
   | `reuse`, `flows` | the recipes of the same name, whole repository (they are cheap) |
   | `product` | `just product` (the build check of the product binaries, then every workspace member checked alone, as in `members` but for all of them), only when `pigeon-crypto`, `pigeon-platform`, `pigeon-node` or `pigeon-cli` is in the set |
   | `wasm` | `just wasm`, only when `pigeon-crypto` or `pigeon-platform` is in the set |
   | `secret-service` | `just secret-service`, only when `pigeon-crypto`, `pigeon-platform`, `pigeon-sdk` or `pigeon-cli` is in the set |

   The three conditions are the `product`, `wasm` and `secret-service` lines of the
   recipe `_card-tier` in the justfile: the policy is those literal lines.
   There is no `deny` and no `shellcheck` stage: a card that changes a crate's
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
   - Run another crate's binary: `pigeon-sdk` `node_wire` starts the real
     `pigeon-node` (the sdk cannot depend on node, ADR 0004), `f06_link_device` builds
     and runs the real `pigeon-cli`, and `pigeon-cli` `notices` starts the node.
   - Read a document: the rows of `card_doc_readers` (below), which open the list
     `card_always_on_rows`.

   The rows are one nextest filterset each, joined by `;`; `card_always_on` is their
   union, joined by ` | `. Before its run, each recipe that uses them (`card-test`,
   `card-always-on`, `card-doc-readers`) lists every row with `cargo nextest list` under
   the cargo flags of the run (`_filter-rows-check`, about 1 s per row on a warm volume)
   and fails, before any test runs, when a row lists no test: a renamed or moved test
   cannot leave the union silently smaller. That check is not a completeness guard: a
   new test that reads files outside its crate goes into the rows in the same card, and
   the reviewer of a card that adds one checks it (a test missing from the rows still
   runs in the milestone `just ci`, so the gap is a delay and never a silent pass at a
   gate; ADR 0004 section 10, row 5).

   **The tests that read a document** (`card_doc_readers`, SL-HOLD-PS1228 D2; probe P1
   listed 59, 12, 1, 42, 1 and 1 tests). A group run whose every changed path is a
   document runs these and no crate tier (`just card-doc-readers`, "What the diff
   selects"); they also join every test run of `ci-crate` and `ci-crate-review` through `card_always_on`:

   | Row | Tests | Document |
   | --- | --- | --- |
   | R1 | `pigeon-proto` `signing_domains::` | `docs/architecture/v1-design.md` (the registry and the identity-key domains) |
   | R2 | `pigeon-cli` `guide_tests::` | `docs/guide/cli.md` |
   | R3 | `pigeon-cli` `profile::tests::the_t1_notice_is_the_adr_text` | `docs/adr/0008-keystore-second-factor.md` |
   | R4 | `pigeon-node` `guide_tests::` | `docs/guide/node.md`, `v1-design.md`, `docs/security/threat-model.md`, `docs/security/M1-review.md`, ADR 0021 |
   | R5 | `pigeon-node` `request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits` | `v1-design.md` |
   | R6 | `pigeon-crypto` `it` `factor_vectors::adr_0008_prints_the_same_vectors_as_the_file` | ADR 0008 |

   `card-doc-readers` builds only the packages of `card_doc_reader_packages`
   (`pigeon-proto`, `pigeon-cli`, `pigeon-node`, `pigeon-crypto`), never `--workspace`,
   and no node (no row starts one): a row of another package lists no test under those
   flags and turns the stage red. The frozen vectors in `docs/adr/vectors/` are test
   inputs of `pigeon-crypto` too (the session binding, history, mailbox and intro-queue
   vectors); a change there selects the `pigeon-crypto` card tier, not these rows.
   **Guard families on the card tier.** The key-type lint alone took 236 s of
   the 305 s that `just guards` cost on a warm card volume (the guard tool's own tests 38 s,
   the scan 6 s), and every card paid it. The `guards` stage of the card tier runs the families that the
   changed files can turn red: `tools/dev/guards-select.sh`, run by `just guards-card`
   (no parameters), after its own docker-free self-test
   (`tools/dev/guards-select-selftest.sh`, also a step of `just ci-selftest`). It prints the
   base commit, the number of changed files, one `RAN` or `SKIP` line per family (paths
   only, never git configuration, remote URLs or git's own messages) and the seconds each
   family took, and the cross-namespace reminder when a changed path asks for it (item 7). The gate does not select: `just guards`, and with it `just ci` and the
   milestone gate, runs all three families whatever changed, so a skip on a card is a
   deferral to the gate and never an exemption.

   The selection is a closed table over the changed paths, first row wins, and a path that
   matches no row selects every family (a new kind of file costs time, never coverage):

   | Changed path | Families that run |
   | --- | --- |
   | anywhere outside `tools/guards`: a file called `Cargo.toml`, `build.rs`, `.gitignore`, `rust-toolchain*`, `clippy.toml` or `.clippy.toml`, or any path through a `.cargo` folder (checked before the rows; the list is `gs_is_build_shape`, which the group run checks too) | all three |
   | `tools/guards/keylint/**` | scan, self-tests, keylint |
   | `tools/guards/**` | scan, self-tests |
   | `docs/adr/0004-crate-graph.md`, `deny.toml` | scan, self-tests |
   | `Cargo.lock` | all three |
   | `docs/**`, `design/**`, `site/**`, `.config/nextest.toml` | scan |
   | `crates/core`, `crates/crypto`, `crates/platform`, `crates/store` under `src`, `tests`, `benches`, `examples` | all three |
   | any other member (`crates/<x>`, `apps/<x>`, a closed list compared with the root `Cargo.toml`) under `src`, `tests`, `benches`, `examples` | scan, keylint |
   | `justfile`, `dev`, `tools/dev`, `tools/refactor`, Dockerfiles, `e2e`, every other path | all three |

   **Keylint stages on the card tier.** The keylint family is itself a run of stages
   (`KEYLINT_ALL_STAGES` in `tools/guards/keylint/lib.sh`), and three of them read inputs that a
   card rarely changes: `selftest`, `audit` and `currency`. The selector runs them only for the
   paths of the table below (`gs_keylint_stages_for_path`, one pure function, first row wins; the stage code lives in `tools/dev/guards-select-keylint.sh`, which `tools/dev/guards-select.sh` sources). The
   selectable set is closed; every other stage (`toolchain`, `cargo-config`, `build`, the four
   `workspace` passes, `release-clippy`, `doctests`) runs on every card that runs the family. That
   always-run set is `KEYLINT_ALL_STAGES` minus the selectable set, computed, never a second list, so
   a stage added to `KEYLINT_ALL_STAGES` runs on every card until a row names it.

   | Changed path | Keylint stages that run besides the always-run ones |
   | --- | --- |
   | an unreadable path, or a changed set that cannot be trusted (the reasons of the table above) | all three |
   | a build shape (`gs_is_build_shape`: every `Cargo.toml`, `build.rs`, `clippy.toml` with `crates/crypto/clippy.toml`, `rust-toolchain*`, `.gitignore`, `.cargo/**`) | all three |
   | `Cargo.lock`, `justfile`, anything under `tools/` (`pin.env`, the Dockerfile, `image.sh`, `key-type-exclusions.toml`, the driver and the helper, every script that `selftest` scans) | all three |
   | `crates/crypto/**`, `crates/platform/**`, `crates/proto/**`, `crates/win32/**` (`GS_CRYPTO_CLOSURE_DIRS`, the list that the compile-fail run of the secret types uses too) | `audit` |
   | any other workspace member under `src`, `tests`, `benches`, `examples` | none |
   | `docs/**`, `design/**`, `site/**` | none |
   | every other path | all three |

   The crypto row is checked at run time: the selector runs `cargo tree --locked --offline -p
   pigeon-crypto -e normal,build,dev --target all` and reads it with the parser of the e2e closure
   (`gs_tree_members`). A member of the real closure that has no row, a failed or malformed tree, or a
   tree without `crates/crypto` leaves the closure unknown (the standard error of a failed `cargo tree` is printed), and the crypto and member rows then select
   all three stages (a `guards-card: keylint closure unknown` line says why). The report has one line per
   stage: `guards-card: RAN  keylint/<stage> (<first path>)`, or
   `guards-card: SKIP keylint/<stage> (inputs unchanged since <base>; deferred to the gate: just guards)`.

   The result contract (`gs_run_keylint`, `gs_keylint_verdict`): the selector makes a fresh empty file
   and runs `just guards-keylint` with `KEYLINT_RESULT=<file>`; `keylint_finish` writes `ran <stages in
   run order>` into it after the last stage passed. `keylint_sequence` reads the variable itself and removes it from the environment of every child (`export -n KEYLINT_RESULT`, so no stage, cargo or driver can write the line). When every stage runs, the selector removes
   `KEYLINT_STAGES` and expects exit 0 and `ran <all stages>`. When a subset runs, it sets
   `KEYLINT_STAGES` to that subset and expects exit 3 (the `PARTIAL` of a subset, which stays "not a
   pass of the lint") and exactly `ran <that subset>`. Any other status, an empty file (a stage was red)
   or another set is red, so exit 3 alone is never a pass. A `KEYLINT_STAGES` or `KEYLINT_RESULT` in the
   caller's environment never changes the run. The gate (`just guards`, `just guards-keylint`,
   `just ci`) has no selector and runs every stage. The selector needs `tools/guards/keylint/lib.sh`
   and is red when it cannot read it.

   **Keylint on the card tier: the packages of the workspace stage.** The `workspace` stage is the
   long one: four `cargo check --workspace --all-targets` passes under the driver, then the product and
   wasm rows and the judgements over every run. On a card it judges the packages the changed files
   select instead of every package, and the gate judges them all. The same table
   (`gs_keylint_stages_for_path`) says which changed path belongs to which member: a path under
   `src`, `tests`, `benches` or `examples` of a member of `GS_MEMBER_DIRS`. The packages are the
   changed members and their reverse dependencies, the `crates:` line of `just ci-crate-plan
   pigeon-<dir>...` (the closure `ci-crate` itself uses; the selector never walks the dependency graph
   a second time). The whole workspace is judged, as at the gate, when any changed path names no member
   (a build shape, `Cargo.lock`, the justfile, anything under `tools/`, an unreadable path, a path no
   row names, so a feature or an alias in a manifest too), when no member changed (documents only),
   when the changed set cannot be trusted, and when the plan cannot be read. The report says which
   (`guards-card: keylint workspace stage judges the packages <names>` or `... the whole workspace
   (<reason>)`).

   The selector passes the names to `just guards-keylint` in `KEYLINT_PACKAGES`. Each of the four passes then runs
   `cargo check -p <names>` only when the unit graph of that subset is proved equal to the whole
   workspace's. `cargo check -p` unifies features over the selected packages alone, so a feature that
   an unselected member turns on in a shared dependency would be off, and a type or macro behind it
   could change what the driver sees. The pass therefore adds `-Zfeature-unification --config
   'resolver.feature-unification="workspace"'` to the pinned nightly cargo (command line only; the
   `cargo-config` stage keeps the configuration files empty), asks cargo for both unit graphs
   (`cargo check --unit-graph`, the full one and the subset's, the arguments of the pass) and runs
   `pigeon-keylint unit-parity`: every unit of the subset graph (package, target, profile, platform,
   mode, features, compared as text) and every dependency edge of it must be in the full graph. A
   difference, a graph that cannot be built and a graph that cannot be read send that pass to the
   whole workspace, never to a green subset. The pass cleans every member of its subset graph (the
   selected packages and the members they depend on), so every member unit runs the driver, and
   `pigeon-keylint coverage --graph` requires a report from every unit of every one of those members.
   `release-clippy` and the doctests keep `--workspace`. The product and wasm rows run when a package
   they build is selected: the artifact rows with `pigeon-node` or `pigeon-cli`, the member-alone row
   of a member with that member, the wasm rows with `pigeon-crypto`, and the wasm32 run of
   `pigeon-platform` with `pigeon-platform`.

   The judgements over every run keep what a smaller run can see and defer the rest to the gate, which
   prints it as `deferred`. Every suppression site and every macro expansion in every report is judged
   against its rows, so an unlisted site, a changed digest or an unreviewed macro is red in any package.
   A pinned site that no report shows (a stale row), the parser count of a row file and the gated pair
   of the key adapter are judged for the selected packages only; the macro-origin stale rows (rows are
   per macro crate, not per member) are judged only on a run of the whole workspace; the macro coverage
   of the key adapter when `pigeon-crypto` is selected. A package outside the selection is therefore
   judged by the gate for what no selected package can show: the cost of a stale row in an untouched
   crate is gate rework, never a missed leak.

   The sequence trusts the names it is given: it does not add the reverse dependencies, the selector does.
   By hand, while iterating, give the closure (`./dev just ci-crate-plan pigeon-store` prints it):
   `KEYLINT_STAGES="workspace merge" KEYLINT_PACKAGES="pigeon-cli pigeon-sdk pigeon-store" ./dev just
   guards-keylint`. A name that is no workspace member is refused, and an empty value is
   refused with exit 2.

   The wiring of the passes itself (the arguments of the subset pass shared by its unit graph and its real
   check, the parity result honoured, each stage and row gated by the selection) has a docker-free
   control: `tools/guards/keylint/subset-wiring-selftest.sh` runs the `workspace` and `merge` stages through the sequence against a fake
   cargo and a fake helper that log their command lines, judges the log in five scenarios (a subset with
   parity, a subset without, a wider subset, the whole workspace, a package that is no member) and plants sixteen bugs in copies of
   the library, each of which must turn a scenario red. The test `driver/tests/subset_wiring.rs` runs it in
   the `build` stage.

   Result contract: a package subset makes the run end `PARTIAL` with exit 3, whatever the stage list
   and whether or not `KEYLINT_RESULT` is set, and add the line `packages <names, sorted>` after `ran
   <stages>` to the result file; `gs_keylint_verdict` is green only for exit 3 and exactly those lines
   (the packages the selector asked for). The selector removes a `KEYLINT_PACKAGES` of the caller from
   the environment of every run, and the gate never sets it: a value on the gate path ends `PARTIAL`
   with exit 3, which is red there. The sequence hides `KEYLINT_PACKAGES` and `KEYLINT_RESULT` from every
   child process (`export -n`), so no stage, cargo or driver can write the result file or run as a
   card run.

   `tools/studio` is gitignored, so a script there is never in the changed set (the ignored-file
   check covers `crates`, `apps` and `tools/guards` only). The `selftest` stage scans those scripts
   when the folder is present, and only the gate in the main checkout sees a change there.

   The four crates of the owner row are the owners of every `pigeon_<x>::` item that a
   member `clippy.toml` bans: renaming one of them leaves the ban unreachable, which clippy
   reports as a warning that `-D warnings` does not turn into an error, and only the
   guard tool's own tests see it (`clippy_bans`). The selector's self-test compares that
   list with the `clippy.toml` files in both directions, and the member list with the root
   `Cargo.toml`.

   The changed set is `git diff` against the card base, `branch.<branch>.pigeonBase` of
   the branch `HEAD` is on (the main commit whose content the card tree carries, written
   by `tools/studio/worktree.sh create` at the cut and moved by the producer at each
   refresh; "Per-card input" of the group run), plus the
   untracked files that `.gitignore` files do not hide (`.git/info/exclude` and
   `core.excludesFile` are not read, so they cannot hide a change), listed by git in a
   closed environment with the configuration it depends on switched off. There is no
   `refs/heads/main` fallback: the milestone branch runs far ahead of `main`, and a merge
   base with `main` counted every commit since as the card's (a docs-only card once listed 1189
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
   between runs. In a card worktree `./dev` mounts the main tree's `.git` read-only at its
   host path, because the `.git` file of the worktree names it there; a main tree gets no
   extra mount, and no environment variable is added. The studio links of a card worktree
   are hidden by anchored patterns in the root `.gitignore` (`/.claude`, `/.studio`,
   `/planning`, `/tools/kanban`, `/tools/studio`: a folder pattern with a trailing slash does
   not match a symlink), so they are not part of the changed set and no table row names them.
   A tracked file at one of those names, or a path below one, is an unknown path and selects
   every family.

   What a skip defers to the gate (`just guards`, or the milestone gate):
   - Self-tests skipped (a source change under a member other than `core`, `crypto`,
     `platform`; a change under `docs`, `design`, `site` or `.config/nextest.toml`): the guard
     tool's own `cargo fmt`, `clippy` and tests are not run, including its tests of the
     real workspace (the ban rows of `deny.toml` and the reachability of the ban rows in
     the member `clippy.toml` files, the crate graph of ADR 0004, the workspace lint and
     `unsafe` configuration). Most of them read files that a card of that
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
   or group-mode run checks both tools for the stages it selected before its first stage:
   when `node` is missing for a selected `wasm`, or `dbus-run-session` for a
   selected `secret-service`, it prints the hint of each such stage, runs and marks no stage
   and exits 2, so a card tier that would fail at its last stage does not spend the minutes of
   the stages before it. The check reads the stage list of the plan, never a second copy; it
   does not run for `ci-crate-plan` or `ci-crate-review`; the check inside each stage stays.
   `./dev` does not pick the image for the card tier: the caller does. A producer group
   script sets `DEV_WASM=1` when `./dev just ci-crate-plan <crates>` lists `wasm` or
   `secret-service`.
5. **Dry run.** `./dev just ci-crate-plan <package>...` prints the set, the stages
   and the `just` command of each stage, and runs nothing.
6. **What a group run adds.** The stages of a group run come from its diff ("Group run: `just group-run`",
   "What the diff selects"); a change to `.config/nextest.toml` selects every member and the cross-ns host step.
   The full `./dev just ci` runs only at the milestone gate and in a group with a `tools/dev/Dockerfile` card.

   A card that changes a file under `docs/` or `internal/` still names the crate whose
   tests read it (the always-on guide tests run in every call, but the `fmt`, `clippy`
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
reads no changed-file list and the recipe calls no git) is the reviewer's run of the
dependents' tests (user decision 2026-11-01). The packages are checked like in owner mode
(item 1). In this order, stopping at the first failure of step 1:

1. `just ci-crate-clean-only <target>` (stage `clean`; below): the forced rebuild.
2. `just card-test rdeps <packages>`: `nextest-groups-check.py`, `just node-prebuild` (after the
   clean, so the node is built from the cleaned tree), then `cargo nextest run --locked --workspace
   --no-fail-fast --no-tests=fail -E 'rdeps(<package>) | ... | <always-on tests>'`: the tests of
   the named packages and of every dependent, and the always-on ones. A test that runs after a
   failed clean is never started.
3. `just card-clippy <packages>` (with `card-clippy-wasm` when `pigeon-platform` is named), the
   stage of owner mode over the named packages only, so it runs under the `lint-oracle` dependency
   and with the clippy configuration directory variable removed.

Steps 2 and 3 are stages with a PASS or FAIL line each, and the run exits 1 when one fails. The
approve table of a reviewer names `ci-crate-review`. The result binds one tree: a source edit
after the run means running it again.

`./dev just ci-crate-review-crypto-ui <package>...` is the same run whose step 2 is `just card-test
rdeps-crypto-ui <packages>`: the expression adds `package(pigeon-crypto) & binary(secret_types_ui)`,
the compile-fail run of the secret types, and that row is listed first like the always-on rows, so
a renamed binary turns the stage red. Called alone, `ci-crate-review` takes the named packages and adds nothing.

**In a group run** (`just group-run`, "Order, gates and the mutants" item 3) the stage `card-review` is step 2 of this mode and nothing else:
`_card-test-rows <kind>` lists every row (the test build), `_card-test-run <kind> <packages>` is the nextest run, and the kind is
`rdeps-crypto-ui` when the diff selects the compile-fail run (`crypto-ui=1`, "What the diff selects") and `rdeps` otherwise. Step 1 is the
sweep at the start of the run (the same `ci-crate-clean-only`; the tree hash at the end proves that nothing edited the tree after it), and step 3 is
`fast-clippy` and the clippy of the card tier, which cover the packages and every dependent. The approve table of a reviewer of a group run names `card-review`.
Review mode and its approve table are review evidence, never Done evidence: Done needs the green group-run pull request of "Done evidence and the Forgejo gate executor" below, on the tree that lands.

**Why a clean is needed.** Cargo decides that a unit is fresh from the mtime of its sources
against the build time it recorded. A source edit with an old mtime (`rsync -a` copy-back,
`touch -d`, a restored copy) therefore leaves a stale green on a reused target volume (probe
SL-ASK-RERUN F1: `touch -d 2020` returned exit 0, a plain `touch` exit 101). A clean of the
members alone is not enough: a `#[derive(Debug)]` added to a secret type with an old mtime
stayed green in a trybuild compile-fail case, because trybuild keeps its own build output under
`<target>/tests/trybuild` (finding S1 of SL-HOLD-PS953). The one-time proof of
the replacement (logs on its card) planted an old-mtime edit that breaks a test and showed the
review run rebuilding it and red.

**What stays owner-tier on a reused volume.** The doc, members, product and wasm stages are not
in review mode: an old-mtime edit can leave them stale on a reused volume, and the gate from a new
volume holds them, failing loud (ADR 0004 section 10, row 5). Two reviewer duties no script holds:
name every crate the diff changes, and look for a new nested `cargo` whose target directory is
outside the target root (none today: `clippy_disallowed`, the sdk `node_process` and the cli
`notice_support` helpers use the outer target, and the three trybuild users are swept).

**The same hole in the other targets.** The key-type lint and the guard tool write into
reused target folders too, and each now cleans first:

- `tools/guards/keylint/lib-stages.sh`, stage `build`: `cargo clean --package` of the packages of the
  keylint workspace in the driver folder and in the folder of the driver's own tests, before the
  build, the clippy run and the tests; a refused clean ends the run (`keylint_clean_members` in
  `lib.sh`, self-tested in `selftest.sh`; the build stage also refuses a driver or helper that is not newer than the start of the stage, `keylint_built_since`).
- Stage `audit`: `support/src/audit.rs` runs `cargo clean -p pigeon-crypto` (with `--release` in
  the release profile) before each of its four clippy runs, and ends the pass when a clean fails;
  the stage tags the target root first.
- `just guards-self-tests` and `just guards-scan` depend on a private recipe, `_guards-clean`,
  that runs `tools/dev/guards-clean.sh`: it tags the target root and cleans `pigeon-guards` (one package,
  no nested build). The recipe is that one variable-free line so the dry-run pin of the guards path
  (`tools/dev/guards-select-selftest.sh`, case 40: the clean line, then the five command lines) holds.
- Checked and without a hole: the keylint workspace rows (they clean the members of each profile
  and target first), the doctests (members cleaned by the same runs) and the release clippy rows
  (`held_stable_clippy` removes every package first).

**R0**, the cost of the review run: measured once on one card (2026-11-04), `./dev just ci-crate-review pigeon-store pigeon-core`, on the card volume (a clone of the warm `pigeon-target`), sccache on, two other containers running on the host: 1103 s in all, of which `review_test` 1039 s (the rebuild of the 13 workspace packages after the clean, then 2123 tests: `pigeon-core` has dependents in sdk, node, cli and sdk-node) and `review_clippy` 43 s. The sweep found one `.fingerprint` folder (`target/debug`): the volume held no nested trybuild build, so any trybuild case built cold inside `review_test`. The earlier 62 s (SL-PS952) predates the sweep and the forced rebuild. The cost is the price of a result that an old-mtime edit cannot make stale; a leaf crate has fewer dependents and costs less. Run it once, on the final tree.

**The clean**: `just ci-crate-clean-only <target> [prebuilt]` is the forced rebuild of the review mode and the
producer's sweep before the card tier of a group run ("Group-run mutants"). It is the one piece of own code of
the card tier, because no standard tool forces a rebuild of the path packages only (cargo freshness is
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

Tests of the tooling: none are kept for the card-tier runner or its stage selection: the standard commands are
not tested, and the rest is a few literal lines (the completeness guard, the anchors and the mutation
control of the old script went with it, residual B3 of the task, ADR 0004 section 10, row 5).
`tools/dev/clippy-conf-dir-selftest.sh` runs the card-tier clippy recipes with a fake cargo under an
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
| `slow-timeout` (override of `nested-cargo`) | `period = "60s"`, `terminate-after = 12` (720 s) | the nested-cargo tests: 2.2 times the slowest cold test measured (`linking_gate_ui` 323 s on an empty target volume; warm 114 s under load) |
| test group `cli-kdf` | `max-threads = 2` | the `pigeon-cli` `notices` binary (`package(pigeon-cli) & binary(notices)`, the one filter the checker pins): each test spawns the product binary, which derives at the production cost behind the 2-slot cross-process lock of `crates/cli/tests/kdf_slots/mod.rs` (10 ms polling, no queue). Under `argon2-heavy` (6 at once) up to 6 of these tests wait for 2 slots and one can starve past the 120 s `slow-timeout` (observed in a baseline of the cli and sdk tests, where the cohort runs together); the group admits as many tests as there are slots. Its override is the first of the profile; the checker requires exactly one, first, with that filter, and `nested-cargo` tests that landed here are reported |
| test group `argon2-heavy` (label `argon2-production`) | `max-threads = 6` | the named production set that derives at the production tuple: the `pigeon-crypto` binaries and unit-test modules with real root keys, the `pigeon-store` `production_cost` module (one open), the `pigeon-sdk` raise, environment and end-to-end open tests (`argon2id_raise_on_open`, `node_wire`, `os_keychain_profile_daemon`, the linking and recovery modules of `tests/it`, `profile::environment::tests`, `profile::tests::raise`, `profile::tests::key_protection::raise`) and the `pigeon-cli` profile and `kdf_slots` tests. Every other `pigeon-sdk` and `pigeon-store` test runs at the test-cost policy and is in no group |
| test group `nested-cargo` | `max-threads = 1` | the tests that start a nested `cargo`: `clippy_disallowed` and `secret_types_ui` of `pigeon-crypto`, `linking_gate_ui` of `pigeon-node`, and the other trybuild and clippy-in-test binaries of `pigeon-sdk`, `pigeon-platform` and `pigeon-cli`. The binaries that only start a node (`node_wire`, `messenger`, `recovery`, `notices`, ...) are not in it since the prebuilt-node change (below) |

A test is in one group only (the first override that matches wins). A test that
is both goes to `nested-cargo`, so the override of that group comes before
`argon2-heavy`; `cli-kdf` is first and holds no `nested-cargo` test.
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
`ci-crate` (owner mode) and `ci-crate-review` (it builds after its clean) run it first (`card-test`); the group run builds it in `card-rows` after the sweep; the group modes have no test stage.
`just mutants` builds it itself, from the swept tree, for a generated scope that the node cannot link
(below, "Generated rows"), and removes it for every other scope. Other commands that run these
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
(`kdf::cost::test_cost`, 16 MiB, one pass, no lock). The runtime holder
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
client (spec §2.2.2, gate G1): `tools/dev/wasm/wasm-test.sh` runs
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
(spec §3.15.8 (d)), and proves that every `zbus` ban of `crates/platform/clippy.toml` fires.

`./dev` picks the same derived image as for the wasm stage, `tools/dev/wasm/Dockerfile`, which also carries the two daemons
(test daemons only, in no product and not in the main image), `python3-dbus` and a listener under a second uid. `DEV_WASM=1
./dev just ci-crate ...` runs it on the card tier, when `pigeon-crypto`, `pigeon-platform`, `pigeon-sdk` or `pigeon-cli` is in the set.

The tests are `#[ignore]` so that `cargo test` never touches a keyring, and they panic outside the stage:
- `tools/dev/secret-service/run.sh` fails, with a hint, when a tool is missing. It never skips: a green stage that ran
  nothing would hide a broken T1 tier, which users would meet as a silent T2 or a false "restore from seed".
- Every test process runs in the session of `tools/dev/secret-service/session.sh`, the cargo target runner: its own home,
  runtime directory and session bus, so no test sees the keyring of another test or of a developer.
- The run is `cargo nextest run --workspace --run-ignored only` with the filter of the daemon tests: the feature set of the
  review's test pass, so the build the review made is the one this stage uses and it compiles nothing again (`-p` for four packages
  was a second feature set and a second compile of the same test binaries). `count-check.sh` refuses a run that does not name
  `--workspace` for the sdk and cli tests, and `selftest.sh` plants that loss. In a group run `just secret-service-run` (the stage without its own node build)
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

One step needs the host and is in no recipe: it is done by hand, and its result goes into the gate report or the card's
hand-back: `DEV_VOL_TARGET=pigeon-target-<name> bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<name>` as above, with a target
volume of the run. It runs at **every slice end**, after the last card of the slice is integrated, whether or not a card of it touched the
Secret Service. At a **milestone gate** nothing is run by hand: the milestone mode of the Forgejo job runs the full `just ci`,
`just ci-selftest`, this step and the e2e step on one new target volume ("Done evidence and the Forgejo gate executor" below), and
its verdict line is the gate's result.

### Done evidence and the Forgejo gate executor

The local Forgejo runs every group run and the milestone gate. `.forgejo/workflows/group-run.yml` (`pull_request_target`) takes `.forgejo/scripts/ci-job.sh` from the
base commit of the pull request `group-run PS-NNN [PS-MMM ...]`; the head commit is only the tree under test. The job runs host steps 1 and 2 of
"Group run: `just group-run`", and the host steps that the summary names (the e2e step beside the group run once the card tier is green, else after it,
and the cross-namespace step after the group run), each on the tree hash the group run printed, and ends with `CI-VERDICT GREEN`, `RED`, `GATE-CHANGE` or `REFUSED`. The commit status of the head is what the
board reads (`tools/kanban/ci.mjs`). Those host steps run scripts of the head tree on the host with the Docker socket, so `e2e/` (the harness and every
flow) is a path of `.forgejo/gate-paths.txt` like `tools/` and `.forgejo/`: a diff that touches one ends `GATE-CHANGE`, and the board then needs an
approve of `security-lead` or `technical-director` given after the card's last rework (only the card's reviewer can approve, so a card whose diff
touches a gate path names one of these two as its reviewer at definition, else Done is refused). The approve names the gate files it covers (the
security-lead's, or the technical-director's when the security-lead wrote the change). What the executor trusts, and what no test can hold, is
ADR 0004 section 10, row 8. The CI tree is a worktree of the head commit: it holds the files of the commit and nothing else (no `internal/`,
no `spikes/`, no studio file); the guards read tracked files only and the flows checks skip `internal/` when it is absent. The job hands its
token to the one `git` process that fetches, through `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0` in that process's
environment only (never in an argument), and unsets it after the fetch, so no script of the head tree sees it.

**Milestone mode.** A pull request titled `milestone-gate <milestone>` (the title matches `^milestone-gate M[0-9A-Z]+(\.[0-9]+)?$`, for
example `milestone-gate M1.5`), from the branch `gate/<milestone>` of the same repository into the milestone branch, runs the gate of the
milestone in place of a group run. The producer opens it, as the gate card says; mechanically any holder of a Forgejo token can, the job
cannot authenticate the opener and claims no identity, and `tools/kanban/ci.mjs` never matches this title, so the run is never the Done
evidence of a card. The producer first commits the `closed:` line of `e2e/flows.yaml` (the gate guide), then makes the head from the tip
with `git commit-tree <tip>^{tree} -p <tip>`: an empty commit (Forgejo needs a head that differs from the base) whose tree is the tip tree.
The job (`.forgejo/scripts/ci-job.sh` of the base, which is a file of the tested tree, so the tree hash binds the judge too):

1. Refuses (`CI-VERDICT REFUSED`, exit 2, before any build) a title or a head branch that does not match (the branch is exactly
   `gate/<milestone>` of the title), a head from another repository, a head that has not exactly one parent equal to the base, a head
   tree that is not the base tree, a CI tree that holds anything but the files of the commit (`git status --porcelain=v1 --ignored=matching --untracked-files=all`
   prints nothing) or whose `./dev @where` prints a `studio_mount` line, and a target volume `pigeon-target-<name>-gate` or an e2e volume
   `pigeon-<name>-gate-e2e-other` that exists, where `<name>` is the milestone lower-cased with every character but letters and digits
   dropped (`M1.5` gives `m15`). It takes the lock `scratch/ci-<name>-gate.lock` before it fetches or looks at a volume, so two runs of one milestone never overlap.
2. Creates the volume itself (label `pigeon.gate.head=<head sha>`), checks inside the container that none of `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`,
   `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` and `CARGO_TARGET_<triple>_RUSTFLAGS` is set,
   and that the volume carries the label of this run (a volume that already existed is refused), and prints the stage list of `just ci` and the steps of `just ci-selftest`, so the gate report can compare
   the stages with the previous gate.
3. Runs four steps, all of them, with no early stop and no condition: `./dev just ci`, `./dev just ci-selftest`, the cross-namespace step
   and the e2e step ("The e2e host step", on the gate volume for F06, the other runners on `pigeon-<name>-gate-e2e-other`, prefixes
   `pigeon-<name>-gate-...`). Every `./dev` and host-step call runs under `env -i` with a literal list of names (`PATH`, `HOME`, the Docker
   client variables, `DEV_MIN_FREE_GB`, `CARGO_BUILD_JOBS` when set, `DEV_VOL_TARGET`, `DEV_SCCACHE=0`), so `DEV_DOCKER_ARGS`, a `RUSTFLAGS` or
   a compiler cache of the runner never reaches a step, and `DEV_SCCACHE=0` has no override. The tree hash of `tools/dev/tree-hash.py` is
   taken at checkout and compared before and after every step; a step whose check fails is red whatever its exit status.
4. Prints one line per step, `milestone step <name>: exit <n>`, and ends `CI-VERDICT GREEN: milestone <milestone>, head <head sha>, tree <tree id>, tree hash <hash>` only when
   the four exits are 0 and every hash was equal; otherwise `CI-VERDICT RED`. It never ends `GATE-CHANGE`: the tested tree is the judge's own tree.
   Its worktree, its branch `ci/<name>-gate` and its `refs/ci/<name>-gate/` are removed on every path out. The two volumes are kept: the producer removes
   them when the gate closes, and a rerun for the same milestone is refused until then.

What this mode holds: each refusal and each red above was proved by a planted edit on a probe pull request when the mode was built (an unclean
tree, a changed tree, a wrong parent, a wrong title, an existing volume, a deleted tracked file, the compiler cache, a `RUSTFLAGS` through
`DEV_DOCKER_ARGS`, a write after the tree hash, and planted failures in each of the four steps). A later edit of the milestone mode is a change of `.forgejo/`, so it
needs the approve of the security-lead or the technical-director and reruns the probes of the hunks it touches. The coverage report of the
gate is a separate step of the gate card, on a tree that equals the tree of the verdict.

The board refuses `./kw done` unless the most recently updated `group-run` pull request that names the card has a green status on its head and the
card has had no claim, submit, changes or reject since; a later push to the pull request is a new head with no status. That check stays as it is.
On top of it, the done note of every card carries, and the producer checks before the commit:

1. The URL of the highest-numbered `group-run` pull request that names the card, which is also the pull request of the board's reason line (else
   `NO-CI`), the full 40-hex SHA of its head (`git rev-parse` of the head; the board's reason line prints 12 hex), and the path
   `scratch/group-runs/<run>/summary.txt` (a path, never a copy).
2. **Tree equality per card, new files included.** In the group worktree `git add -A -- <the card's paths>` (the `nogit:` record), then
   `git diff --cached --quiet <head> -- <the card's paths>` exits 0; after the commit `git diff --quiet <head> <landed> -- <the card's paths>` exits 0,
   where `<landed>` is the commit that lands the card. A card edited after its green run, or with a file added after it, does not land as tested.
3. **A tested tree that has the tip.** The base of the tested tree is `git merge-base <head> <tip>` (the job prints it as `merge base`), not the base
   SHA of the pull request. The check holds when `git merge-base --is-ancestor <tip> <head>` exits 0. Otherwise it holds only when no file of
   `git diff --name-only <merge base> <tip>` sets, in `gs_group_path_class` of `tools/dev/guards-select.sh`, `GS_CLASS_EVERY`, a package that the
   run selected, or a flag whose stage or host step the run ran (`GS_CLASS_GUARDS`, `GS_CLASS_DOC`, `GS_CLASS_SHELL`, `GS_CLASS_FUZZ`,
   `GS_CLASS_CRYPTO_UI`, `GS_CLASS_CROSS_NS`, `GS_CLASS_DOCKERFILE`, `GS_CLASS_E2E`; read from the `select` line of its `summary.txt`). If it
   fails, the group worktree is fast-forwarded onto the tip and the group is sent again.
4. **A gate change, bound to the head.** When the run ended `GATE-CHANGE`, `git diff-tree -p --full-index <merge base> <head> -- <the gate files of the diff> | sha256sum` (plumbing: porcelain `git diff` shortens blob ids and reads the `diff.*` configuration)
   equals the hash that the approve (or the `GATE-FILES OK` note it cites) names. The board reads the approve by role and time only and a push is no
   board event, so this hash is what ties the approve to the tested head.

A later push voids the evidence. A Forgejo re-run counts only with a note on a flake card. A landed commit that fails 2 to 4, or a card that
reached Done without a run, is `NO-CI` in the milestone audit, which reruns checks 2 and 4 for every Done commit.

**The squash of a milestone** counts only with the milestone mode of the job on the tree that is squashed. Before the push the producer checks, and a
mismatch means a new snapshot and a new run: the commit status of the head `H` of the `milestone-gate` pull request is `success`; the job log of that run
ends with the `CI-VERDICT GREEN` line that names `H` and a tree `T`; `git rev-parse H^{tree}` equals `T`, `<tip>^{tree}` and `<squash>^{tree}`; and
`git merge-base --is-ancestor main <tip>` exits 0. Because the `closed:` line of `e2e/flows.yaml` is committed before the snapshot and only
`internal/gates/` (not tracked) changes after the gate tree, no tracked file differs between the tested tree and the squash.

## The fuzz stages

The harness of the Secret Service reply path and the decoder targets live in `fuzz/`, its own workspace with its own `Cargo.lock` and
`fuzz/deny.toml`, so `libfuzzer-sys` and the libFuzzer C++ runtime never enter the product workspace. What it fuzzes, its
oracles, its crash rule and its results are in `docs/security/fuzzing.md`.

- `./dev just fuzz-check` is the stage `fuzz-check` of `just ci` (after `shellcheck`): `cargo fmt --check`, clippy with
  `-D warnings` on every target, `cargo deny`, the parity check, then the harness tests under nextest
  (`tools/dev/fuzz/check.sh`). `./dev just fuzz-check build` compiles and links the tests without running them.
  The group run starts it only for the paths of the fuzz row of "What the diff selects" (the harness, all of `crates/platform/`,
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
- The long run is 3600 seconds per target, every target but `canary`, after `just fuzz-run 30 canary` has failed as it
  must; four calls run in parallel, each one heavy slot, each with its own `FUZZ_RUN_NAME` and its own targets:
  `FUZZ_RUN_NAME=pigeon-fuzz-run-1 just fuzz-run 3600 zbus_message secret_service_reply mailbox_wire`,
  `FUZZ_RUN_NAME=pigeon-fuzz-run-2 just fuzz-run 3600 directory_wire identity_records message_layers`,
  `FUZZ_RUN_NAME=pigeon-fuzz-run-3 just fuzz-run 3600 grants_and_proofs linking contact_card` and
  `FUZZ_RUN_NAME=pigeon-fuzz-run-4 just fuzz-run 3600 webp_image session_message opened_payload key_files`, about four
  hours of wall clock. A crash becomes a finding in `docs/security/fuzzing.md`, a test that replays its bytes, a fix
  with a regression test in the parser's crate, and a new run of that target. The short run of the decoder targets is
  `fuzz/tests/decoders.rs` inside `just fuzz-check`.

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
(`cfg(windows)`, `cfg(target_os = "macos")`) edge of `pigeon-platform` is type-checked
and linted without network access:

```sh
./dev cargo clippy -p pigeon-platform --target x86_64-pc-windows-msvc --all-targets --locked --no-deps -- -D warnings
./dev cargo clippy -p pigeon-platform --target aarch64-apple-darwin --all-targets --locked --no-deps -- -D warnings
```

`--all-targets` makes these runs read the test code of the foreign target too (every
`cfg(all(test, windows))` and macOS test module of `pigeon-platform`, with its dev-dependencies
type-checked for that target; `--no-deps` still lints only `pigeon-platform` itself). Only the
standard library is installed: these runs compile and lint, they do not link or run a binary or a
test (`cargo build`, `cargo test` and C dependencies that need a foreign C compiler are out of
scope), so a test of a foreign target is type-checked and linted but never executed.
Another target needs a line in
`tools/dev/Dockerfile` (a new image tag); never `rustup target add` in a run.

### Clippy rows

`just clippy` has nine plain `cargo clippy` rows (no wrapper, no parser, no digest) because one
cargo invocation reads only part of the code. The rows are the lines of `just --show clippy`; this section
describes what each reads and copies none of them (the reviewed table is `CLIPPY_ROWS`, below). `--workspace --all-targets` unifies the
dev-dependency features: a dev-dependency that switches `test-support` on makes code under
`cfg(not(feature = "test-support"))` compile out of it, so no workspace row would lint that code.
It also compiles the dev profile (`cfg(not(debug_assertions))` is never seen) and the host target
(`cfg(windows)` and `cfg(target_os = "macos")` are never seen). The rows that close this:

| Row | Code it alone reads |
| --- | --- |
| `-p pigeon-node`, `-p pigeon-cli` (no `--all-targets`) | what each product binary compiles with no dev-dependency feature, the way `just product` and the Dockerfiles build it |
| the same two with `--release` | `cfg(not(debug_assertions))` code of the product |
| `-p pigeon-platform --target x86_64-pc-windows-msvc`, `--target aarch64-apple-darwin` (`--all-targets --no-deps`) | the Windows and macOS halves of `pigeon-platform`, test code included (the wasm row, already there, reads `cfg(not(unix))` of the library only): type-checked and linted, never linked or run |
| `-p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets` | the Windows half of `pigeon-win32`: every `unsafe` block, with `undocumented_unsafe_blocks` and `multiple_unsafe_ops_per_block` (the `--no-deps` platform rows lint `pigeon-platform` only) |

`tools/dev/clippy-rows-selftest.sh` holds the one reviewed table of the nine rows
(`CLIPPY_ROWS`, the only place they are written as data): the recipe must run exactly those lines (a row deleted or weakened fails), and a
docker-free behaviour check runs `just clippy` with a fake cargo that exits 101 for one reviewed row at a
time and requires the recipe to turn red for each (the text of the rows cannot show that a shebang line or a
`[script(...)]` attribute, which run the body as one script without `-e`, hides a red row; both are
permanent plants). `just ci-selftest` runs the file as the last step of `tools/dev/lint-oracle-selftest.sh`
(`./dev bash tools/dev/clippy-rows-selftest.sh` alone; it needs cargo and fails, never skips, when a tool is
missing, and refuses to start while a `CLIPPY_*` variable is exported). The test
`every_recipe_row_has_no_unexpected_configuration_warning` of `tools/guards/tests/clippy_bans` and the
probe workflow `.github/workflows/probe.yml` take the rows from `just --show clippy`, so they follow a row
edit with no table of their own. Its probe workspace has
members named like the real ones (`pigeon-node` and `pigeon-cli` with a dev-dependency on themselves
that switches `test-support` on, `pigeon-platform`, and a copy of the real `pigeon-win32`), runs the
nine row texts in it and checks the whole matrix for each planted case: a banned call under
`cfg(not(feature = "test-support"))` is red on the product rows and green on the `--all-targets` row; a
banned call under `cfg(not(debug_assertions))` is red only on the release row; a banned call under
`cfg(windows)` (or `cfg(target_os = "macos")`) in `pigeon-platform` is red only on the Windows (or macOS)
row; a type error in a test module under `cfg(all(test, windows))` (or `cfg(all(test, target_os = "macos"))`) is red
only on that row, and one under plain `cfg(test)` is red on the workspace, Windows and macOS rows (the rows that build test code of `pigeon-platform`); an `unsafe` block without a `// SAFETY:` comment in `crates/win32/src/sys` is red only on the
`pigeon-win32` row. A red row must show the planted marker (a missing target or an unresolved
dependency is a failure, not a catch). The probe builds in its own target folder with no compiler
wrapper.

#### The compiler oracle (`lint-oracle`)

A review of the gate files cannot see every way to lower a lint or to hide code from the rows: a file named by
`RUSTFLAGS=@file` holds `--cap-lints` or `-A clippy::disallowed_methods` without a word in any file of the repository,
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
(six passes today, one `lint oracle: ok <pass>` line each), because a variable can name one target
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

The stage runner is the `ci` recipe of the `justfile`: for each word of `ci_stages` it runs
`/usr/bin/env -i <names> <just> --justfile <justfile> <stage>`, keeps going after a red stage and exits 1 when any
stage was red. `just` reads `JUST_NO_DEPS`, `JUST_DRY_RUN`, `JUST_JUSTFILE` and more from its environment, so a variable
exported by the justfile, prefixed to a recipe line or set outside would make the child `just clippy` skip the oracle
(a dependency), run dry or read another justfile. `env -i` removes all of them, and `RUSTFLAGS`, `BASH_ENV` and the
exported functions of the outer process with them: only the names of one literal list in the recipe (`PATH`, `HOME`,
the cargo and rustup homes, `CARGO_TARGET_DIR`, the cargo build knobs, the git configuration that `./dev` injects,
the compiler cache variables, `RUST_BACKTRACE`, `RUST_LOG`) are copied from the outer process, and a name that is unset
stays unset. There is no glob or prefix expansion: a prefix such as `CARGO_` would carry `CARGO_ENCODED_RUSTFLAGS` and
the target flag variables. A stage that needs another variable gets its name added to that list in a reviewed edit.
`/usr/bin/env` and `just` are absolute paths, so a function of that name cannot replace them. Code that a shell of the
gate runs from a file or a variable (a `BASH_ENV` or `ENV` file, an exported function, a `set shell` program) can still replace a builtin of the
shell that runs the recipe: that is the "edit of a gate file" row of ADR 0004 section 10, not a case of this oracle. What
sets the environment of the outer `just ci` process itself (the host shell, `DEV_DOCKER_ARGS`) is the host shell row of
ADR 0004 section 10 (row 1).

`tools/dev/lint-oracle-selftest.sh` runs the oracle against every route (cases C1 to C24), through the real `ci`
and `clippy` recipes (J1, J1b and J5 to J16: J10 to J15 the `JUST_` namespace, J16 a global `set working-directory`; J9, J14 and J15 plant a variable that `env -i` drops and expect it absent from the stage), against the
recipe shapes (R1 to R13: R12 and R13 edit a row in the recipe only, so the `CLIPPY_ROWS` compare must fail) and against malformed input (K1 to K3: a cargo whose failing output is 300 KB); every case
also checks the closing line. The planted flag text is assembled at run time. A route that is inert on the pinned cargo and rustc has a case that asserts the planted code is still
refused and prints the route inert. Two files hold what the oracle cannot judge about itself, one job each:
`tools/dev/clippy-rows-selftest.sh` proves that `clippy` depends on `lint-oracle` and that a red oracle stops the
recipe before any row (a red stub, with a shebang, a script attribute and a second definition of the recipe as
planted controls), and `tools/dev/clippy-conf-dir-selftest.sh` proves that a clippy configuration directory
exported to the oracle is named. Both run in `just ci-selftest` (the first as the last step of the oracle
self-test), and a missing `just` is a failure of each, never a skip.
The oracle takes about 3 s through `./dev`, container start included, with the compiler cache and without it. Not behind the oracle:
the `guards-self-tests` row, which lints the guard tool only (ADR 0004 section 10, row 7); the card-tier clippy
(`card-clippy`) depends on the oracle like `clippy`.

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
  an image derived from this one, has no wrapper and no cache.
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
  store: a release or an audit build uses `DEV_SCCACHE=0`. The milestone gate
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
  group run): `DEV_SCCACHE=0 DEV_VOL_TARGET=pigeon-<card>-mut ./dev cargo test ...`.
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

## Third-party notices

The Linux binaries that M1 ships (`pigeon-node`, `pigeon-cli`) carry the licence texts that their MIT, BSD and other
dependencies require to travel with a binary. Each binary has one generated file: `notices/pigeon-node.txt` and
`notices/pigeon-cli.txt`. A file lists, section by section, every licence text and the crates that carry it, for the
whole dependency closure of the package (normal and build dependencies, no dev dependencies) on
`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (ADR 0020 section 3.2). Build dependencies are in because
the C code of SQLCipher and OpenSSL (`sqlcipher-src`, `openssl-src`) is compiled into `pigeon-cli` as a build
dependency of `libsqlite3-sys` and `openssl-sys`; crates that only build are listed too, which is harmless. The
`pigeon-cli` file holds the Zetetic BSD-3-Clause text of SQLCipher and the OpenSSL text; both files hold the AWS-LC
notices. Nothing is written by hand: `about.toml` is the configuration, `about.hbs` the template, cargo-about the
generator (pinned in `tools/dev/Dockerfile`).

- **Regenerate** with `./dev just notices` after every change of `Cargo.lock` (a crate added, removed or bumped), after a
  change of `about.toml` or `about.hbs`, and commit the files. `./dev just notices-check` fails, naming the file, when a
  committed file differs from what cargo-about generates now; it runs in the `product` stage, so `just ci` and the
  group run hold it.
- **Offline and locked.** The generator runs with `--frozen`: no request to a licence service, and the lockfile cannot
  change. It reads the crate sources from the cargo registry cache, so it needs the same cache as `just deny offline`:
  every package of `Cargo.lock` for every target (`cargo metadata` wants them all, also the Windows-only crates). On a
  fresh registry volume run `cargo fetch --locked` first. A run takes about 16 s in a container on a warm volume.
- **Images.** The root `Dockerfile` copies `notices/pigeon-node.txt` to
  `/usr/share/doc/pigeon-node/third-party-notices.txt` and `e2e/cli/Dockerfile` copies `notices/pigeon-cli.txt` to
  `/usr/share/doc/pigeon-cli/third-party-notices.txt`, one `COPY` each in the last stage. `.dockerignore` lets the two
  files into the build context; a missing file or a missing `.dockerignore` line fails the image build.
- **What the check compares.** (1) The two files with a fresh generation. (2) The required texts
  (`PAC_NOTICES_REQUIRED`: a section of the file that lists the crate and holds the text), which hold the `clarify`
  entries of `about.toml`: Zetetic and OpenSSL in the `pigeon-cli` file, AWS-LC in both. A `clarify` entry carries the
  checksum of the licence file it reads, so a version bump of `sqlcipher-src`, `openssl-src` or `aws-lc-sys` fails the
  generation until the new files are read. (3) `about.toml` against `deny.toml`: `accepted` equals `[licenses] allow` and
  each per-crate `accepted` table equals one `exceptions` entry of the same crate (today `sqlcipher-src`: `blessing` and
  `WTFPL`), as sets. `deny.toml` stays the policy and `cargo deny` the gate; `about.toml` never widens it. The order of
  `accepted` is cargo-about's priority (MIT and BSD first, because their text carries the copyright line) and is not
  compared.
- **Expected messages.** For `pigeon-node`, cargo-about warns `config found for a crate not present in the graph` for
  the tables of `sqlcipher-src` and `openssl-src`, which only `pigeon-cli` links. The warning is not hidden.
- **What gets printed.** A crate that ships a licence file or a licence header has a `clarify` entry in `about.toml`
  (18 today: `aws-lc-rs`, `rcgen`, `libm`, `protobuf-parse`, the twelve `libp2p-*` crates, `multistream-select` and
  `rw-stream-sink`), and its section holds the text and the copyright holders that the package itself ships. A crate
  without such a file gets the canonical text of the licence it declares, with the template line
  `Copyright (c) <year> <copyright holders>`, and its manifest `authors` in brackets name the copyright holders. Today
  that is 14 crates: 12 ship no notice at all (`asn1-rs-impl`, `base256emoji`, `base45`, `const-str`,
  `futures-bounded`, `if-watch`, `match-lookup`, `prost-codec`, `netlink-packet-core`, `netlink-proto`, `netlink-sys`,
  `rtnetlink`), and two (`yamux`, `yasna`) ship a copyright line with a pointer to a licence file that the package
  leaves out. A git fetch of a text is a request to an external service and is not made.
- **A new package.** After a `Cargo.lock` change, read the package directory in the registry cache of every crate that
  is new or bumped (`git diff Cargo.lock`) for a `NOTICE` file, whatever its licence: a crate under Apache-2.0 alone
  has a section of its own with no template line, so the section below does not find its `NOTICE`. cargo-about does not
  collect `NOTICE` files (Apache-2.0 section 4(d)); none of the closure ships one today, and a new one needs a
  `clarify` entry (path, `license`, `checksum`) or the section silently omits it. Then read the `Used by` list of the
  section that holds the template line (`rg -n '<year> <copyright holders>' notices/`): a crate that is new in it gets
  its licence file and licence header read, and a `clarify` entry (with `start` and `end` for part of a file) when it
  finds one. The Windows and macOS bundles, the SBOM and the release signatures come later.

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

## Group run: `just group-run`

The producer tests each group once, with one fixed recipe and no script written for the run (user decision 2026-11-13).
`just group-run PS-NNN [PS-MMM ...]` runs the stages of a group in the order below, keeps going after a red stage (except a red stage of the fast stage, "Order, gates and the mutants" item 2, which
ends the run before any heavy stage), writes
every log into a new run directory and exits non-zero on any red, skipped or pending stage. It adds no check of its own: its
stages are the recipes of this file, `just mutants-scopes`, `just mutants-diff` and `just mutants`. A full run runs every test stage and every generated mutant scope in full. There is no `just`
on the host, so the recipe runs through `./dev`, in one container with one set of Docker arguments (`SCRATCH` is
`<worktree root>/scratch`, the folder next to every group worktree, outside the repository):

```sh
SCRATCH=$(cd ../scratch && pwd)
mkdir -p "$SCRATCH/advisory-db-psNNN" "$SCRATCH/group-runs" "$SCRATCH/mutants"
# Host step 1: the advisory database (the only call with a network; it writes that folder and nothing else), then the stamp.
# Host step 2: the group run, the one fixed call. The steps are ONE shell line (joined by &&) in every run: the database of the
# run is the one this line just fetched, the stamp is the time of that fetch, and the recipe refuses a stamp older than 1 h.
DEV_VOL_TARGET=pigeon-target-psNNN DEV_DOCKER_ARGS="-v $SCRATCH/advisory-db-psNNN:/usr/local/cargo/advisory-dbs" ./dev cargo deny --locked fetch db \
&& date -u +%s > "$SCRATCH/advisory-db-psNNN/fetched-at" \
&& MUTANTS_JOBS=1 DEV_WASM=1 DEV_KEYLINT=1 DEV_SCCACHE=0 DEV_VOL_TARGET=pigeon-target-psNNN DEV_SCRATCH="$SCRATCH/mutants" \
DEV_DOCKER_ARGS="--network none -e DEV_MIN_FREE_GB -e MUTANTS_JOBS -v $SCRATCH/group-runs:/runs -v $SCRATCH/advisory-db-psNNN:/advisory-db:ro" \
  ./dev just group-run PS-NNN
```

Why each part. `--network none`: the mutant stages must have no network (SL-HOLD-PS1204 K2), and one container serves every
stage, so the whole run has none; `cargo deny` cannot fetch the advisory database then, which is why host step 1 fetches it
before (chained in the same line, so a run never reuses an old database; the folder is the group's own, `advisory-db-psNNN`, so two group runs never share a fetch) and the recipe copies it into `$CARGO_HOME/advisory-dbs`,
copies only the `advisory-db-*` folders, prints the commit with its age and the age of the fetch stamp, and runs `just deny offline` (the
same three checks, `--offline`). `DEV_SCCACHE=0`: no compiler wrapper in any stage (the recipe
refuses one). `DEV_WASM=1` and `DEV_KEYLINT=1`: the `wasm`, `secret-service` and `guards` stages need the derived images.
`MUTANTS_JOBS=1` with `-e MUTANTS_JOBS`: one cargo-mutants job on the shared `/target` (user decision 2026-11-15; "Group-run mutants", "Jobs"); a daemon scope still runs one job. The recipe refuses anything but empty or 1 to 6 (exit 2) before any stage (`just mutants` refuses more than 1 inside `./dev`, "Group-run mutants"),
keeps the name in every stage environment and, when jobs > 1, adds 2 GB per job to the disk floor of the mutants. A daemon scope (`MUTANTS_RUN_IGNORED=only`) always runs one job: `group-run` puts `MUTANTS_JOBS=1` in the daemon settings, and `just mutants` refuses more than 1 job with `MUTANTS_RUN_IGNORED=only` (exit 2). `-e DEV_MIN_FREE_GB`: the floor the recipe checks before the mutants (`./dev` checks the disk only before the container
starts). `/runs`: the run directory has a home that outlives the volume. `DEV_SCRATCH`: the per-card input, read-only at `/scratch`.
Everything else is the environment of the session (`CARGO_BUILD_JOBS`). The recipe refuses before any stage, exit 2, a
container with a network, a compiler wrapper, no whole-number `DEV_MIN_FREE_GB`, no `/runs`, no advisory database, no wasm image, a
`CARGO_TARGET_DIR` other than `/target`, a card that is not `PS-<number>`, a run directory that exists, and a stale database: no `fetched-at` stamp, a stamp that is not a number of seconds, a stamp older than 3600 s or more than 300 s in the future, a database whose newest commit is older than 604800 s (7 days), or no `advisory-db-*` folder. The stamp proves the fetch just ran; the commit age bounds a fetch that returned an old database.

The host steps are exactly these (the container has no docker socket and `/runs` is the only folder it can write besides
the volume): step 1 above; step 2 above; after a `docker kill` in the middle of a run, `python3 -I tools/dev/tree-hash.py <worktree>
<snapshot>` on the host, which must print the start value of the run (the recipe cannot print the end value of a killed run); and
`DEV_VOL_TARGET=pigeon-target-psNNN bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-psNNN` when the summary prints
`HOST-STEP-PENDING` (below), whose last line goes into the gate report. Run `tree-hash.py` on the host just before that step: it must
print the `tree hash at start` value that `HOST-STEP-PENDING` names, or the step tested another tree. Remove `pigeon-target-psNNN` when
the card is Done.

**The e2e host step** (user decision 2026-11-18, option B). A group run whose diff selects the Docker flows prints
`e2e=1 (<first path>)` on its `select` line, then `select: the e2e host step is required: start it now, beside this run`, and ends
`HOST-STEP-PENDING: e2e` with exit 1. It is not green until this step has run on that tree and exited 0. The group run has no
docker socket, so the step runs on the host, from the root of the group worktree, started by the producer as soon as the run prints
`tree hash at start` (it runs beside the group run: the median group run is shorter than the step, so it adds about a minute, not
the whole step). `HASH` is the `tree hash at start` value of the run:

```sh
LOCK=$(git rev-parse --path-format=absolute --git-common-dir) && flock "$LOCK/pigeon-e2e-host-step.lock" bash -c '
ps=$1 hash=$2 rc=0
scratch=$(cd ../scratch && pwd) || { echo "e2e host step: refused, there is no ../scratch folder"; exit 1; }
out=$scratch/e2e-$ps
mkdir -p "$out" || { echo "e2e host step: refused, cannot make $out"; exit 1; }
tree() { h=$(python3 -I tools/dev/tree-hash.py "$PWD" "$out/tree-$1.txt") || return 1; echo "e2e host step: tree hash at $1: $h"; [ "$h" = "$hash" ]; }
tree start || { echo "e2e host step: VOID, the tree is not the one the group run tested"; exit 1; }
keep=(PATH="$PATH" HOME="$HOME")
for v in DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG XDG_RUNTIME_DIR DEV_MIN_FREE_GB CARGO_BUILD_JOBS DEV_SCCACHE; do [ -z "${!v+x}" ] || keep+=("$v=${!v}"); done
source tools/dev/guards-select.sh || { echo "e2e host step: refused, cannot read tools/dev/guards-select.sh"; exit 1; }
mapfile -t runners < <(gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh)
names=; for run in "${runners[@]}"; do names+=" $(basename "$(dirname "$run")")"; done
echo "e2e host step: runners ${#runners[@]}:$names"
for run in "${runners[@]}"; do
  name=$(basename "$(dirname "$run")")
  # only F06 builds on the group volume, and it waits until no container uses it (the group run), cargo cannot share it;
  # every other runner gets a throwaway volume, so a flow that calls ./dev cannot build /w on the volume of the mutant stages
  vol=pigeon-$ps-e2e-other
  if [ "$name" = f06_link_device ]; then
    vol=pigeon-target-$ps
    for c in $(docker ps -q --filter volume=pigeon-target-$ps); do docker wait "$c" >/dev/null; done
  fi
  env -i "${keep[@]}" \
    E2E_IMAGE=pigeon-node:$ps-e2e E2E_CLI_IMAGE=pigeon-cli:$ps-e2e E2E_KEYRING_IMAGE=pigeon-secret-service:$ps-e2e \
    E2E_F01_PREFIX=pigeon-$ps-f01 E2E_F04_PREFIX=pigeon-$ps-f04 E2E_F05_PREFIX=pigeon-$ps-f05 E2E_F08_PREFIX=pigeon-$ps-f08 E2E_F09_PREFIX=pigeon-$ps-f09 \
    E2E_ARTIFACTS=$out/$name DEV_VOL_TARGET=$vol bash "$run" >"$out/$name.log" 2>&1; code=$?
  echo "e2e host step: $name exit $code: $(tail -n 1 "$out/$name.log")"
  grep -E "was built from this tree|: building pigeon-" "$out/$name.log" | cut -c1-200
  [ "$code" -eq 0 ] || rc=1
done
tree end || { echo "e2e host step: VOID, the tree changed during the step"; rc=1; }
echo "e2e host step: exit $rc"; exit $rc' _ psNNN "$HASH"
```

What it does and why. `flock` on one lock file in the git common directory, the same for every checkout of the repository (a group
worktree and the main checkout of a gate alike): one e2e on the daemon at a time (fixed project, network, subnet and DHT address); a second
step waits for the lock and never shares or skips. The step refuses, exit 1, when `../scratch` or the artifacts folder is missing. Every runner runs, by glob, with no name list and no
skip list, each exactly once: the harness (skeleton, F01, F08a), then each `e2e/flows/*/run.sh` (F01, F04, F05, F06, F08a, F09; a repeated flow is allowed), in glob
order except that F06 (`f06_link_device`) comes last. The order is one pure function, `gs_e2e_runner_order` in `tools/dev/guards-select.sh`, which the command sources (the
runners are tree scripts that run on the host already: no new trust) after the start hash check; the step prints `e2e host step: runners <n>: <names>` before the first
runner, and a tree with no F06 folder is not an error and drops no runner. F06 is last because it is the only runner that waits for the group run: F08a and F09
(about 4.5 minutes) run while the group run is still going, so they are off the critical path.
`env -i` with an allow list: a runner gets no variable of the producer's shell, so nothing narrows or bends the run (`E2E_SKIP_BUILD`,
`E2E_ALLOW_STALE_IMAGES`, `E2E_NODE_MODE`, `E2E_NODES`, `E2E_KEEP`, `E2E_CAPTURE_GRACE`, `E2E_HEALTH_DISABLE`, `E2E_DHT_*`, `E2E_SUBNET`,
`E2E_RUN_ID`, `CANARY_ORACLE`, `PIGEON_NODE_IMAGE`, `TMPDIR`, a stray `DEV_*` other than the one kept below, and every other name stay out). Kept: `PATH` (the tools) and `HOME`
(the Docker client configuration and the `./dev` home); `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG` and `XDG_RUNTIME_DIR` when set (the
way to the daemon); `DEV_MIN_FREE_GB` and `CARGO_BUILD_JOBS` when set (the session's disk floor and build cap for the `./dev` call of the F06 runner,
never lower or wider than the session's); `DEV_SCCACHE` when set (the compiler-cache switch of the same `./dev` call: the milestone gate sets 0 there, so the F06 and F07 builds compile from source; unset leaves the default of `./dev`, on). Each runner builds its images from the tree and checks the inputs digest. The values the step sets are the
variables of the command itself. The private tags (`pigeon-node:psNNN-e2e`, `pigeon-cli:psNNN-e2e`, the sidecar and tool images) and the container prefixes
(`pigeon-psNNN-<flow>`) keep the images and containers of two trees apart. The image builds have no shared target cache (the
`/build/target` BuildKit cache mounts, shared by every checkout through a fixed id, let cargo reuse crates another tree compiled and gave a
false green), so each build compiles the dependency closure of its own tree in its layer; only the content-keyed registry and git download
caches are shared. A build after a source change compiles the whole closure: measured on the 16-thread dev box, 2.0 minutes for the node image and 2.6 for the cli and the F09 tool image. The artifacts (logs, pcap, snapshots) go to `scratch/e2e-psNNN/`, never into the tree. The
step only reads the tree: the hash at its start and end must both equal `HASH`, or the step is void and exits 1 (any edit of the tree during the
run voids it, and so does one after). The evidence for the gate report is, per runner, the `exit` line (its last log line) and the
`built from this tree (inputs sha256` or `building` line: never a full log. The F06 runner is `./dev` on the group volume (it builds the node and runs
the sdk test), which the group run uses for its whole length: it waits for that run's container to end (the `docker wait` before it stays right before F06).
Only F06 gets the group volume (`DEV_VOL_TARGET=pigeon-target-psNNN`); every other runner gets `pigeon-psNNN-e2e-other`, a volume that no group run uses. Every runner that
sorts before F06 now runs while the group run builds and runs its mutants, and a flow written from the F06 template (a `./dev` call that builds `/w`) would otherwise
recreate `/target/prebuilt` or swap test binaries on the volume of a mutant scope and give a false verdict.
A red runner is a red step: run the whole
step again on the same tree (never one runner alone); an edit of the tree needs a new group run. Afterwards remove the images `pigeon-node:psNNN-e2e`, `pigeon-cli:psNNN-e2e`,
`pigeon-secret-service:psNNN-e2e` and `pigeon-psNNN-f09-tool:e2e` with the volumes `pigeon-target-psNNN` and `pigeon-psNNN-e2e-other`. The gate runs the same command (`.studio/guides/gates-and-milestones.md`);
`just e2e` and each `run.sh` alone take no selector and run what they run.

### Per-card input

A card supplies its paths, whether it needs the daemon pass and its acceptance rows and nothing else: no script, no stage list and
no mutant scope (the generated scopes are computed from the diff, "Group-run mutants"). The place is fixed:
`<worktree root>/scratch/mutants/PS-NNN/` (mounted read-only at `/scratch/PS-NNN/`). The recipe copies the folder into
`<run>/input/PS-NNN/` before anything runs, reads only the copy, refuses a link or a special file, refuses a hand mutant input (`hand.list`, `hand-daemon.list` or a
`patches/` folder: the run has no hand stage) and prints the sha256 of every file. A named card with no folder, or a
folder with no `card.list`, is refused at the preflight, never run as "no daemon". The producer or the security-lead writes `card.list`, and the note on the card
carries its sha256. The reviewer matches the `scope:` lines that the run prints (one per package that owns a changed `.rs` file, with its test package: the package itself) and the
`mutants listed:` count of each against the packages of the card's diff.
The card's `./kw branch <card> --text nogit:<p1>,<p2>` record on the board is the only source of `paths.list`; nobody writes the file
by hand. `bash .forgejo/scripts/ci-submit.sh <worktree> PS-AAA ...` reads each card's record (`kw show <card> --json`, read-only) and writes
`<worktree root>/scratch/mutants/PS-AAA/paths.list` from it, replacing any file there; `STUDIO_CI_PATHS_ONLY=1` writes the files and stops before
any push, which is the way to prepare a run by hand and the check that the record covers the tree (it replaces the producer's former
`prod-paths-check.sh` step). An entry that ends in `/` becomes the files under it that the tree changed, a deleted file and an untracked file
included; an exact entry stays. The script refuses, before any push and before any write, a board that does not answer or does not know the card, a card with no
record, a record that is not `nogit:` and a comma list or that holds a newline or another control character, an entry the grammar below refuses, an entry that names a path outside the worktree (an absolute path, a `..`
component, a link that leaves it) or a file or folder that is not in it, a folder entry without the trailing `/`, a record that names no file of the worktree, a card folder under `scratch/mutants` that is a link, a card named twice, and a changed
or untracked file of the worktree outside the union of the records, naming each such file. `card.list` is not derived from anything (above). The script prints the sha256 of each
`paths.list` it wrote to the producer's terminal; the producer posts that line in a card note, and the reviewer matches the note against the sha256 that the run prints. The container cannot reach the board, which is why the
script writes the file on the host before the run; its self-test is `tools/dev/ci-submit-selftest.sh`.

| File | Content |
| --- | --- |
| `paths.list` | Required. The card's own paths, one entry per line: an exact file, or a folder ending in `/`, of the characters `[A-Za-z0-9._/-]`. Refused (a red `select` stage that halts the run): a missing file, no entry, an empty line, an absolute path, a `.` or `..` component, `//`, a glob character `*?[`, whitespace, a carriage return, a NUL byte, any other character, a duplicate. The admitted set is the union over the cards of the group; a changed path outside it refuses the tree ("What the diff selects") |
| `card.list` | Required: exactly one of the rows `none` and `daemon`, and any number of `accept` rows. `none`: the card has no code whose killers need the Secret Service (a card without product code carries only this row). `daemon`: the card changes code whose killers need the Secret Service, so every generated scope whose test packages hold a daemon test gets a second, daemon pass on the same diff (below); the run is red when a `daemon` card gets no daemon pass at all. A card names no mutant scope, path, package or filter: the scopes are computed from the diff of the whole group, and no row can narrow or widen them. `accept <id> <pkgs> <filter> <default\|ignored\|release-ignored>`: one acceptance row, nextest only (`--run-ignored only` and `--release` for the other two modes), a gate stage. `#` lines and empty lines are ignored |

Grammar (closed, the regexes of the recipe; no row text reaches `eval` or `sh -c`): `id` is `[A-Za-z0-9._-]{1,64}`; `pkgs` a comma list of `pigeon-<dir>`; `filter` one nextest
filterset without whitespace. Any other row, a card with both `none` and `daemon` (or neither), and a second `daemon` row are refused at the preflight, one line each, before any stage.
The daemon pass of a scope is a literal in the recipe, never per card: `MUTANTS_RUN_IGNORED=only`, `MUTANTS_JOBS=1`, the test set of the Secret Service stage
(`ms_daemon_filter` reads the one `SS_FILTER` of `tools/dev/secret-service/run.sh`) and `CARGO_TARGET_<TRIPLE>_RUNNER=/w/tools/dev/secret-service/session.sh`; its one
test at a time is the `daemon` row of the thread table ("Test threads of a group run" below). The daemon pass adds to the default pass, it never replaces it: both run on
the same diff and a mutant is red only when neither pass killed it (`ms_join`, "Group-run mutants"), so a plain test still kills what it reaches and a daemon test kills
what only the Secret Service reaches. Which packages get a daemon pass is computed, not chosen: the scopes whose test packages hold at least one test of the daemon filter.

### Several cards in one run

`just group-run PS-AAA PS-BBB ...` (and `bash .forgejo/scripts/ci-submit.sh <worktree> PS-AAA PS-BBB ...`) tests the cards of one group worktree
once: one selection over the union of their paths, one build, one test pass, one set of lanes, then each card's own scopes. The run
costs the shared stages once, so a batch costs far less than the sum of its cards (the measured batch is in "Where the time goes"). The
rules that keep it honest:

- The tree is the base plus the cards' diffs together; a changed path that no card lists is refused (item 1 above), and a path that
  two cards list is one path in one tree: cards in a batch have non-overlapping paths. Cards that live in different worktrees are not
  one batch: the run reads one tree, so the producer first brings the cards into one worktree (`git merge --ff-only` of a milestone
  branch and the cards' own commits, never a copy), as before.
- **A red stage names its card or its cards.** After the ledger the run prints one line per card, `card PS-AAA: GREEN in every stage` or
  `card PS-AAA: RED: <stages>` (the `CI-CARD` lines of `.forgejo/scripts/ci-job.sh`). A stage whose name holds a card id (`accept-PS-AAA-x`, `sweep-PS-AAA-x`) is that card's; a mutant stage is named after its package
  (`mutants-pigeon-store` the verdict, `pass-pigeon-store` and `pass-pigeon-store-daemon` the passes, `tar-pigeon-store`), judges the one tree and belongs to every card. A red `card-review` belongs to the cards whose packages
  or dependents hold a failing test: the run reads the failing tests from the log, takes the closure of each card (the packages that
  its own paths select by the class table, plus every dependent, through `cargo tree`), and implicates every card on any doubt (a test
  that no closure holds, an always-on test, a failure that the log does not name, a count that differs from the nextest summary). Every other red stage
  (the sweep, the guards, `deny`, the card tier) belongs to every card, because it judges the one tree. The per-card line is an index into
  the ledger and never a second verdict: the exit status and the line `group-run: GREEN` are those of the whole run, so a card is Done on a green
  run of its own batch, or on a later run of the cards that were red.
- The card lines tell the producer which card to send back and which stages to read; they do not turn a red run into evidence. A run is evidence
  only when it is finished, read-only and green ("Run directory and summary"), so the cards that were green in a red batch need a green run
  of their own: the producer runs them again without the red card (one batch run, which costs far less than one run per card).

### Test threads of a group run

The nextest test threads of a stage are a standard nextest parameter (`--test-threads`, or `NEXTEST_TEST_THREADS` for the runs that
cargo-mutants starts), and their values live in one table, `tools/dev/nextest-threads.conf`; `tools/dev/nextest-threads.sh` validates it
and answers for a mode (the justfile holds no thread number). The table has two rows:

| Row | Value | Stages |
| --- | --- | --- |
| `default` | 8 | every stage that is not a daemon pass: the card-tier test pass (`card-test`), the acceptance rows (`_group-accept`), every default mutant pass |
| `daemon` | 1 | every daemon pass |

8 is the `test-threads` of `.config/nextest.toml` and the value at which every crate was probed (the record of the thread probe in `internal/spikes/`: the sets of
caught, missed, timeout and unviable mutants were identical at 8 and at 16 for five crates, and a test that flakes only at a high thread count could log a FAIL on
a live mutant). The per-crate rows of 16 that followed from the probe are gone: one value for every crate, so no scope waits on the
lowest value of its crates and a change of the value is one line.
The table grammar is closed: `default <n>` (a number from 1 to 99 without a leading zero) and `daemon 1`, each key once; any other row (the old `other` and
`crate` rows included), a repeated key or a missing row is a refusal, and `just group-run` refuses to start on an invalid table.
Where the value goes: the card-tier test stage (`card-test`) and the acceptance rows (`_group-accept`) pass `--test-threads` and print
it, so the flag wins over `.config/nextest.toml`; each mutant scope runs with `NEXTEST_TEST_THREADS=<value>` in its stage
environment, and `summary.txt` has one `threads <package>: <n> (mode ...)` line for each scope. The `env -i` kept lists stay
without `NEXTEST_TEST_THREADS`, so a value set outside the container is stripped and never used. The stages `card-always-on` and
`card-doc-readers` name no crate and keep the `test-threads = 8` of `.config/nextest.toml`.
Self-test: `tools/dev/nextest-threads-selftest.sh` (a case per class, a planted
bug per rule, and the justfile wiring by its live text).

### What the diff selects

The crates and the extra stages come from the cards' own diff: the diff of the group worktree against `branch.<branch>.pigeonBase`
(tracked changes, deletions and mode-only changes included, plus untracked files, `.gitignore` honoured), read by the functions of
`tools/dev/guards-select.sh` that the recipe sources (`gs_group_changed_set` for the set and the refusals, `gs_group_path_class` for
the table below; the docker-free self-test runs the same functions, cases n1 to n10). The base is `pigeonBase` only, never
`refs/heads/main`.

**Refused, never widened** (SL-HOLD-PS1228 D1). The `select` stage is red and halts the run before the sweep, so no build stage
runs, when: `pigeonBase` is unset, set twice, not 40 or 64 lowercase hex digits, not a commit or not an ancestor of `HEAD`; `HEAD` is
detached; the diff cannot be read or is empty; any other reason of the guards selector to distrust the set (a `GIT_*` location
variable, an assume-unchanged, skip-worktree or unmerged index entry, a gitlink, an ignored file under `crates`, `apps` or
`tools/guards`, a shallow clone); a `paths.list` is missing or refused ("Per-card input"); or a changed path lies outside the card
paths. Each foreign path is printed (`%q`) into `summary.txt`. Widening would be the old cost (a 5-point `sdk` card ran every crate
because the producer had copied tooling files into its tree), and dropping the foreign paths would test a tree other than the one
selected. A worktree takes `main` only by `git -C <worktree> merge --ff-only <milestone branch>` followed by a new `pigeonBase`
(the new `HEAD`), never by copying files. A `cargo tree` that fails when everything is selected is a red `select` stage too.

**The table** (first row wins; a path that no row names selects everything and asks for the host step cross-ns):

| Path | Selects |
| --- | --- |
| `crates/<x>/...`, `apps/<x>/...` | the package `pigeon-<x>` for the card tier and `ci-crate-review` (their closure comes from `cargo tree`) |
| `tools/guards/keylint/suppression-sites.txt`, `tools/guards/fixtures/clippy-bans/planted.txt` | the package `pigeon-crypto` (its tests `source_rules` and `clippy_disallowed` read them) and the row of `tools/guards/` |
| `tools/...` other than `tools/dev/` (`tools/guards/`, `tools/flows/`, `tools/refactor/`, `tools/studio/`, `tools/kanban/`) | `just guards` and `just ci-selftest`; with no crate at all the gates are `reuse`, `flows`, `just card-always-on` (the tests of `card_always_on`) and, unless `just guards` runs, `guards-card` |
| `fuzz/` (its own workspace) | no crate and no document: `just fuzz-check full offline` (row below), and as for `tools/guards/` with no crate |
| `docs/`, `internal/`, `design/`, `site/`, `planning/`, `LICENSES/`, and a `*.md` at the repository root | a build shape first (a file called `Cargo.toml`, `build.rs`, `.gitignore`, `rust-toolchain*`, `clippy.toml` or `.clippy.toml`, or any path through a `.cargo` folder; the list `gs_is_build_shape` of the guards selector): everything. Then `docs/adr/vectors/...`: the package `pigeon-crypto` (its tests read the frozen vectors at run time). Then a path that the guard-family table of the card tier sends to `self-tests` or `keylint` (today `docs/adr/0004-crate-graph.md`, which the guard tool's test `adr_graph` reads; the table is read, never copied): no document, so a group without a crate takes the no-crate gates of the `tools/` row (`reuse`, `flows`, `just card-always-on`, `guards-card`, which runs the self-tests for it). Anything else is a document: no crate. When every changed path is a document, the gates are `reuse`, `flows` (the registry, generated output, links, language, card ids, studio paths, the site) and `just card-doc-readers` (the rows R1 to R6 of "The tests that read a document"), beside `deny offline` and, when a `*.sh` changed, `just shellcheck`; no `guards-card`, no crate tier, no `ci-crate-review`, no node build, no host step |
| a `*.md` anywhere else (`crates/<x>/README.md` is the crate row; a guard or flows fixture under `tools/` is the `tools/` row; `e2e/README.md`) | no document: its own row, or everything |
| `tools/dev/...` | every workspace member and every extra stage below (the scripts of `tools/dev` are read by the wasm, secret-service, product and fuzz stages), `just clippy` |
| `*.sh`, `dev`, `justfile`, `tools/...`, `e2e/...` | `just shellcheck` |
| `fuzz/...`, `crates/platform/...` (all of the adapter crate: `keystore.rs` and its manifest too), every manifest and every other build shape (`Cargo.toml` anywhere, `build.rs`, `rust-toolchain*`, `clippy.toml`, `.cargo/...`: the features of `zbus` unify in the product workspace and the parity check needs them equal), and every path that selects everything (`Cargo.lock`, `tools/dev/...`, an unreadable or unnamed path) | `just fuzz-check full offline`: one trigger for the three targets, because `fuzz/` is one crate that all of them link (`gs_fuzz_for_path` in `tools/dev/guards-select.sh`; the `select` line shows `fuzz-check=0` or `fuzz-check=1`). A document, a crate other than `pigeon-platform` and `tools/` outside `tools/dev/` select no fuzz run |
| `crates/crypto/...`, the members of its dependency closure (`crates/platform/...`, `crates/proto/...`, `crates/win32/...`), `docs/adr/vectors/...`, every build shape outside `tools/` and `fuzz/` (a manifest of any member, `build.rs`, `.gitignore`, `rust-toolchain*`, `clippy.toml`, `.cargo/...`), and every path that selects everything (`Cargo.lock`, `justfile`, `.config/nextest.toml`, `tools/dev/...`, an unreadable or unnamed path) | the compile-fail run of the secret types in the stage `card-review`: the group run calls `ci-crate-review-crypto-ui`, which adds `package(pigeon-crypto) & binary(secret_types_ui)` (`card_crypto_ui` of the `justfile`) to `rdeps(<package>)`, so a manifest of a member outside that closure that switches on a feature of `pigeon-crypto` or `pigeon-platform` still compiles the cases (`gs_crypto_ui_for_path` in `tools/dev/guards-select.sh`; the `select` line shows `crypto-ui=0` or `crypto-ui=1` and the first path that set it, `%q`-quoted). The row only adds: `rdeps()` keeps selecting the binary for `pigeon-crypto` and the members it depends on, no stage subtracts it, and no argument or variable turns it off. Build shapes under `tools/` and `fuzz/` belong to workspaces of their own, which never build `pigeon-crypto` |
| the e2e host step (`gs_e2e_for_path` in `tools/dev/guards-select.sh`; below): `crates/<x>/...` and `apps/<x>/...` of a member in the closure of `pigeon-node`, `pigeon-cli` and `pigeon-sdk` (`cargo tree --locked --offline -p pigeon-node -p pigeon-cli -p pigeon-sdk -e normal,build,dev --target all`, read on each run by `gs_e2e_parse_tree`: a workspace line is one with a local path under `crates/` or `apps/`, a registry line or `vendor/yamux` is none), every build shape outside `tools/` and `fuzz/` (a manifest of `sdk-node` or `apps/client` too), `Cargo.lock`, `Dockerfile`, `.dockerignore`, `vendor/...`, `e2e/...` (the registry `e2e/flows.yaml` among them), every path that selects everything (`tools/dev/...`, `justfile`, `.config/...`, `.github/...`, an unreadable or unnamed path), an empty set, and every crate path when `cargo tree` fails or lists no `pigeon-node` or `pigeon-cli` (closure unknown) | the host step "The e2e host step" above: the run prints `e2e=1 (<first path>) closure-members=<n>` and ends `HOST-STEP-PENDING: e2e` with exit 1. Not selected (`e2e=0`): `tools/...` other than `tools/dev/`, `fuzz/...`, documents (`docs/...`, `internal/`, `design/`, `site/`, `planning/`, `LICENSES/`, a root `*.md`) and a source file of a workspace member outside the closure (`sdk-node`, `apps/client`). One union trigger serves every flow (they all drive `pigeon-node` and `pigeon-cli`; F09 adds the sdk example, F06 the sdk test); no row, argument or variable narrows the runner set |
| the paths of `gs_cross_ns_for_path` in `tools/dev/guards-select.sh` (`Cargo.lock`, `Cargo.toml`, `crates/*/Cargo.toml`, `apps/*/Cargo.toml`, `crates/platform/*/bus.rs`, `crates/platform/*/cross_namespace.rs`, the three runner scripts), `crates/platform/src/keystore/secret_service.rs`, `crates/platform/src/keystore/secret_service/...`, `tools/dev/secret-service/...` | the host step cross-ns: the run ends `HOST-STEP-PENDING` and exits non-zero until it has run. The recipe sources the signed list from `guards-select.sh`; it adds the folders on the right, never narrows it |
| `tools/dev/Dockerfile` | the row of `tools/dev/...`, and `DOCKERFILE-CARD`: the run exits non-zero until the producer ran the full `just ci` and `just ci-selftest` on a volume created empty for that run |
| any other path (`Cargo.lock`, `justfile`, `.config/`, a Dockerfile, `.github/`, ...) | every workspace member, `just clippy`, `just guards`, `just ci-selftest`, `just shellcheck`, `just fuzz-check full offline`, and the host steps cross-ns and e2e (every run that selects every member ends `HOST-STEP-PENDING` twice) |

A diff of documents and a crate runs the card tier of the crate and `ci-crate-review`, whose tests include R1 to R6 through `card_always_on`. The table
and this text agree by review (no checker reads this page).

`just deny offline` runs in every group run. When every member is selected the run adds `just clippy` (its nine rows: the windows and
darwin `pigeon-platform` rows (test code included) and the `pigeon-win32` row and the `pigeon-node` and `pigeon-cli` rows alone, in dev and release). The full `just ci`
is not a group-run stage (producer ruling on SL-REV-PS1204, 2026-11-13): the release or milestone gate keeps it, and so does a group whose
card changes `tools/dev/Dockerfile`, which runs it and `just ci-selftest` in the new image on a volume created empty for that run
(`.studio/producer.md`, "Tiers").

### Order, gates and the mutants

1. The tree hash at start (`tools/dev/tree-hash.py` over `/w`, the host tree), the advisory database (stamp at most 1 h old, newest commit at most 7 days old), the copy of the
   per-card input (a missing folder or `card.list` is refused) and the refusal of a hand mutant input (`hand.list`, `hand-daemon.list` or a
   `patches/` folder in the card folder: `gs_group_hand_inputs`, whose self-test plants each one). A refusal stops the run before the sweep. Then the selection of "What the diff
   selects", a `select` line in the ledger (red and halting when the tree is refused or `cargo tree` fails), and the generated mutant scopes of
   "Group-run mutants" (`just mutants-scopes`, one `scope: <package> test packages <package> pass default` line each in `summary.txt` (the one test package is the package itself), and a
   `pass daemon` line after the scope check for each scope of a `daemon` card that holds a daemon test; a failing `mutants-scopes` or a `daemon` card with no
   changed `.rs` file of a workspace crate is a red `select` too).
2. The sweep `just ci-crate-clean-only /target`. A red sweep stops every stage after it (a test after a failed clean is a stale green).
   Then the fast stage, the cheap checks of the card's packages, before any heavy stage; each step is a recipe that a
   later stage runs again, and no step is evidence (the approve cites the later stages): per generated scope `fast-diff-<package>`
   (`just mutants-diff`, exit 65 on an empty diff) and `fast-list-<package>` (`just mutants <package> default list`; it stops before the baseline and any build;
   a package that lists 0 mutants, because its changed `.rs` files hold only tests, `cfg(test)` code or deletions, gets no further stage and the summary says
   `scope: <package> lists 0 mutants`, unless its diff adds a line that names `mutants::skip` (spaces around `::` too): that is the red row `<package>:skip-attribute`, never a quiet drop,
   `ms_diff_skips`), the outputs of the package in `/target/mut` removed before and after the pair;
   then, when the diff selects packages, `fast-fmt` (`just card-fmt`, `cargo fmt --check`) and `fast-clippy` (`just card-clippy`: the
   `lint-oracle` first, then `--all-targets -D warnings` on the selected packages only; their dependents stay in the card tier); then
   `fast-guards-self-tests` (`just guards-self-tests`) when `just guards` runs in the run. **Stop rule:** the first red step ends the
   run: it prints `group-run: STOPPED at <step> after <n> s: no later stage starts` and every later stage, the fast steps after it
   included, is `SKIP` with the reason `the fast stage is red: <step>` and a `SKIPPED` ledger line (so `deny` and `shellcheck` are not
   started and `mutants: skipped (red)` is printed). The closing sweep, the tree hash at the end and the summary still run, and the
   summary ends `group-run: RED: <step> <the skipped stages>`. This is the only stop of a run after the sweep: the heavy gates keep going
   after a red one, so one run still shows every heavy red. A green fast stage changes nothing after it: the later stages keep their order,
   their logs and their gates. The first sweep comes first, so no fast step reads a build older than the sweep.
3. The gates: one build and one test pass, the other stages beside them. The **chain** is every stage that builds in `/target`, one
   after the other: the card tier `just ci-crate-group <packages>` (`fmt`, `clippy`, `members`, `doc`, and `product`, `wasm` when the closure selects them: the stages
   of `just ci-crate` without `test`, `guards`, `reuse`, `flows` and `secret-service`, which are stages of this run); `just clippy` when every member is selected;
   `just fuzz-check full offline`; the acceptance rows (`accept-<card>-<id>`); `node-prebuild`; `card-rows` (every row of the always-on union listed, which builds each
   test binary of the workspace once); and `card-review`, the one test pass of the run (the nextest run of `ci-crate-review <packages>`: the dependents' tests, the lever of
   SL-HOLD-PS1204). The **lanes** run beside the chain, each as its own stage with its own ledger line, because they read no build output of `/target` or write a
   target folder of their own: `deny` and `shellcheck` (when selected); `groups-check` (Python over every source file; the test pass waits for it); `reuse` and `flows`;
   `guards-card-selftest` (the selector's self-test, bash and git, only when the full `guards` do not run: `ci-selftest` runs it otherwise) and `ci-selftest` (when the diff changes `tools/`: bash self-tests that build no workspace crate; any cargo call of them lands in the guards folder, never the chain's, so it needs no sweep and waits for no guards); the **guards lane**, which
   sweeps and builds in `/target/guards-lane` (`CARGO_TARGET_DIR`; the guard tool's `cargo clean -p pigeon-guards` deletes by target name in `deps/`, and in a folder of its
   own it reaches no test binary of the chain): `sweep-guards-lane`, then `guards` when the diff changes `tools/`, else `guards-card` (the families the
   changed files can turn red; the key-type lint keeps its own folders `/target/keylint*`); and `secret-service`, which runs from the test binaries of the chain beside
   `card-review` (`tools/dev/secret-service/run.sh` runs `cargo nextest run --workspace --run-ignored only`: the same feature set as the review, so it builds nothing
   again). With no crate in the diff `reuse`, `flows`, `just card-always-on` stand in for the card tier, and for a diff of documents only `reuse`, `flows` and
   `just card-doc-readers`. No check is dropped: the review mode's own `clean` is the sweep before it (nothing between them edits the tree, and the tree hash at the
   end proves it) and its own `clippy` ran as `fast-clippy` and in the card tier on the same packages and every dependent. The test pass does not start when
   `groups-check`, `node-prebuild` or `card-rows` is red (`SKIP` lines, as the dependencies of `card-test` did). The run waits for every lane before the mutant decision; a lane that
   died before its ledger line or whose process failed is a red stage (`<stage>:process`), so no lane can go missing.
4. The scope check (`scope-check-<package>`), one `gate` stage per generated scope, after the last gate (`ci-crate-review`) and before the mutant decision: `cargo nextest list` of the
   test packages of the scope must list at least one test and no `cross_namespace` (the host-only test; a filter of
   G-M13-9 6d selected it and failed its baseline after 1 h 45 min). For a `daemon` card, a second listing with `--run-ignored only` and the daemon filter decides which scopes get a
   daemon pass: none listed means no daemon pass for that package (the default pass decides it); a scope that removes the prebuilt node lists without the node-driving tests (`tools/dev/mutants-node-tests.txt`); a listed one is checked by `scope-check-<package>-daemon` like the default one, and a
   card that says `daemon` with no daemon pass at all is the red gate `daemon-pass`. It runs after the review so that the list reuses the build the review left on the volume (about
   40 s per scope saved), and nothing between the review and the check writes `/target` or `/w`. It runs whenever the diff has a generated scope: with no crate
   selected, and after a red gate too. A red scope check is a red gate: it blocks every mutant stage (`mutants: skipped (red): a gate is red`, every `diff-`,
   `mutants-` and `tar-` stage `SKIPPED`), and a green one changes nothing. The cost that this order accepts: a scope that selects no test is found after the gates and no
   longer before them (it no longer halts them); no mutant runs on it, and the sweep before each scope stays.
5. The mutants, only when every gate is green and the free disk of `/target` holds `DEV_MIN_FREE_GB` plus 2 GB per scope (each generated
   scope counts); otherwise each mutant stage is `SKIP` (red) and the reason is printed. Generated scopes of the diff,
   each with a sweep before it (`sweep-<package>`, `sweep-<package>-daemon`; a red sweep skips what follows) and a proof that the
   environment of the stage holds no `RUSTC_WRAPPER` and the container only `lo`. Each pass of a package is the stage `pass-<package>` (`pass-<package>-daemon`): green when
   `cargo-mutants` finished (exit 0, 2 or 3), red for any other status (4 baseline failed, 28 test files kept, or a mutant build ended by a signal of rustc, its linker or cargo (run again), 65, 66, 67, a refusal). After each pass the recipe prints the
   `mutants listed:` count, the sha256 of the diff, the logs without a `Compiling` line, the caught logs with no `FAIL` line, the logs with
   a `TIMEOUT` line and the logs with a disk-full mark (the approve cites them, `mutation-controls.md`). When every pass of the package finished, the stage
   `mutants-<package>` is the verdict: `ms_join` over the `mutants.out` of each pass, red when a mutant has no kill in any pass (a MISSED row, a TIMEOUT row, a caught row with no
   `FAIL` line or with a `TIMEOUT` line, in every pass; a mutant that every pass found unviable is no row; a pass with fewer outcomes than `<package>.list` has lines, passes of other mutants or an unreadable folder is status 2, red), and `/target/mut/<package>/survivors.txt` lists the red rows; with a pass
   that did not finish there is no verdict and `mutants-<package>` is red. Then the stage `tar-<package>` tars `<package>` (both passes and `survivors.txt`), `<package>.list` and
   `<package>.diff` of `/target/mut` into `<run>/<package>.tar`; it is red when its exit code is not 0. Red means red: nothing in the recipe marks a row as killed by
   inspection, covered by a row of the same pass, or equivalent; the only join is a kill of the same mutant by the other pass, so a survivor is a missing test. The
   outputs of the package in `/target/mut` are removed before and after the passes of each scope. Every generated scope runs in full: no verdict is reused from an earlier run.
6. The closing sweep `just ci-crate-clean-only /target prebuilt` (its post-check proves no workspace output or mutant artifact is left;
   nothing builds `/w` after the mutants, so there is no second `ci-crate-review`), the tree hash at the end, and the summary.

Every stage runs as a fresh process under `env -i` with the names of the `ci` recipe's list (without the compiler-cache names);
no `TRYBUILD`, `GIT_*` (but the `safe.directory` pair that `./dev` sets), `JUST_*` or wrapper variable reaches a stage. A stage log
holding `No space left on device`, `os error 28` or `ENOSPC` makes the run red, also when the stage itself passed.

### Run directory and summary

`/runs/<cards>-<UTC time>/` is new for every run (`mkdir` without `-p`; a name that exists is refused) and nothing in it is ever
overwritten: `summary.txt` (the lines the recipe printed), `ledger.tsv` (kind, stage, exit code or `SKIPPED`, seconds), `logs/<stage>.log`,
`input/<card>/`, `snapshot-start.txt` and `snapshot-end.txt`, `changed.z`, the tars. The summary ends with one line per stage
(PASS, FAIL with the exit code, or SKIPPED), the seconds per stage and in total (the 45-minute target of a normal card is read there),
and `group-run: GREEN` or `group-run: RED: <stages>`. A red fast stage adds one line before the first skipped stage,
`group-run: STOPPED at <step> after <n> s: no later stage starts` (`n` is the time since the recipe started; it begins with neither `group-run: GREEN` nor
`group-run: RED`, and the verdict stays that of the ledger: the first non-zero `gate fast-<step>` line is the cause). It is also red when the tree hash at the end differs from the start. Exit 0 only on GREEN
(not while `HOST-STEP-PENDING` (cross-ns or e2e) or `DOCKERFILE-CARD` stands). The run directory is made read-only (`chmod -R a-w`, an EXIT trap set right after the `mkdir`) on every exit, a refusal after the directory exists included; a
process of the same uid that runs `chmod` on purpose can still rewrite it (a deliberate writer: the residual of the M5 list).

How a run is marked (`gs_group_run_name`, `GS_GREEN_LINE`, `gs_group_verdict`, `gs_group_run_is_evidence` of `tools/dev/guards-select.sh`):
the run folder is `<cards>-<UTC time>`; the verdict is green only with no red stage and no pending host step. A summary without the
`group-run: GREEN` line and a folder that is still writable are no evidence: `gs_group_run_is_evidence <run folder>` answers status 0 only for
a finished run, read-only, with the `group-run: GREEN` line. A run folder cited at an approve must pass it (`./dev bash -c 'source
tools/dev/guards-select.sh; gs_group_run_is_evidence /runs/<folder>'`, with the run folder mounted at `/runs`). A manual run of one scope
outside the recipe (below, "Reruns and the cold path") is not evidence either.

Negative control (`tools/dev/guards-select-selftest.sh`, in `just ci-selftest`): `ev1` (a run is evidence only when finished, read-only and
green, whatever its summary says), `ev2` (the run name), `gr1` (every refusal before the first stage), each with the planted bugs that must turn it red.

### Where the time goes

The profile of a group run on one tree: a diff of 10 files in `crates/cli` and `crates/sdk` (two generated mutant scopes, `pigeon-cli` and
`pigeon-sdk` selected), on a warm group volume, `MUTANTS_JOBS=1`, with the stage logs stamped from the host. The evidence logs and the run
directories of every number below are named on the card that introduced the lanes.

Before (the stages one after the other; seconds). The first column is an instrumented run at a host load average of 22 to 25 (every number is
about 1.3 times a quiet run), the second the runner run of 2026-11-23 that the card measured against (stage seconds only):

| Stage | Sub-step | Loaded run | Runner run |
| --- | --- | ---: | ---: |
| fast | sweep, `fast-fmt`, `fast-clippy` (`lint-oracle` 3, clippy 16) | 21 | 21 |
| card tier | fmt 0, clippy 3, members 9, doc 1 | 14 | 14 |
| card tier `guards` | the selector's self-test (bash, no cargo) | 195 | 184 |
| | the guard tool's own self-tests (fmt, clippy, build 7, nextest: 782 tests, one of 60 s) | 83 | 70 |
| | guard scan and `loc.py` | 22 | 17 |
| | key-type lint: driver build and planted crates 83, four workspace passes under the driver 133, four product rows 66, release clippy and stable canary 86, doctests 12 | 380 | 235 |
| | `guards` total | 680 | 506 |
| card tier | `reuse` 4, `flows` 8 | 12 | 11 |
| card tier `product` | self-tests 12, notices 21, build `-p node -p cli` 32, artifact scan 11, 14 member checks 26 | 103 | 63 |
| card tier `secret-service` | bans 10, test build `-p` x4 55, nextest of 83 tests (one thread, a keyring daemon each) 93 | 158 | 153 |
| | card tier total | 969 | 750 |
| `card-review` | clean 5, `nextest-groups-check.py` (Python over 2378 files) 58, node build 11, test build `--workspace` 69, nine row listings 5 | 148 | 97 |
| | nextest run: 3292 tests on 8 threads (the sum of test seconds is 1707, the longest test 93 s) | 381 | 303 |
| | clippy after the clean (a third run of the `fast-clippy` command; not run in the new order) | 29 | 28 |
| | `card-review` total | 559 | 431 |
| gates | scope check of two scopes (`nextest list` recompiled 14 units) | 27 | 20 |
| mutants | two scopes (sweep and `cargo-mutants`) | 296 | 217 |
| | whole run | 1920 | 1449 |

Targets that one run compiled more than once, counted from the `Compiling`, `Checking` and `Documenting` lines of the stage logs: 39 of
199 units appeared in two or more sub-steps, every workspace crate 16 to 19 times (`pigeon-net` 19) and the `libp2p` family 12 to 16 times. The builds were
(1) `fast-clippy`, (2) the card tier's `members` and `product` member checks, (3) the four workspace passes and four product rows of the key-type lint under its
own driver, (4) its release clippy and canary, (5) the product build, (6) the Secret Service test build with `-p` for four packages, (7) the node build, (8) the review's
test build for the workspace, (9) the clippy of the review after its clean, (10) the scope check's listing after the review. The test targets were built
twice (6 and 8: the same crates under two feature sets, `-p` for four packages against `--workspace`).

After (this order; seconds, the same tree, every stage green):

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

The same tree under the old order, back to back with that run: 1240 s (`card-tier` 607, `card-review` 412, scope check 19, mutants 184). The
host load average was 4 to 16 during the old run and 4 to 8 during the new one. Targets compiled more than once in the new run: 28 of 197 units, all of
them checks (`members`, `product`, `fast-clippy`), the key-type lint under its own driver, or a build of another profile; every test target is built once, by `card-rows`, and
`card-review` and `secret-service` run from that build.

Measured on that tree, every run green in every stage (the e2e host step is pending in each, as for any diff that selects it):

| Run | Order | Host load average (start to end) | Seconds |
| --- | --- | --- | ---: |
| runner run of 2026-11-23 | old | not recorded | 1449 |
| instrumented | old | 22 to 25 | 1920 |
| quiet | old | 4 to 16 | 1240 |
| quiet | new | 8 to 4 | 594 |
| loaded | new | 19 to 21 | 827 |
| loaded, 3 cards (the diff above, a comment in `crates/store`, a comment in `crates/net`: four packages and their dependents tested) | new | 23 to 20 | 918 |
| loaded, the diff above and a comment in `tools/dev` (every member selected, the full `guards`, `shellcheck`, `fuzz-check`, `clippy`, `ci-selftest` after `guards` in one lane) | new | 26 to 23 | 1504 |
| loaded, the diff above and a comment in `tools/flows` (`guards`, `ci-selftest` as lanes of their own, no mutant scope) | new | 17 to 13 | 788 |

The new order takes 41 to 48 percent of the old time on this tree (594 against 1240 and 1449, 827 against 1920 at the same high load), and
three cards in one run cost 1.11 times one card at the same load, but the two extra cards were comment-only changes with no mutant scope: the mutant stages are not a shared cost, so a batch of cards with scopes costs the sum of their scopes on top of the shared stages. The test threads of `pigeon-cli` at 16 (a probe of the thread table, not adopted) took
345 s for `card-review` under a load average of 16 to 27, against 300 s at 8 threads under 19 to 25: no win was shown, so `pigeon-cli` stays at 8.

## Group-run mutants

A group run proves the tests of a security-scope card with mutants: a changed copy of the code must make a named test fail.
One entry point exists, and no other is evidence: generated rows (operators such as a replaced return value, a swapped comparison,
a deleted `!`) run by cargo-mutants 27.1.0, through the recipes `just mutants-scopes`, `just mutants-diff` and `just mutants` (the scope is
computed from the diff, never chosen). In a group run `just group-run` calls them for every package of the diff ("Group run: `just
group-run`" above); the call lines of this section are for a security-lead repeat run, a probe and a control outside a group run. They run
through `./dev` on the group's own target volume, from the root of the group worktree, with the compiler cache off and the network off.
Logic that cargo-mutants has no operator for is covered by a targeted test, named in the review (`mutation-controls.md`, "Logic that
cargo-mutants cannot mutate"); a hand mutant input in a card folder is refused at the preflight.

The recipes never write the host tree: cargo-mutants runs in copy mode (`--in-place` is forbidden). The host tree is therefore never "in
flight", and a killed run leaves nothing to revert. A `cargo mutants` started by hand, with other flags, is not evidence. The producer proves
the host tree stayed intact with the tree hash: `python3 -I tools/dev/tree-hash.py <worktree> <snapshot file>` at the start
and at the end of the group run prints the full sha256 of `HEAD`, the diff against `HEAD` and every untracked file; the two
values must be equal, and the same call after a `docker kill` in the middle of a pass must also print the start value.

### Generated rows: `just mutants-scopes`, `just mutants-diff` and `just mutants`

The scope is computed, never chosen (user decision 2026-11-22, `internal/audits/2026-11-22-cut-cards.md`, C3). The group run lists the packages that own a changed
`.rs` file of the diff against `branch.<branch>.pigeonBase`, and tests every mutant of every one of them with the tests of the mutated package only (user decision 2026-11-28). A row that
only a dependent's test kills is MISSED: the fix is a test in the package, never an `exclude_re` entry (its reason, "no test can tell this mutant apart", would be false). A card cannot
shrink it: it has no path list, package list or filter, and `tools/dev/mutants.toml` is the one place of exclusions.

```sh
DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-psNNN ./dev just mutants-scopes
DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-psNNN ./dev just mutants-diff pigeon-crypto
DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-psNNN ./dev just mutants pigeon-crypto default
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
- The base is never an argument. The recipe reads `branch.<branch>.pigeonBase` (written once at the cut by
  `tools/studio/worktree.sh create`) and refuses a value that is absent, is not 40 or 64 lowercase hex digits or is not an
  ancestor of `HEAD` (`ms_base`). A base that only the caller supplies would let a later ancestor shrink the diff without a word.
- The diff is `git diff <base> -- :(top,glob)<dir>/**/*.rs` with the pinned flags `--no-color --no-ext-diff --no-textconv --no-renames --text
  --src-prefix=a/ --dst-prefix=b/ --no-relative --diff-algorithm=myers --no-indent-heuristic -U3 --ignore-submodules=none`
  (the hunk boundaries decide which lines are in the diff), plus, for every untracked `.rs` file of the package listed with
  `git ls-files --others --exclude-per-directory=.gitignore`, `git diff --no-index -- /dev/null <file>` with the same
  flags (exit 1 is a diff; any other non-zero exit fails the recipe).
- An empty diff is exit 65 `NO-MUTANTS`, never a pass. 65 is no cargo-mutants outcome code.

`mutants <package> <mode> [list]` runs cargo-mutants on that diff. `mode` is the pass, `default` or `daemon` (below); the third argument, empty or exactly `list`, lists the
mutants of the scope into `/target/mut/<package>.list`, prints their count and the sha256 of that file and stops: no baseline, no build, and no test-set environment (the
list reads no test set, so a daemon list needs no `MUTANTS_RUN_IGNORED`); the `fast-list-<package>` stage of
the group run uses it, and a count of 0 is a plain line there (the group run gives that package no mutant stage):

```sh
TMPDIR=/tmp-tests CARGO_INCREMENTAL=0 [env -u CARGO_TARGET_DIR, only when MUTANTS_JOBS is 2 to 6 and /tmp-tests is absent] \
  /opt/cargo-mutants/bin/cargo-mutants mutants \
  --config tools/dev/mutants.toml --in-diff /target/mut/<package>.diff --package <package> \
  --test-tool nextest -j "${MUTANTS_JOBS:-1}" --copy-target=false --copy-vcs=false --output /target/mut/<package>/<mode> \
  -- --tool-config-file pigeon-mutants:/target/mut/<package>/<mode>/priority.toml --no-tests=fail --fail-fast
                                        # daemon mode: -- -E <daemon filter> --tool-config-file ... --no-tests=fail --fail-fast --run-ignored only
```

- No nextest filter in the default mode: every non-ignored test of the mutated package may kill. The recipe passes one `--package` and no `--test-package`: the cargo-mutants
  default test set is the mutated package. `--in-diff` keeps every mutant inside the diff.
- The exclusions are the file `tools/dev/mutants.toml`, which the recipe passes with `--config tools/dev/mutants.toml` (the clippy-cfg guard refuses every entry of a `.cargo` folder, so the file does not live there; the recipe never passes `--no-config`; it passes no `--exclude`,
  `--exclude-re`, `--file`, `--re` or `--timeout` either). The grammar is closed and checked by `ms_config_check` before any stage (the preflight of `group-run`, and
  both `mutants` calls): the one key `exclude_re`, one single-quoted regex per line, and above each entry the comment `# reason: <why> (card PS-<number>)`; any other key
  (`examine_*`, `exclude_globs`, `skip_calls`, a timeout key), an entry without that comment, a tab, a carriage return or a blank line inside the array is refused. The file is
  under `tools/`, a gate path (`.forgejo/gate-paths.txt`): a change of it needs the approve of a technical-director or security-lead. Today it holds no entry: `exclude_re = []`.
- One baseline, the one of cargo-mutants (`baseline.log` of the pass). It builds and runs the mutated package, unmutated, in its copy of the tree (no `.git`, no target), with the
  arguments after the `--` that every mutant run gets (the node-set filter, the priority file, `--no-tests=fail`, and in daemon mode the daemon filter and `--run-ignored only`).
  A test that fails only in the copy (an input that `/w` has and the copy lacks), a copy that does not build and no selected test end cargo-mutants with exit 4 before any
  mutant runs: never a mutant, never a green scope. The recipe has no baseline of its own. cargo-mutants takes the test timeout of a mutant from that baseline: 5 times its test
  seconds, at least 20 s (it prints `Auto-set test timeout to <n>s`). The recipe passes no timeout flag: the baseline and every mutant run are the same test set, the bound cargo-mutants was
  designed for. A row over the timeout is still TIMEOUT, never a kill, and is red: it is never answered with a `--timeout` flag or a literal number, and `--baseline=skip` is never passed.
- Test temp files on the tmpfs. `./dev` mounts a tmpfs at `/tmp-tests` (6 GiB). When it exists the recipe first refuses (exit 2, no cargo-mutants call) unless `/tmp-tests` is a tmpfs mount point, not a symlink, owned by root with mode 1777 (`ms_tmp_mount_check`: a folder of the recipe user in it would be an ancestor that the data-directory test of `pigeon-platform` refuses in any mode), then empties its contents (`find /tmp-tests -mindepth 1 -delete`; a failing empty is exit 2),
  exports `TMPDIR=/tmp-tests`, and so the test processes of cargo-mutants' baseline and of every mutant run write their files there, not on the container disk (fsync on the disk was most of the
  test time of a pass: the same 2281 `pigeon-sdk` lib tests took 382.6 test-s on the tmpfs in the card tier and 3451.8 on the disk in one group run). The copy of cargo-mutants lives there
  too (it is made in `TMPDIR`; about 55 MB of source, `/target` is not copied), so a second job is refused (exit 2): each job of more would build its own target under `TMPDIR`. The recipe
  prints the free bytes of `/tmp-tests` and the bytes of the regular files of that directory before and after cargo-mutants (file bytes, not `du -sb`: tmpfs counts 20 bytes per directory entry,
  and tests keep empty lock files by design, `pigeon-cli-argon2-slot-<n>.lock`). More file bytes after than before, with a cargo-mutants status of 0, is exit 28 `DISK-FULL-RISK`: tests keep
  files, and a full tmpfs reads as a kill when the error is not printed; run again after a cleanup, never a kill. With a non-zero cargo-mutants status that status stays and the growth is
  printed. On exit 28 the kept regular files are listed (size and path, at most 20 lines). A test mount that cannot be emptied is exit 2, never a run on the container disk. The exit trap empties the contents again; `/tmp-tests` itself stays.
- Order of the tests of a mutant pass. The tests of the modules of the mutated files run first, then the rest of the mutated package; the tests that drive the node (the set of `tools/dev/mutants-node-tests.txt`) run after every other test.
  `ms_mutated_modules <diff> <package dir>` reads the changed `.rs` files of `/target/mut/<package>.diff` under `<package dir>/src/` and prints
  `test(/^a::b::/)` for `a/b.rs` and `a/b/mod.rs` (no term for `lib.rs` and `main.rs`). `ms_node_priority <set file> <package> [<modules>]` writes
  `/target/mut/<package>/<mode>/priority.toml` (the output folder of the pass, so the tar of the pass holds it), overrides of the default profile in this order (nextest applies, per setting, the first override
  that matches): the node set with `priority = -100`; `package(=<package>) & (<modules>)` with `priority = 100`, only when there are modules;
  `package(=<package>)` with `priority = 50` (nextest 0.9.149: a higher priority starts first, so a node-driving test of the mutated package or
  module stays last). The recipe passes the file to nextest as `--tool-config-file pigeon-mutants:<file>` after the `--`, so the baseline of cargo-mutants and every mutant run order the tests alike
  (lower than `.config/nextest.toml`, so the groups and the time bounds of that file still apply). With this order the killer of a mutant of the `pigeon-store` probe started among the first 17 of 831 tests in every one of 19 caught rows. The tests are only ordered, never excluded (the exclusion of a removed node is the other use
  of the set, above). Under `--fail-fast` (nextest waits for the tests already running, so a `FAIL` that runs beside a `SIGABRT` is logged) a `FAIL`
  of a test of the mutated module ends the mutant before a test that aborts in-process (a `SIGABRT` line is no kill) or hangs (a `TIMEOUT` line)
  starts.
  Every argument is checked and enters the script once, through `quote()`.
- Jobs: `MUTANTS_JOBS` is the `-j` of cargo-mutants, an integer from 1 to 6; empty or unset means 1, anything else is refused
  (exit 2, "MUTANTS_JOBS is empty or an integer from 1 to 6"). The fixed call line sets 1 (user decision 2026-11-15; it replaces the 6 of 2026-11-14). The test timeout
  of cargo-mutants comes from the baseline, so a loaded machine can turn a kill into a TIMEOUT: a TIMEOUT at `-j 6` is no kill until
  a second run of that scope at `-j 1` confirms it (see "TIMEOUT" below). `just group-run`
  keeps `MUTANTS_JOBS` in the stage environment and the fixed call line passes it with `-e MUTANTS_JOBS` ("Group run"). A value above 1 is refused (exit 2) while `/tmp-tests`
  exists, which is every `./dev` container (the tmpfs rule above).
- Shared target and jobs (cargo-mutants 27.1.0, measured; probe `pigeon-net` `directory/` files, 52 mutants, 2 builds
  of the same tree). With `--copy-target=false` and `CARGO_TARGET_DIR=/target`, every job builds its own copy of the tree into the
  same `/target`. cargo hashes a workspace member by its path inside the workspace, so the copies produce the same artifact names:
  the jobs overwrite each other's test binaries and the verdicts are wrong, with no error and no lock message. At `-j 6` on the
  shared `/target` the run took 23 s and reported 48 caught, 2 missed, 2 unviable, against 40 caught, 3 missed, 9 unviable at `-j
  1`: seven `Ok(Default::default())` mutants that do not compile (`DirectoryRequest` has no `Default`) were "caught" or "missed"
  by the binary of another job. So the recipe runs one job on the shared `/target` (the warm volume), and with 2 to 6 jobs it
  starts cargo-mutants without `CARGO_TARGET_DIR` (`env -u CARGO_TARGET_DIR`), so each copy builds into its own `target` folder in
  the container `/tmp` (the `--copy-target=false` flag stays: there is no `/w/target` to copy). The baseline, the `--list` and
  the sweeps still use `/target`; nothing of a mutant build is left in `/target`, and the copies die with cargo-mutants.
  Cost of that setup: each job builds the dependency graph once, cold (about 55 s for `pigeon-net` with 6 jobs at once; more
  for crates with more dependencies), and holds one `target` of its own in `/tmp` (up to 6 at once). Size of one such target, measured
  with a cold `cargo nextest run --no-run` on an empty volume: 0.6 GB for `pigeon-net`, 1.6 GB for `pigeon-node` (the largest dependency
  set of a scope); `group-run` adds 2 GB per job when jobs > 1 to the disk floor of the mutants (the scopes run one after the other,
  so the copies of one scope only). Measured, same tree, same counts at every job count (the sets of caught,
  missed and unviable mutants are identical, 0 timeouts), on a machine that other agents loaded (load average 30 to 47 during the
  `-j 6` runs):

  | Scope (mutants) | `-j 1`, shared `/target` | `-j 6`, shared `/target` | `-j 6`, own target per job |
  | --- | --- | --- | --- |
  | `request.rs`, `caps.rs` (52) | 104 s recipe, 82 s mutants: 40 caught, 3 missed, 0 timeout, 9 unviable | 46 s: 48/2/0/2, wrong | 277 s: 40/3/0/9 |
  | plus `codec.rs`, `response.rs` (82) | 132 s: 51 caught, 10 missed, 0 timeout, 21 unviable | not run | 292 s: 51/10/0/21 |

  Reason for the default of 1: on the two scopes above (52 and 82 mutants) `-j 6` with an own target per job was slower than `-j 1`
  (277 s against 104 s, and 292 s against 132 s). So `-j 6` pays only when the scope is long: a mutant here costs 1 to 2 s, the cold build per job costs a minute or more, and the
  break-even is a scope of about 5 minutes at `-j 1` (estimated, not measured). A scope of a few dozen cheap mutants runs faster at 1.
  The rule for 6: only for a crate on which a measured `-j 1` against `-j 6` probe showed identical sets of caught, missed, timeout
  and unviable mutants; every other crate stays at 1. One probe on `pigeon-net` proves nothing for the others: parallel jobs share the
  container, so a test that depends on its neighbours (the `argon2-heavy` `max-threads` and the `RamPolicy` memory budget, timing
  bounds, memory-budget waits, the hang guard) can change its verdict when six mutants run at once.
- Daemon passes: `mutants <package> daemon` (it needs `MUTANTS_RUN_IGNORED=only`, except for `list`) always runs one job. The daemon tests assume one test at a time per container
  (`session.sh` `ss_kill_keyrings` kills every `gnome-keyring-d*`, and `/tmp/pigeon-foreign-uid/bytes` is one global counter), so
  parallel jobs would give false kills. `just group-run` puts `MUTANTS_JOBS=1` in the daemon settings (it wins over the kept
  name) and `just mutants` refuses `MUTANTS_JOBS` above 1 in the daemon mode, exit 2.
  Any new TIMEOUT at `-j 6` that `-j 1` does not show is not a kill and not accepted: run that scope again with `MUTANTS_JOBS=1`
  and give the security-lead both results.
- Copy mode, `--copy-target=false` (the target is `/target` on the group volume at one job, not a copy) and `--copy-vcs=false` (the copy takes no `.git`, so no test in the copy can
  write into the real repository, and a test that needs `.git` fails the baseline of cargo-mutants). `--gitignore` stays at its default: cargo-mutants 27.1.0 refuses it together with
  `--copy-target` (exit 1), so the pair fails closed. The recipe passes no timeout flag and never passes `--in-place`, `--timeout`, `-t`, `--timeout-multiplier`, `--minimum-test-timeout`,
  `--build-timeout`, `--build-timeout-multiplier`, `--test-package`, `--test-workspace`, `--exclude`, `--exclude-re`, `--file`, `--re`, `--skip-calls`, `--no-config`, `--config-file`
  or `--baseline=skip`.
- Fail-fast (user decision 2026-11-19). A generated row passes `--fail-fast` after the `--`: nextest stops the run of a mutant at the
  first failing test, so a caught mutant no longer runs its whole test set. There is no `named` scope any more: the log of a row holds its first killer, and the test that
  kills a mutant is not part of the evidence (the row is caught or it is red). Every mutant run and the baseline of cargo-mutants get `--no-tests=fail --fail-fast`. The recipe prints `mutants: fail-fast: on`, and the evidence file of the scope `fail-fast: on`. The kill rule
  below is unchanged; what changes is how many `FAIL` lines a log holds: one or more under fail-fast, never zero for a real kill. A mutant that makes a test hang or abort
  while another test fails has two outcomes. Under `--no-fail-fast` every test runs, the hang is logged as `TIMEOUT`, and the row is no kill. Under `--fail-fast`
  a test that has not started when the first `FAIL` is logged never runs, so the log can hold the `FAIL` line only and the row counts
  as a kill: it is a real assertion that failed on a green baseline, so the kill is real, but the hang is no longer seen. A log with a
  `SIGABRT` line first and no `FAIL` line is listed under "no FAIL" and is no kill, and it is red (the join, `mutants-<package>`).
- The recipe refuses a non-empty `RUSTC_WRAPPER` or `CARGO_BUILD_RUSTC_WRAPPER` (run with `DEV_SCCACHE=0`) and any set `CARGO_MUTANTS_*` variable (exit 2: cargo-mutants reads its
  flags from them, and the recipe passes every flag itself). Before cargo-mutants runs it counts the
  mutants of the scope, with the same flags and `--list`, and keeps that list in `/target/mut/<package>.list`; a count of 0
  is exit 65 `NO-MUTANTS` (the group run does not start a package that lists 0 mutants). cargo-mutants never builds the
  prebuilt node. The prebuilt-node step (the one implementation is `tools/dev/prebuilt-node.sh`, sourced by the recipe, with its
  docker-free self-test `tools/dev/prebuilt-node-selftest.sh` run by `ci-selftest`) comes after the sweep and before cargo-mutants. It removes
  `/target/prebuilt` (`rm -rfv`) and then decides, from `cargo tree --locked --offline -p pigeon-node -e normal,build --all-features
  --target all --prefix none --format '{p}'` read from the swept tree (today the local part of the closure is `pigeon-crypto`, `pigeon-net`,
  `pigeon-node`, `pigeon-platform`, `pigeon-proto`, `pigeon-win32` and `vendor/yamux`):
  the scope KEEPS a node only when all three hold, else it has none. (a) The mutated package, never a test package, is not a package of the closure
  (exact name, so a `pigeon-cli`, `pigeon-sdk`, `pigeon-core` or `pigeon-store` scope passes). (b) No file of the scope diff (`+++ b/<path>`)
  is in the dependency information cargo wrote for the node just built (`/target/debug/pigeon-node.d`): a `#[path]` or `include!` in a closure
  crate can put a file of another crate into the node, and the package list does not show it. (c) `MUTANTS_JOBS` is empty or 1: at 2 to 6 the
  recipe runs cargo-mutants without `CARGO_TARGET_DIR`, the test helpers that find the node panic, and every mutant would fail and count as a
  false kill. The log prints, per scope, `mutants: node closure: <packages>`, `mutants: scope pkgs <package>: <none | X> inside; diff files in the
  node dep-info: <none | files | not read>; jobs <n>` and `prebuilt node: KEEP` or `prebuilt node: REMOVE (<reason>)`. A scope that keeps the
  node builds it there with `just node-prebuild` from the swept tree (never a node already on the volume: a killed pass or an earlier run
  could have left a mutant one) and prints `prebuilt node kept: sha256 <hash>`; the hash lives in the recipe, never in a file. It is checked before
  and again after cargo-mutants (`prebuilt node unchanged after ...: sha256 <hash>`), on a regular file with one link in a real
  directory. A changed, missing, linked or replaced node prints `PREBUILT-CHANGED <before> <after>` and exits 67, above any cargo-mutants
  status, so no evidence is written and the stage is red. cargo-mutants writes only its output folder and its copy under `TMPDIR` (`/tmp-tests` inside `./dev`), and cargo
  writes only its own layout in the target directory, so the hash is the proof and not this argument. A cargo tree that fails or lists no
  `pigeon-node`, an empty or missing dep-info, or a node that does not build is exit 66 before cargo-mutants (a refusal: never 0, 2, 3 or 4,
  which the group run reads as evidence). A scope that removes the node (its package inside the closure, or more than one job) leaves the node-driving tests out: the baseline of cargo-mutants and every mutant run of that scope use `-E 'not (<set>)'` (with the daemon filter in front for a daemon pass), the set being the one expression of `tools/dev/mutants-node-tests.txt` (read by `ms_node_filter`; a gate file, defined once), and the scope check of the group run lists the same tests. The recipe prints `mutants: node removed: <n> node-driving tests of <package> are left out`. Why a set and not the unmutated node: against an unmutated node, a killer of a mutated test-side library (an encode step, a domain or KDF label) fails on the version skew and would count as a false kill. Both errors fail closed: a node-driving test missing from the set fails the baseline of cargo-mutants (exit 4, a red stage; the nextest output shows `no pigeon-node at /target/prebuilt/pigeon-node`, a red stage) and an extra test only removes killers (a missed row, red). A mutant whose only killer is a node-driving test survives that scope and needs a test of the
  mutated code that does not drive the node (`mutation-controls.md`, "Scope"). A scope that keeps the node runs every test, and a generated scope outside the closure runs its node-driving killers in the generated row, and a
  survivor there is a missing test. The set was found by running the workspace tests with no prebuilt node (412 tests fail with `PIGEON_NODE_BIN is not set`) plus the 2 daemon tests that drive the node; a new node-driving test is added to the file in the card that adds it.
- The exit code of cargo-mutants passes through: 0 every mutant caught, 2 a mutant missed, 3 a timeout, 4 the baseline of cargo-mutants
  failed (a red stage); 65 no mutants; 66 the prebuilt-node decision could not be made; 67 the kept node changed; 28 test files stay in `/tmp-tests` after a green cargo-mutants, or a mutant build was ended by a signal (rustc, its linker or cargo killed: cargo-mutants lists it Unviable, `ms_signal_deaths` finds it; run again) (all red stages). The verdicts are the files of `/target/mut/<package>/mutants.out`: `caught.txt`, `missed.txt`, `timeout.txt`,
  `unviable.txt`, `outcomes.json` and `log/*`. An unviable mutant is never a kill. The producer copies them out with
  `./dev tar -C /target/mut -cf - <package> <package>.list > <scratch>/<package>-mutants.tar` (the mutant list goes with them; the verdicts of a pass are under `<package>/<mode>/mutants.out`), and they go with the group volume at Done. Every
  KILLED or SURVIVED log must hold a `Compiling` line: `grep -L Compiling mutants.out/log/*` prints nothing for them.
- A row whose log holds `No space left on device`, `os error 28` or `ENOSPC` is ERROR: it runs again after a cleanup and is
  never a kill or an unviable mutant, because a full disk makes a test fail and a build break for a reason that is not the
  mutant. `grep -lE 'No space left on device|os error 28|ENOSPC' mutants.out/log/*` prints nothing,
  and the approve cites it next to the `Compiling` and `FAIL` greps. `./dev` checks the free disk only before the container
  starts, so this grep is the check for a disk that fills during the run.
- A caught row counts as a kill only when its log file holds at least one `FAIL` line and no `TIMEOUT` line (the same rule as
  `tools/dev/mutants-evidence.py`). cargo-mutants counts any non-zero test exit as caught, and its test timeout (5 times its
  own baseline, at least 20 s) can be later than the 120 s that the `slow-timeout` of `.config/nextest.toml` ends a hang with (exit
  100, no `FAIL` line), and an out-of-memory kill or a signal death also exits 100 without a `FAIL` line. Such a row is TIMEOUT
  or ERROR, never a kill. The approve cites, next to the `Compiling` grep, a grep that lists every file of `caught.txt` whose
  log has no `FAIL` line, and one that lists every log with a `TIMEOUT` line; both print nothing for a kill. In a group run the
  evidence file of the scope holds these lists, the `Compiling` list and the disk-full marks, printed by
  `python3 -I tools/dev/mutants-evidence.py <mutants.out>`: it is the one implementation of this rule; its exit status is 0 clean, 28 a disk-full mark (the group run records
  `<package>:disk-full`) and 1 or any other non-zero value when it cannot read a file (a red `<package>:evidence` row, never a
  silent pass). Its self-test, `tools/dev/mutants-evidence-selftest.sh`, runs in `just ci-selftest` with a planted bug for each
  check and each exit status; a later caller imports the module.
- The output folder is one per package and pass (`/target/mut/<package>/<mode>`): `mutants` for a second run of the same package and pass renames `mutants.out` to `mutants.out.old`
  and a third deletes it. Copy `mutants.out` out after each run, before the next call for the same package and pass. `mutants` prints the
  sha256 of the diff it reads, which ties its log to the line of `mutants-diff` (a second call of `mutants` without `mutants-diff` reads
  the old diff).

**Daemon killers** (the Secret Service rows: ignored tests, one test thread, the session of
`tools/dev/secret-service/session.sh` as the cargo target runner). Three settings (and `MUTANTS_JOBS=1`, which `just group-run` adds and `just mutants` demands: more than one job with `MUTANTS_RUN_IGNORED=only` is refused), all in the container environment of one call:

- `MUTANTS_RUN_IGNORED=only`: the one opt-in of this tooling. It must be empty or exactly `only`, else `just mutants`
  refuses (exit 2); it appends `--run-ignored only` after the `--`. nextest has no environment variable for this flag.
- `NEXTEST_TEST_THREADS=1`, a documented nextest variable.
- `CARGO_TARGET_<TRIPLE>_RUNNER=/w/tools/dev/secret-service/session.sh`, the documented cargo variable that
  `tools/dev/secret-service/run.sh` also sets.

Use the wasm image (`DEV_WASM=1`, which carries the daemons) and set them with `./dev sh -c`:

```sh
DEV_WASM=1 DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' DEV_VOL_TARGET=pigeon-target-psNNN DEV_SCRATCH=<dir> ./dev sh -c \
  'export MUTANTS_RUN_IGNORED=only NEXTEST_TEST_THREADS=1 "CARGO_TARGET_$(rustc -vV | sed -n "s/^host: //p" | tr a-z- A-Z_)_RUNNER=/w/tools/dev/secret-service/session.sh"
   exec just mutants pigeon-platform daemon'
```

This runs one generated daemon pass.

### Reruns and the cold path

These jobs belong to the same recipes (`just mutants-diff`, `just mutants`), on a throwaway volume `pigeon-<card>-mut-<n>` and never on the card volume:

- A security-lead repeat of one mutant outside a group run: `just mutants-diff <package>` and `just mutants <package> default` (copy mode,
  never `--in-place`), with `DEV_VOL_TARGET` a clone of the
  card volume (`docker-resources.md`) or an empty volume, removed afterwards.
  It is never approve evidence for the card.
- The cold path when the disk has no room to clone a warm volume: the same two recipes on an empty throwaway volume with `DEV_SCCACHE=0`,
  `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` (a one-crate cold build fits in about 11 GB free).
- The producer hook refuses a heavy run while 5 heavy runs are open (heavy cap of 5; the spawn cap is 8 agents, the code-reviewer is exempt), which counts every `./dev` call, so no run slot is
  kept. A decision that only matters on a case-folding file system has no writable folding path in the container (`/tmp` is overlayfs on the btrfs disk,
  `/scratch` is read-only, `/w` is the host tree): it is proven by a permanent negative fixture that runs on `/w`, never by a
  mutant row.

### Stage order and the group volume

The group run order is the one of "Group run: `just group-run`", "Order, gates and the mutants": tree hash at the start; the
sweep; the fast stage (the mutant inputs per package, `card-fmt`, `card-clippy`, `guards-self-tests`; a red step stops the run, "Order, gates and the mutants" item 2); the gates (the chain: card tier, extras, acceptance rows, node build, `card-rows`, `card-review`; the lanes beside it: `deny`, `shellcheck`, `groups-check`, `reuse`, `flows`, `guards`, `secret-service`); the scope check of each generated scope (it reuses the
build that `card-review` left, and writes nothing on `/target`); only after a green gate and with the
disk floor, the generated scopes with a sweep before each; the closing sweep `ci-crate-clean-only /target prebuilt`;
tree hash at the end. A mutant after a red gate is never run, and no `ci-crate-review` runs after the mutants: the one test pass is the
`card-review` before them (on the build that the sweep before it forced), and the closing sweep and its post-check purge every mutant artifact.

Crates built from `/tmp` share `/target` with the build of `/w`, and an uplifted binary (for example
`/target/debug/pigeon-node`) may hold the last mutant's build. So after the mutant stages only the sweep (the closing one) runs on
the group volume, nothing builds `/w`, and `pigeon-target` is never refreshed from a group volume between the start of the mutant
stages and the end of the closing sweep. The risk is wider than the uplift: cargo takes a `/w` source older than its artifact as
fresh, so a build of `/w` on that volume reuses the artifact of the crate a mutant last built (probe T9). What makes the stage
order safe is that the clean of `ci-crate-clean-only` (the sweep before each scope and the closing one) runs `cargo clean -p` of every
package whose source is null and then sweeps its fingerprints and checks that none is left (the justfile, "Review mode").

The guards lane builds in its own folder of the same volume, `/target/guards-lane` (it is swept like `/target`, so the guard tool's `cargo clean -p pigeon-guards`, which deletes
by target name in `deps/`, cannot reach a test binary of the chain). The first run on a volume compiles the guard tool, the key-type lint's stable rows and their dependencies there from
scratch (the first run measured 844 s for the lane against 345 to 400 s when the folder is warm). The folder keeps that build between runs, like `/target/keylint*`, and
holds 3.8 GB on a warm volume, which a volume made for one card needs on top of what it needed before.

Dropped with the old runner (a stopped stage is run again whole): the in-flight marker and the reverse-apply of a patch on the
host tree, the visibility wait, per-row disk checks (`./dev` keeps its own `DEV_MIN_FREE_GB`), resume, defer and skip, the
manifest and its readers, and rows of kind `just`.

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
- T3, trailing arguments. `-- -E <filter> --no-fail-fast` (now `--fail-fast` for a default scope) reaches nextest for the baseline and every mutant. A `--in-diff` whose
  `+` lines differ from the source (even by a trailing space) is refused by cargo-mutants with exit 5, "Diff content doesn't match
  source file", and no mutant runs.
- T4, flags. `--in-diff`, `--package`, `--test-package`, `--test-tool nextest`, `-j`, `--copy-target`, `--no-config`,
  `--output`, `--list` exist as written above.
- T5, nextest. Exit codes: 0 pass, 4 no test run, 100 a test failed, 101 the build failed. Line formats: `FAIL [` for a failed
  test, `SIGABRT [` for an abort (a log with only an abort has no `FAIL [` line, so an abort-only log is no kill),
  `TIMEOUT [` for a timeout. A mutant whose log holds both a `TIMEOUT` line and a `FAIL` or `SIGABRT` line is
  listed by cargo-mutants as caught, never as a timeout, so a generated row is checked in its log (`mutation-controls.md`).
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
- T10. `bash tools/dev/shellcheck.sh`: exit 0.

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
  to a folder outside the mount. Commands that need git (commits, `git worktree`)
  run on the host.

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
project, network and subnet). `just e2e` runs the harness only (skeleton, F01, F08a); the e2e host step of "Group run" runs every runner
(F04, F05, F06 and F09 have only their own `run.sh`) and is the e2e step of a group run and of the gate.
