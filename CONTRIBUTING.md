<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Contributing to Pigeon Swarm

Thank you for helping. Pigeon Swarm is a messenger with end-to-end encryption, so security comes first,
usability second, and everything else after. The rules below apply to every contribution. Most of them are
checked by `./dev just ci`; the rest are applied in code review.

To report a vulnerability, do not open an issue or a pull request. Follow [`SECURITY.md`](SECURITY.md).

The project is licensed under AGPL-3.0-only (see [`LICENSE`](LICENSE)). By contributing you agree that your
work is released under the same license.

## Build and test only through `./dev`

There is no Rust on the host. Everything is built, tested and linted inside one pinned Docker image through
the `./dev` script at the repository root. Only Docker is needed.

```sh
./dev cargo test -p pigeon-crypto   # fast feedback while you work on one crate
./dev cargo clippy -p pigeon-crypto
./dev cargo fmt -p pigeon-crypto    # format only the crates you changed
./dev just ci                       # everything CI runs; must pass before you open a pull request
e2e/harness/run.sh                  # multi-node end-to-end run in Docker, from the host shell
```

- Do not install Rust, `protoc`, `just` or any other build tool on the host, and do not run `cargo` outside
  `./dev`. The pinned toolchain and the `--locked` builds are what makes a result reproducible.
- `./dev just ci` runs formatting, clippy with warnings as errors, `cargo deny`, the REUSE check, the
  architecture guards, the link and language checks, rustdoc and the tests. It prints one PASS or FAIL line
  per stage and fails if any stage failed.
- `e2e/harness/run.sh` starts several node containers on an isolated network and checks them. Run it when
  your change touches the node, the network layer or anything a user flow depends on. It needs the Docker
  CLI on the host.
- Slow builds (a cold build of libp2p or libsignal takes minutes) are best run in the background. Memory
  hungry tests (Argon2, MLS at scale) need `--test-threads=1`.

Details, environment variables and the full recipe table are in [`docs/dev.md`](docs/dev.md); the end-to-end
harness is described in [`e2e/README.md`](e2e/README.md).

## Layering

The crates form a layered architecture with ports and adapters. The binding table of allowed dependencies
is [ADR 0004](docs/adr/0004-crate-graph.md); `just guards` fails on any edge that is not in it.

- `crypto` is below `core`, which is below `sdk`, which is below the three front ends `client`, `cli` and
  `sdk-node`.
- `node` depends on `proto`, `crypto`, `net` and `platform`, and never on `core` or `sdk`.
- `platform` depends on no internal crate; `crypto` may depend on `platform`.
- Only `crypto` depends on cryptographic libraries.
- Only `platform` has platform-specific `cfg`.

If your change needs a new edge between crates, propose it in a new or amended ADR in
[`docs/adr/`](docs/adr/) first. An ADR states the context, the decision, the consequences and the source
that backs it.

## Readability

- Every public item has a doc comment that says what it is for and which invariants it keeps. Library crates
  deny `missing_docs`, and `just doc` turns rustdoc warnings into errors. Put product names and identifiers
  in doc comments between backticks (clippy pedantic is on).
- No `unwrap` or `expect` outside tests. Clippy denies both in production code.
- Errors are typed with `thiserror`, never strings, and carry no secret data.
- Files hold one responsibility. A Rust file over 400 lines of non-test code is a review prompt: check it for
  several responsibilities and split only along one you can name. `just guards` prints a warning, never a failure.
- Names are full words that say what a thing is (`mailbox_id`, not `mid`). Constants are named and
  documented with their source, and configurable values live in validated configuration, not in magic
  numbers spread through the code.
- Tests read as specifications: the name states the behavior (`get_is_denied_without_an_auth_implementation`)
  and a test checks one behavior. Rules and logic have unit tests, and a rule that a guard enforces has a
  test case that violates it.
- Comments explain why, not what, and link the design document or ADR that justifies a non-obvious choice.

## Security

These rules are not negotiable, and a review will stop a change that breaks one.

- No hand-rolled cryptographic primitives. Everything goes through libsignal, OpenMLS or the RustCrypto
  crates that the relevant ADR fixes, and only the `crypto` crate talks to them. A custom construction needs
  a security review before it merges.
- No fake crypto in tests. A test of code that signs, encrypts or derives keys runs the real primitives.
- Secret types (seeds, private keys, history keys) have no `Serialize`, `Debug` or `Display`, and they zeroize
  on drop.
- No secret (password, seed, private key) appears in logs, on disk outside the encrypted database, or in
  network traffic. Log hygiene of the node is documented in
  [`docs/security-logging.md`](docs/security-logging.md).
- Everything that arrives from the network is validated, with size limits, before it is processed.
- A hash, identifier or signature computed over serialized external bytes first checks that the bytes are in
  canonical form (exact length, type byte, canonical encoding), so one value cannot have several encodings.

The decisions these rules come from are in [`docs/adr/`](docs/adr/); the crate layering is
[ADR 0004](docs/adr/0004-crate-graph.md). [How Pigeon Swarm works](docs/architecture/how-it-works.md) shows
the parts together.

## Licensing: SPDX header or REUSE sidecar on every file

Every file you add carries an SPDX license header in a comment: copy the header of a neighboring file of the
same type. Where the format cannot hold a header (images, lock files, trybuild `.stderr` files), add a
`<file>.license` sidecar or an entry in [`REUSE.toml`](REUSE.toml). No asset may be added without a license
that is compatible with AGPL-3.0.

Check it with `./dev just reuse` (the recipe wraps `tools/guards/reuse-lint.sh`). Do not run plain
`reuse lint`: it scans local build output and tooling that is not part of the project.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/) with a gitmoji after the colon:

```text
type(scope): <emoji> Subject in the imperative mood
```

For example `fix(deps): 🔒 Update ctutils to 0.4.4 for RUSTSEC-2026-0385` or
`docs(adr): 📝 Accept ADR 0003: QUIC is optional on private networks`. Use the usual types (`feat`, `fix`,
`docs`, `test`, `refactor`, `chore`, `perf`, `build`, `ci`), keep a commit to one logical change, and explain
why in the body when the reason is not obvious from the subject.

## Before you open a pull request

1. `./dev just ci` passes.
2. `e2e/harness/run.sh` passes if your change touches the node, the network layer or a user flow.
3. New files have a license header, `./dev just reuse` is green.
4. New behavior has tests, and the tests do not use fake crypto.
5. The pull request says what changed and why, and links the design section or ADR it follows.
