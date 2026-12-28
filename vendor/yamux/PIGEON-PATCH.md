<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm patch of `yamux` 0.14.1

`vendor/yamux` is the crates.io release `yamux` 0.14.1 with two changes. The root manifest
points `[patch.crates-io]` at this folder, so `libp2p-yamux` and every transport of the node
and the client use this copy and no other.

The folder was read for security at commit `94289df713bbb81096d344caab0cc116b87f2791`: every
line that differs from the release, as text; nothing was run in that reading. Its content then had the git
tree hash `6c4bd83b1d936918a0571725e14050ee1a5c5f0b` (`git rev-parse <commit>:vendor/yamux`
prints it). Changed after that reading: this file, and `SHA256SUMS`, which was added and holds the
sha256 of every other file as it is now. `tools/guards/metadata_check.py` holds the reviewed sha256 of
`SHA256SUMS`; a changed file fails `just guards-scan`.

## Pristine source

- Pristine file: `yamux-0.14.1.crate` from crates.io, unpacked byte for byte before any change.
- Its sha256 is `4f4e661d6ba6f09a768e31c6f3d88f9fac596ad5d376515d598a37b62d220b34`, the
  checksum that `Cargo.lock` recorded for `yamux 0.14.1` before this patch.
- Licence: `Apache-2.0 OR MIT` (Parity Technologies, Protocol Labs), recorded for the whole
  folder in `REUSE.toml`; the patched files keep the crate's own licence.
- To read only the changed lines, unpack the `.crate` beside this folder and run
  `diff -ru yamux-0.14.1/src vendor/yamux/src`. Every changed line carries a comment
  `pigeon: Y-C|Y-W, <reason>`; `PIGEON-PATCH.md` and `SHA256SUMS` are the
  only added files.

## Why: two findings of the security review of the stream limit (F1, F2)

- F1: `yamux` keeps one `Chunk` plus one heap block per received data frame and never merges
  them. A peer that sends 1-byte frames on a stream nobody reads (for example a stream whose
  `multistream-select` write is blocked) makes the node hold about 64 times the 256 KiB credit
  of that stream (about 16 MiB per stream, 576 MiB per connection at 36 streams).
- F2: `libp2p-yamux` 0.48 exposes only `set_max_num_streams`. The default connection receive
  window of 1 GiB therefore stays open to auto-tuning, which grows a stream window beyond its
  credit whenever the round-trip time of the connection allows it.

Neither is configurable in upstream, and 0.14.1 is the newest release.

## Rule Y-C: coalescing in `Chunks::push` (`src/chunks.rs`)

When a tail chunk exists and `tail Vec length + new body length <= C`, the body is appended to
the tail `Vec` and dropped; otherwise a new chunk is pushed. `C` is `DEFAULT_SPLIT_SEND_SIZE`
(16 KiB), the frame size a `yamux` sender uses, so frames of an honest sender at the default
split size never merge. The length is the length of the whole `Vec`, consumed bytes of a front
chunk included (`Chunk::backing_len`): testing the unread length would let a slow reader keep
every consumed prefix and grow the front chunk without bound. `Chunks::len` keeps its meaning,
empty bodies are still skipped and the byte order is unchanged.

## Rule Y-W: the connection window follows the stream limit (`src/lib.rs`)

`Config::set_max_num_streams(n)` also sets the connection receive window to `n * 256 KiB`, and
`Config::default` sets it to `512 * 256 KiB` (128 MiB), so the invariant "window equals streams
times credit" holds from the start. `flow_control.rs` then computes a connection limit equal to
the current stream window, so a stream window stays at `W = 256 KiB`. A caller that really wants
more calls `set_max_connection_receive_window` afterwards. The unused `GIB` constant is removed.

## Bound on the bytes a stream holds (`H`)

With `W = 256 KiB` and `C = 16 KiB`:

- Unread bytes are at most `W`: new credit is granted only for bytes that were read.
- A chunk `Vec` has capacity at most twice its length; a merged chunk has length at most `C`.
- The front chunk has capacity at most `W` (a body is at most the credit); every other chunk is
  fully unread, so their capacities sum to at most `2W`.
- Two neighbouring chunks hold more than `C` unread bytes (or they would have merged), so there
  are at most `2W / C + 2 = 34` chunks.
- Overhead: 64 queue slots of 32 B (2 048 B), 34 allocator headers of 16 B (544 B) and the page
  rounding of at most 3 blocks of 128 KiB or more (12 288 B).

So `H <= 3W + 14 880 = 801 312` bytes per stream (about 3.06 `W`), against about 64 `W` before.
A stream that was never read has no consumed prefix, so `H0 <= 2W + 14 880 = 539 168` bytes.

Proof split. The tests in `crates/node/tests/yamux_buffer.rs` measure the
growth of `VmRSS` (a counting allocator needs `unsafe`, which `pigeon-node` forbids) with 1 MiB of
slack, and check the exact structure of a never-read stream: at most 34 chunks of at most 16 KiB.
They pin the order of magnitude, not the figure. The exact `H` and the window term built on it
(1.15 GiB at the node defaults of 128 connections and 12 streams) rest on the derivation above and on the
digest of this folder, which sends any change of `chunks.rs` or `lib.rs` to security review.
Known limit: a regression that stays under `H` plus 1 MiB per stream (for example a merged `Vec` at
four times its length) passes the `VmRSS` test, and it needs an edit under this folder, which the
guard refuses until a reviewed row update.

`VmRSS` growth of the unpatched mutants against the allowed `H0` or `H` plus 1 MiB (each killed by
its named test): Y1 (no coalescing) holds 16 789 504 B against 1 587 744 B (10.6 times over);
Y2 (merge test on the unread length) holds 8 290 304 B against 1 849 888 B (4.5 times over).

## Upstream status and removal condition

- Upstream (`github.com/paritytech/yamux`) has no equivalent: no coalescing and no way to close
  the auto-tuning room through `libp2p-yamux`. No pull request has been sent upstream.
- Remove this folder, its row of `VENDORED_PACKAGES` (`tools/guards/metadata_check.py`), the
  `[patch.crates-io]` entry, `vendor` in the workspace `exclude`, the
  `vendor` entries of `REUSE.toml`, `tools/guards/reuse-lint.sh`, `.dockerignore` and both
  Dockerfiles, and the two licence texts only when an upstream release has both changes (or an
  equal bound the test file `crates/node/tests/yamux_buffer.rs` passes unchanged).

## The unit tests of the crate are not run

The `cfg(test)` tests of the `.crate` do not run here, for three reasons:

- They cannot build from the published manifest. Their code takes `quickcheck` through
  `quickcheck-ext`, a path crate of the upstream repository that the `.crate` does not declare;
  building them means editing `Cargo.toml` (a third change outside Y-C and Y-W) and fetching
  unpublished code.
- They touch no changed line: no test calls `Chunks::push`, `Config::arbitrary` builds the window
  by struct literal (it bypasses `set_max_num_streams` and `Default`), and the `stream.rs` test
  uses `Config::default` only for channel backpressure.
- Every file the patch leaves alone is byte-identical to the released `.crate`, which upstream
  tested at release.

What replaces them:

- `crates/node/tests/yamux_buffer.rs` drives the changed lines with raw frames: bytes arrive in
  order, honest 16 KiB frames are not merged, small frames hold at most `H`, the connection window
  never passes `n * 256 KiB`. The hand mutants Y1 (no coalescing), Y2 (merge test on the unread
  length) and Y3 (no window cap) each fail exactly their named test.
- The local-package rule of `tools/guards` (`VENDORED_PACKAGES` in `tools/guards/metadata_check.py`)
  pins the sha256 of `SHA256SUMS`, which pins every other file of this folder, this file and
  `Cargo.lock` included, so an edit that the review did not see fails the guards until the row is
  updated in a reviewed change. It
  is the vendored equivalent of a lock checksum.

`vendor/yamux/Cargo.lock` is a file of the `.crate`; it stays, is on that list, and the root
build ignores it.
