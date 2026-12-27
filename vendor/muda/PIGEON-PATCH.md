<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm patch of `muda` 0.17.2

`vendor/muda` is the crates.io release `muda` 0.17.2 with two changes. The macOS menu icon no
longer goes through a PNG encoder, so the crate `png` (and its compression crates) leave the
dependency closure of the client. The exported macro `from_cargo_metadata!` is gone. The root manifest
points `[patch.crates-io]` at this folder.

The folder was read for security at commit `94289df713bbb81096d344caab0cc116b87f2791`: every
line that differs from the release, as text; nothing was run in that reading. Its content then had the git
tree hash `333f5e77b5e1a3bc5f3a89096414c82839b8e3fb` (`git rev-parse <commit>:vendor/muda`
prints it). Changed after that reading: this file, and `SHA256SUMS`, which was added and holds the
sha256 of every other file as it is now. `tools/guards/metadata_check.py` holds the reviewed sha256 of
`SHA256SUMS`; a changed file fails `just guards-scan`.

## Pristine source

- Pristine file: `muda-0.17.2.crate` from crates.io, unpacked before any change.
- Its sha256 is `7c9fec5a4e89860383d778d10563a605838f8f0b2f9303868937e5ff32e86177`.
- Licence: `Apache-2.0 OR MIT` (Tauri Programme within The Commons Conservancy); the patched
  files keep the crate's own licence.
- Removed from the unpacked crate: `.cargo_vcs_info.json` (cargo metadata).
- `Cargo.toml.orig` and the crate's own `Cargo.lock` stay as upstream; the workspace reads
  neither.
- To read the changes, unpack the `.crate` beside this folder and run
  `diff -ruN muda-0.17.2 vendor/muda`.

## Why

`dioxus-desktop` uses `muda` for the menu bar; on macOS the Edit menu is what gives the window
copy and paste. `muda` 0.17.2 depends on `png` 0.17 for macOS with no feature to turn it off,
and uses it only in `src/platform_impl/macos/icon.rs`: `PlatformIcon::to_png` encodes the RGBA
pixels of a menu icon as PNG and `to_nsimage` hands the bytes to `NSImage initWithData:`. ADR
0004 section 7 keeps every image codec out of the closure of the client (guard
`[transitive-codec]`), and no part of Pigeon Swarm draws a menu icon: the client builds the
default menu of `dioxus-desktop`, whose items are predefined and carry no icon.

## Changes

No PNG encoder:

- `Cargo.toml`: removed the macOS dependency `png` 0.17.
- `src/platform_impl/macos/icon.rs`: removed `PlatformIcon::to_png` and its `std::io::Cursor`
  and `NSData` imports. `to_nsimage` returns `NSImage initWithSize:` of the size it computed
  before, so an icon set by a caller is an empty image of the right size instead of its pixels.

No exported macro:

- `src/about_metadata.rs`: removed the exported macro `from_cargo_metadata!` and its test. Nothing
  in the client or in `dioxus-desktop` uses it, and a macro exported from a vendored package
  has no place in the macro census.

No other file of the release changed. `PIGEON-PATCH.md`, this file, and `SHA256SUMS`
are the only added ones.

## What the patch does not cover

- An icon menu item still keeps its RGBA pixels in memory; they are not drawn on macOS.
- Linux and Windows icon code is unchanged (it does not use `png`). The client runs on Linux, where
  it has no menu bar, and has no build for Windows.

## Upstream status and removal condition

- No issue or pull request was sent.
- Remove this folder and its `[patch.crates-io]` entry when an upstream release builds the
  macOS icon without `png` (or behind a feature that is off by default), or the desktop copy no
  longer uses `muda`.
