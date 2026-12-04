<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Pigeon sticker pack: tooling test

Three static stickers of the Pigeon Swarm pigeon in the Telegram sticker
style, made with `vectorcraft-cli` to test that the tool works for us. The
pigeon is redrawn by hand as vectors from the mascot's look
(`docs/assets/logo.png`); the PNG is never traced.

| Sticker | Name | Emoji | Pose |
| --- | --- | --- | --- |
| `hi` | Hi! | U+1F44B waving hand | Waving the left wing, with a speech bubble at the top right whose tail points at the beak |
| `sent` | Sent! | U+2709 envelope | Holding an envelope, with a green check badge |
| `encrypted` | Encrypted | U+1F512 lock | Holding a padlock, with sparkles |

The names are short English display names, and every one is a string to
translate later (`design/README.md`, "Localisation comes later"). An emoji is what Telegram needs to
file a sticker under a keyboard emoji; the pack can list more than one per
sticker if we ever upload it.

## Files

- `_build/build.py`: rebuilds everything: `python3 -I design/stickers/_build/build.py`.
- `_build/pigeon.py`: the pigeon and the props as vector pieces (colours, paths, poses).
- `_build/geometry.py`: mirror, rotate and sparkle helpers on SVG path data.
- `_build/runner.py`: runs `vectorcraft-cli` confined to this folder (see below).
- `_build/checks.py`: checks every render against the rules below; `build.py` runs it last.
- `_build/test_checks.py`: one good and several planted-bad renders (opaque corners, wrong size, over 512 KB, not RGBA, ...); `build.py` runs it first.
- `src/<slug>.vectorcraft`: the editable sources (open them in VectorCraft).
- `renders/<slug>.png` and `.webp`: the exports. Not versioned (`design/**/renders/` is gitignored).

## Telegram rules, and how each is met

- One side exactly 512 px: the document is 512 x 512 px, exported at scale 1.
- Under 512 KB: the files are about 55 to 70 KB.
- Transparent background: `backgroundContents: transparent`; `checks.py` decodes
  the PNG and requires the four corner pixels to have alpha 0.
- Thick white outline: a white copy of every outlined piece, drawn first with a
  26 px white round-joined stroke (13 px each side), then grouped.
- Subtle drop shadow: a live `stylize.dropShadow` on that group (y 7, blur 7,
  38 % of navy), so the outline and the shadow are one editable group.
- WebP: the CLI writes lossless WebP only ("lossy WebP isn't available yet"), so
  the `.webp` files are about 5 % larger than the PNG. PNG is the one to upload.

## Privacy and confinement

`vectorcraft-cli run` and `convert` have no `--automation-read-root` or
`--automation-write-root` (only `mcp` does). So `runner.py` starts every call
under macOS `sandbox-exec`: it can write only inside `design/stickers/` and read
user files only inside `design/stickers/` and `docs/assets/logo.png`, and
it has no network access. A write
outside the folder and a read of another design folder both fail with "Operation not permitted".
No online sharing or collaboration command is used. The build needs macOS and
`vectorcraft-cli` 0.13.1 at `/Applications/vectorcraft-cli/`. The build is macOS-only
(`sandbox-exec`, a macOS tool).

## Reproducible

Fixed document creation time and no random input: two builds give byte-identical
PNG, WebP and `.vectorcraft` files.
