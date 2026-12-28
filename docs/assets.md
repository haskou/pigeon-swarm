<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Asset inventory and licences

This page lists every tracked file in the repository that is a picture, a design file or another binary a person
would look at, with the licence record that covers it in [`REUSE.toml`](../REUSE.toml) or in a `.license` sidecar,
and what each picture shows. It records only what the repository states. Where the repository does not state an
author or a source, the page says "not recorded in the repository" and does not guess.

How the list was built (from the repository root):

```
git ls-files -z | xargs -0 file --mime-type -N | grep -vE ': +(text/|application/json|inode/x-empty|application/javascript|application/x-ndjson)'
git ls-files | grep -iE '\.(svg|ico|icns|ttf|otf|woff2?|gif|webp|avif|bmp|tiff?|psd|sketch|fig|xcf|wav|mp3|ogg|m4a|flac|mp4|webm|pdf|car|lottie|riv)$|xcassets/|\.figcraft'
```

The first command finds every tracked file whose content is not text, whatever its name or extension; the
second finds vector pictures, icons, fonts, audio and video by extension. The second finds
`design/client/nest/nest.figcraft` and the two font files of the client (see [Fonts](#fonts)): there is no SVG,
icon, audio or video file in the tree. The first also
lists three symbolic links under `tools/guards/fixtures/` (test fixtures that point at folders, not assets) and
three binary test files, listed apart under [Binary test data](#binary-test-data).

Result: 35 assets (32 raster pictures, one FigCraft design file and two fonts), all under `docs/assets/`,
`design/` and `apps/client/assets/fonts/`. `apps/` and `e2e/` hold no picture.

## `docs/assets/`

| File | What it shows | Licence (SPDX) | Copyright | Source recorded in the repository | Covered by |
| --- | --- | --- | --- | --- | --- |
| `logo.png` | Project logo: a flat cartoon pigeon with a speech bubble on a blue rounded square, 500 x 500 | AGPL-3.0-only | Pigeon Swarm contributors | `REUSE.toml`: "the author's own work"; the author is not named | `REUSE.toml` `docs/assets/logo.png` and `docs/**` (same values) |

## `design/landing/assets/`

| File | What it shows | Licence (SPDX) | Copyright | Source recorded in the repository | Covered by |
| --- | --- | --- | --- | --- | --- |
| `logo.png` | The same pigeon logo picture as `docs/assets/logo.png`, 500 x 500 (the bytes differ) | AGPL-3.0-only | Pigeon Swarm contributors | Not recorded in the repository | `REUSE.toml` `design/**` |
| `chat.png` | Render of the desktop chat screen of the client design, 1440 x 900 | AGPL-3.0-only | Pigeon Swarm contributors | `design/landing/README.md`: renders of the client design | `REUSE.toml` `design/**` |
| `phone-chat.png` | Render of the phone chat screen, 780 x 1688 | AGPL-3.0-only | Pigeon Swarm contributors | `design/landing/README.md`: renders of the client design | `REUSE.toml` `design/**` |
| `phone-keys.png` | Render of the phone "keys changed, sending is paused" screen, 780 x 1688 | AGPL-3.0-only | Pigeon Swarm contributors | `design/landing/README.md`: renders of the client design | `REUSE.toml` `design/**` |
| `stk-coffee.png` | Cartoon pigeon sticker holding a mug (byte-identical to `design/stickers/coffee.png`) | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md`: copy of the sticker pack | `REUSE.toml` `design/**` |
| `stk-hi.png` | Cartoon pigeon sticker waving one wing (byte-identical to `design/stickers/hi.png`) | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md`: copy of the sticker pack | `REUSE.toml` `design/**` |
| `stk-love.png` | Cartoon pigeon sticker hugging a red heart (byte-identical to `design/stickers/love.png`) | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md`: copy of the sticker pack | `REUSE.toml` `design/**` |
| `stk-ok.png` | Cartoon pigeon sticker with a thumb up and a wink (byte-identical to `design/stickers/ok.png`) | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md`: copy of the sticker pack | `REUSE.toml` `design/**` |
| `stk-party.png` | Cartoon pigeon sticker with a party hat and confetti (byte-identical to `design/stickers/party.png`) | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md`: copy of the sticker pack | `REUSE.toml` `design/**` |

## `design/stickers/`

All eight are 256 x 256 PNG cartoon stickers of the same blue and teal pigeon with a white outline.

| File | What it shows | Licence (SPDX) | Copyright | Source recorded in the repository | Covered by |
| --- | --- | --- | --- | --- | --- |
| `coffee.png` | Sleepy pigeon holding a steaming mug | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md`: drawn after the mascot, placeholder artwork; author not named | `REUSE.toml` `design/**` |
| `hi.png` | Pigeon waving one wing | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md` (as above) | `REUSE.toml` `design/**` |
| `laugh.png` | Pigeon laughing with a tear | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md` (as above) | `REUSE.toml` `design/**` |
| `love.png` | Pigeon hugging a red heart | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md` (as above) | `REUSE.toml` `design/**` |
| `ok.png` | Pigeon with a thumb up and a wink | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md` (as above) | `REUSE.toml` `design/**` |
| `party.png` | Pigeon with a party hat and confetti | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md` (as above) | `REUSE.toml` `design/**` |
| `sad.png` | Pigeon crying | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md` (as above) | `REUSE.toml` `design/**` |
| `sleepy.png` | Pigeon with a bubble and "Zz", eyes open (`NOTES.md` names the pose "Asleep") | AGPL-3.0-only | Pigeon Swarm contributors | `design/stickers/NOTES.md` (as above) | `REUSE.toml` `design/**` |

## `design/client/nest/assets/`

| File | What it shows | Licence (SPDX) | Copyright | Source recorded in the repository | Covered by |
| --- | --- | --- | --- | --- | --- |
| `av-alice.jpg` | Photo-style portrait of a smiling woman in an apron in a pottery workshop, 256 x 256 | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/README.md`: generated locally, stand-in for user content; tool and author not named | `REUSE.toml` `design/**` |
| `av-bruno.jpg` | Photo-style picture of a small terrier sitting on mats in a climbing gym | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/README.md` (as above) | `REUSE.toml` `design/**` |
| `av-chen.jpg` | Flat illustration of a potted monstera plant on a yellow background | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/README.md` (as above) | `REUSE.toml` `design/**` |
| `banner-alice.jpg` | Photo-style picture of stoneware bowls, mugs and vases on a shelf | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/README.md` (as above) | `REUSE.toml` `design/**` |
| `photo-pasta.jpg` | Photo-style picture of spaghetti in a pan with lemons and pepper | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/README.md` (as above) | `REUSE.toml` `design/**` |
| `photo-sunset.jpg` | Photo-style picture of a sunset over city rooftops from a balcony with plants | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/README.md` (as above) | `REUSE.toml` `design/**` |
| `video-alice.jpg` | Larger version of the `av-alice.jpg` portrait, 900 x 900 | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/README.md` (as above) | `REUSE.toml` `design/**` |
| `qr-sample.png` | Black and white QR-style pattern, 330 x 330 | AGPL-3.0-only | Pigeon Swarm contributors | `design/client/nest/NOTES.md` (SEC-32): placeholder data, not scannable; author not named | `REUSE.toml` `design/**` |
| `emoji-grid.png` | Grid of 40 Noto-style emoji (faces, hands, heart, fire) | OFL-1.1 | 2013 Google LLC | `design/client/nest/README.md`: drawn from Noto Color Emoji, SIL OFL 1.1 | `REUSE.toml` `design/client/nest/assets/emoji-*.png` (override) |
| `emoji-recent.png` | Row of 8 Noto-style emoji | OFL-1.1 | 2013 Google LLC | As above | `REUSE.toml` `design/client/nest/assets/emoji-*.png` (override) |
| `emoji-heart-eyes.png` | Smiling face with heart eyes emoji, 72 x 72 | OFL-1.1 | 2013 Google LLC | As above | `REUSE.toml` `design/client/nest/assets/emoji-*.png` (override) |
| `emoji-joy.png` | Face with tears of joy emoji, 72 x 72 | OFL-1.1 | 2013 Google LLC | As above | `REUSE.toml` `design/client/nest/assets/emoji-*.png` (override) |
| `emoji-sunrise.png` | Sunrise emoji, 72 x 72 | OFL-1.1 | 2013 Google LLC | As above | `REUSE.toml` `design/client/nest/assets/emoji-*.png` (override) |

The JPEG files carry no EXIF or XMP block (checked with `file` and `strings`; `exiftool` is not installed). The
only text chunks in `qr-sample.png` are three date fields (`date:create`, `date:modify`, `date:timestamp`); they
name no tool or author.

## `design/client/nest/`

| File | What it shows | Licence (SPDX) | Copyright | Source recorded in the repository | Covered by |
| --- | --- | --- | --- | --- | --- |
| `nest.figcraft` | FigCraft design file (zip): the client tokens, components and screens; its thumbnail shows the token and component boards | AGPL-3.0-only | Pigeon Swarm contributors | `design/README.md`: built by the scripts in `design/client/_nest/` | `REUSE.toml` `design/**` |
| `preview/chat.png` | Render of the desktop chat screen, 1440 x 900 | AGPL-3.0-only | Pigeon Swarm contributors | `design/README.md`: rendered PNGs of the designs | `REUSE.toml` `design/**` |

`nest.figcraft` embeds 21 pictures; each matches a tracked file above by SHA-256 (the logo, eight stickers, the
avatars, banner and photos, `qr-sample.png`, and the emoji files `emoji-grid.png`, `emoji-recent.png`,
`emoji-heart-eyes.png` and `emoji-sunrise.png`). No embedded picture comes from outside the tree.

Open point: `nest.figcraft`, `preview/chat.png`, `design/landing/assets/chat.png` and
`design/landing/assets/phone-chat.png` contain Noto emoji pictures (OFL-1.1, 2013 Google LLC) but are recorded only
as AGPL-3.0-only. The records are left unchanged here.

## Binary test data

Not shown to users; listed so the inventory is complete.

| File | What it is | Licence (SPDX) | Copyright | Source recorded in the repository | Covered by |
| --- | --- | --- | --- | --- | --- |
| `crates/store/tests/it/database/frozen/profile.db` | Frozen test database | AGPL-3.0-only | Pigeon Swarm contributors | `crates/store/tests/it/database/frozen.rs`: made once by `regenerate_the_frozen_database` from the seed of test account A | Sidecar `profile.db.license` (licence) and `REUSE.toml` `crates/**` (copyright) |
| `crates/store/tests/it/database/frozen/database-key.wrap` | Frozen wrapped test key | AGPL-3.0-only | Pigeon Swarm contributors | `crates/store/tests/it/database/frozen.rs`: made once by `regenerate_the_frozen_database` from the seed of test account A | Sidecar `database-key.wrap.license` (licence) and `REUSE.toml` `crates/**` (copyright) |
| `crates/store/tests/it/database/frozen/root-key.wrap` | Frozen wrapped test key | AGPL-3.0-only | Pigeon Swarm contributors | `crates/store/tests/it/database/frozen.rs`: made once by `regenerate_the_frozen_database` from the seed of test account A | Sidecar `root-key.wrap.license` (licence) and `REUSE.toml` `crates/**` (copyright) |

## Not recorded

The repository does not name the author, or the tool or original source, of these assets:

- `docs/assets/logo.png`: "the author's own work" in `REUSE.toml`, no author named.
- `design/landing/assets/logo.png`: no statement of its own.
- `design/stickers/*.png` (8 files) and their copies `design/landing/assets/stk-*.png` (5 files): "drawn after
  the mascot" and "placeholder artwork", no author or tool named.
- `design/client/nest/assets/av-alice.jpg`, `av-bruno.jpg`, `av-chen.jpg`, `banner-alice.jpg`,
  `photo-pasta.jpg`, `photo-sunset.jpg`, `video-alice.jpg`: "generated locally, stand-ins for user content", no
  author or tool named.
- `design/client/nest/assets/qr-sample.png`: placeholder, no author or tool named.

The emoji pictures name their source (Noto Color Emoji) and copyright holder. The renders and `nest.figcraft`
name their source (the client design).

## Fonts

The client design names two font families, both built into FigCraft
(`design/client/_nest/tokens.py`; `design/client/nest/README.md` asks for "built-in fonts only"):

- Inter (Regular, SemiBold, Bold) for all text styles;
- Liberation Mono (Regular) for codes.

The landing page names the same two families in its CSS, with system fallbacks, and loads no web font
([landing README](../design/landing/README.md)).

The client bundles both families in `apps/client/assets/fonts/`, unmodified and unsubsetted, and serves them from its
closed list of files ([desktop client rule 6](security/desktop-client.md)). Both are under the SIL Open Font
License 1.1 (`LICENSES/OFL-1.1.txt`), recorded in a `.license` sidecar beside each file.

| File | What it is | Licence (SPDX) | Copyright | Source | SHA-256 |
| --- | --- | --- | --- | --- | --- |
| `apps/client/assets/fonts/InterVariable.ttf` | Inter 4.1, variable, upright: the weights 400, 600 and 700 of the UI text | OFL-1.1 | 2016 The Inter Project Authors | `https://github.com/rsms/inter`, release 4.1, `InterVariable.ttf` | `4989b125924991b90d05b2d16e0e388c48f7d5bb8b30539bbf9c755278d0ccaf` |
| `apps/client/assets/fonts/LiberationMono-Regular.ttf` | Liberation Mono 2.1.5, Regular: codes | OFL-1.1 | 2010 Google Corporation, with Reserved Font Arimo, Tinos and Cousine; 2012 Red Hat, Inc., with Reserved Font Name Liberation | `https://github.com/liberationfonts/liberation-fonts`, release 2.1.5 | `f2b83c763e8afd21709333370bed4774337fae82267937e2b5aea7e2fbd922c1` |

Liberation has Reserved Font Names, so its file is shipped as released: no subset, no edit. The tokens use no italic
and no bold of the code face, so no italic and no `Bold` file is shipped.

## Blue Archive review

Date: 2026-12-05.

Method: every raster picture listed above (32 files) was opened and looked at, plus the thumbnail inside
`nest.figcraft`, whose 21 embedded pictures match tracked files by hash. Folders: `docs/assets/`,
`design/landing/assets/`, `design/stickers/`, `design/client/nest/assets/`, `design/client/nest/preview/`,
`design/client/nest/`. `apps/` and `e2e/` hold no picture. Metadata was read with `file` and `strings`; no
embedded text names a game, company or publisher.

Result per folder:

| Folder | Result |
| --- | --- |
| `docs/assets/` | No Blue Archive content: the project's own cartoon pigeon logo. |
| `design/landing/assets/` | No Blue Archive content: the pigeon logo, renders of the project's own client design, pigeon stickers. |
| `design/stickers/` | No Blue Archive content: eight stickers of the project's pigeon; no game character, halo, logo or watermark. |
| `design/client/nest/assets/` | No Blue Archive content: stand-in portrait, pet, plant, pottery, food and sunset pictures, a QR-style pattern and Noto emoji. `emoji-grid.png` contains the standard Unicode "smiling face with halo" emoji, not a Blue Archive halo motif. |
| `design/client/nest/preview/` | No Blue Archive content: a render of the project's own client design. |
| `design/client/nest/` | No Blue Archive content: `nest.figcraft` embeds only the pictures listed above. |

No picture shows a game character, a halo motif other than the standard emoji, a third-party logo, a watermark or an
anime screenshot.
