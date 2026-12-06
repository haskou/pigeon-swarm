<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Landing page

The public website of Pigeon Swarm: one static page, `index.html`, and the
images it shows in `assets/`. The HTML file is also the design source; there is
no separate design file for it.

The page loads nothing from other sites: no web fonts, external scripts,
trackers, analytics or cookies. Its script is inline, only adds motion and the
encryption demo, and stops the motion when the reader asks for reduced motion.
All content is readable with JavaScript turned off.

## Preview locally

Open `index.html` in a browser, or serve the folder from the repository root:

```
python3 -m http.server --directory design/landing 8000
```

and visit `http://localhost:8000/`.

## Content

Every security statement on the page follows the public wording of the
architecture decision records in `docs/adr/` (post-quantum claims: ADR 0012;
OpenMLS: ADR 0006). Features that are designed but not built are labelled as
such, and the page states that there has been no independent security audit.
When a claim becomes true or false, update the "Project status" section and the
post-quantum layer cards of `index.html` in the same change.

The pictures in `assets/` are renders of the client design
(`../client/nest/`), and the text beside each one says so. The stickers are
placeholder artwork until the final sticker set. The PNG files carry no text
chunks or EXIF metadata; the stickers keep a PNG time chunk.

## Colours

Colours, spacing and corner radii come from the Nest design tokens
(`../client/_nest/tokens.py`). The `:root` block at the top of the style in
`index.html` is a copy of their CSS output. To change a colour, edit
`tokens.py`, regenerate the block and paste it over the old one:

```
python3 design/client/_nest/tokens.py --css
```

`python3 -B design/client/_nest/test_tokens.py` (also run by `just flows`)
fails while the two differ.

## Publishing

`.github/workflows/pages.yml` publishes this folder with GitHub Pages on every
push to `main` that changes it, and can also be run by hand. It deploys only
from `main` and uploads only `design/landing/`. The repository settings must set
the Pages source to "GitHub Actions" and restrict the `github-pages` environment
to deployments from `main`.

## License

The page and its assets are licensed under AGPL-3.0-only, like the rest of the
repository (see `REUSE.toml`).
