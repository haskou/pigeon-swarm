<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Landing page

One static page that says what Pigeon Swarm is: a messenger run by its users,
encrypted end to end, against the scanning of private messages, with
post-quantum protection for one-to-one chats and storage in swarms.

Two pages. Open them in a browser.

- `index.html`: the launch page. It sells the finished product: large type, a
  moving swarm, a message that is encrypted as it is typed. It describes the
  product as it will be (post-quantum on every layer, swarms, calls,
  communities).
- `plain.html`: the sober page. It says only what is true today and labels
  everything that is designed and not built.

## Publishing

`.github/workflows/pages.yml` publishes this folder with GitHub Pages on every
push to `main` that changes it. The job is skipped while the repository is
private. Once the repository is public, set Settings > Pages > Source to
"GitHub Actions" and run the workflow by hand the first time.

## Rules

- **Nothing from other sites.** No web fonts, scripts, trackers, analytics or
  cookies. Each page is one HTML file plus the pictures in `assets/`; the
  script of `index.html` is inline and stops when the reader asks for reduced
  motion.
- **No claim the product does not keep** (`plain.html`). Every security sentence follows the
  public wording of the ADRs (post-quantum claims: ADR 0012; OpenMLS: ADR 0006).
  What is designed and not built is labelled so, and the page says there has
  been no independent audit.
- **Same look as the client.** Colours and shapes come from the Nest tokens
  (`../client/_nest/tokens.py`): dark, flat colours, no gradients.
- **Pictures are designs.** `assets/chat.png`, `call.png` and `phone-*.png` are
  renders of the client design file (`../client/nest/`), and each caption says
  so. The stickers are the draft pack of the prototype.

## When the product changes

Update the table in "Security" and the list in "Where we are" in the same
change that makes a claim true or false.
