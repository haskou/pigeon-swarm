<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Landing page

One static page that says what Pigeon Swarm is: a messenger run by its users,
encrypted end to end, against the scanning of private messages, with
post-quantum protection for the content of one-to-one chats. Most of the
product is designed and not built yet, and both pages say so.

Two pages. Open them in a browser.

- `index.html`: the launch page. Large type, a moving swarm, a message that is
  encrypted as it is typed. A banner at the top says that most of it is not
  built yet and links `plain.html`. Every part that is designed and not built
  says so (calls, swarms, private networks, communities, the Node.js binding),
  and the post-quantum section says which layers are built.
- `plain.html`: the sober page. It says what is true today and labels
  everything that is designed and not built.

## Publishing

`.github/workflows/pages.yml` publishes this folder with GitHub Pages on every
push to `main` that changes it. The job runs only from `main` and is skipped
while the repository is private. Once the repository is public, set Settings >
Pages > Source to "GitHub Actions" and run the workflow by hand from `main` the
first time. Before that, set Settings > Environments > github-pages to allow
deployments from `main` only: the condition in the workflow file does not stop
someone who can push a changed copy of it on a branch.

## Rules

- **Nothing from other sites.** No web fonts, scripts, trackers, analytics or
  cookies. Each page is one HTML file plus the pictures in `assets/`; the
  script of `index.html` is inline and stops when the reader asks for reduced
  motion.
- **No claim the product does not keep** (both pages). Every security sentence
  follows the public wording of the ADRs (post-quantum claims: ADR 0012 section
  2.10; OpenMLS: ADR 0006). What is designed and not built is labelled so, and
  both pages say there has been no independent audit.
- **Same look as the client.** Colours and shapes come from the Nest tokens
  (`../client/_nest/tokens.py`): dark, flat colours, no gradients.
- **Pictures are designs.** `assets/chat.png`, `call.png` and `phone-*.png` are
  renders of the client design file (`../client/nest/`), and the text beside each picture
  says so. The stickers are the draft pack of the prototype.
- **Pictures carry no metadata.** A PNG holds no text chunk and no EXIF
  block, so no prompt or tool setting is published with it.

## When the product changes

Update the table in "Security" and the list in "Where we are" of `plain.html`,
and the "Layer" cards of `index.html`, in the same change that makes a claim
true or false.
