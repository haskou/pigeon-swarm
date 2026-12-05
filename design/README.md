<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Design

Every client screen of Pigeon Swarm is designed in FigCraft **before** it is
implemented. The one exception is the landing page (see [Landing page](#landing-page)).
This folder holds those designs. Nothing here is product code.

Design before code:

1. Designs are made in FigCraft, in a `.figcraft` file under this folder,
   before implementation.
2. A design is reviewed for feasibility, accessibility and, for sensitive
   screens, security (see [Review](#review)), using rendered PNGs.
3. Implementation starts from the reviewed design and links to it.

The screens follow the product design and are reviewed against it. Design copy
is English, in plain language and sentence case, with actionable error messages.
Localisation comes later.

## Tooling and privacy

FigCraft runs locally through `figcraft-cli`, version 0.19 or newer, on `PATH`
(on Linux in `~/.local/bin`). It is registered as the local MCP server
`figcraft`, confined to this folder:

```
figcraft-cli mcp \
  --automation-read-root  <repo>/design \
  --automation-write-root <repo>/design
```

Reads are allowed only inside a read or write root, writes only inside the
write root; everything else is refused. Because the roots are fixed to
`design/`, FigCraft writes only here.

**Never use FigCraft online sharing or team-library servers.** That means:
no `collab.*` command (`collab.host`, `collab.share`, `collab.join`,
`collab.publish`, `collab.manageFile`, ...), no `figcraft-server`, no
`plugin publish`, no share links or join codes. They upload documents
unencrypted, and a design for the seed or unlock screens must never leave this
machine. Files travel only as local files in this folder; reviewers get the
PNGs.

The roots confine files only, not the network: the MCP server still exposes
the `collab.*` commands, so this ban is enforced by discipline and by review.
A design that went through any of them is treated as leaked.

Other tooling notes:

- `figcraft-cli mcp`, `run`, `render` and `export` accept the `--automation-*`
  roots. Pass them, run the CLI from inside `design/`, and never point `-o` or
  `--out` outside it. The `_nest` builder does this itself.
- Pass `--no-system-fonts` (or set `FIGCRAFT_NO_SYSTEM_FONTS=1`) so renders use
  the built-in fonts and look the same on every machine. Re-rendering an
  unchanged file then gives byte-identical PNGs.
- `figcraft-cli commands --filter <text>` lists the commands and their
  parameters.

Behaviours of FigCraft that the low-fi flow kit (`client/_build/`) relies on:

- **Every frame clips its children by default.** Anything that draws outside its
  own box (a focus ring drawn with an outside stroke, a shadow) is cut by the
  parent unless the parent sets `clip: false` or has padding for it. Pass
  `clip=False` to `Doc.frame` for such a group.
- **A stroke is laid out like padding.** A frame with a 1 px inside stroke has a
  content box 2 px narrower and shorter than its width and height, so a fixed-width
  child (a bar, a scroll area's content) sized from the outer width overflows by 2
  px and is clipped. Size such children from `flowkit.card_inner_width` or
  `ctx.inner_width`, never from a hard-coded number.
- **Text wraps only at spaces.** An unbroken run (masked dots, a long code) spills
  past its box instead of breaking; show it in groups separated by spaces.
- The flow kit checks all three on every frame at build time (`framecheck.py`:
  width, vertical rhythm and scroll folds), so a new screen fails the build rather
  than reaching a reviewer with one of these defects.

Two builders, two CLI versions:

- **Nest** (`python3 -B design/client/_nest/build.py`): the current client
  design. It needs `figcraft-cli` 0.19 or newer on `PATH` and runs on Linux. It
  needs only plain `python3` and the logo below.
- **Low-fi flows and foundations** (`python3 design/client/_build/build_all.py`):
  frozen. They were built with `figcraft-cli` 0.7.0 at
  `/Applications/figcraft-cli/figcraft-cli` on macOS, the path that
  `_build/runner.py` hard-codes. They are not rebuilt on Linux; a change to
  the notes text is made by hand in both the builder and its output
  (`_build/notes.py` and `client/NOTES.md`).

Prerequisites of both builders:

- Plain `python3` (3.9 or newer is enough, no packages to install). Run the
  scripts from anywhere; they do not write byte code and write only under
  `design/client/`.
- The project logo at `docs/assets/logo.png`: the one image the designs place
  (`figkit.LOGO_PATH` is `../docs/assets/logo.png`, relative to `design/`, where
  the CLI runs). Without it the welcome and unlock screens fail to build.

## Where to start

The client is designed in `client/nest/nest.figcraft`. Its README lists the
pages and the rules the screens follow; `python3 -B design/client/_nest/build.py`
rebuilds the file and its renders (`figcraft-cli` 0.19 or newer on `PATH`).

The client follows the Nest design (`design/client/nest/`). The low-fi flows
under `flows/` stay as reference until the Nest pages replace them.

<p align="center">
  <img src="./client/nest/preview/chat.png" alt="The desktop client: chats on the left, a one-to-one conversation on the right" width="860">
</p>

## Landing page

The landing page is the HTML in `landing/`. It is its own design and the one
user interface outside FigCraft; `landing/` holds the page and its assets (see
`landing/README.md`). Every other interface stays FigCraft first.

## Folder layout

One subfolder per surface; one subfolder per screen for the client:

```
design/
  README.md
  landing/                  the landing page: HTML, its own design
    index.html              (see "Landing page")
    assets/
  stickers/                 the sticker pack (vectorcraft, see stickers/NOTES.md)
  client/
    nest/                   the current client design: one file with tokens,
      nest.figcraft         components and every screen (see nest/README.md)
      preview/              the one render kept in git, shown in the project README
    _nest/                  the scripts that build nest.figcraft
    prototype/              the clickable HTML prototype the look was chosen in
    flows/<flow>/           the first, low-fidelity account flows (frozen);
      <flow>.figcraft       nest/ redraws them with the same words
    foundations/            the frozen low-fi tokens and components
    _build/                 the frozen scripts that build flows/ and foundations/
```

Renders go in a `renders/` folder next to each file. Git ignores every
`renders/` folder (`.gitignore`); rebuild them, never commit them.

Rules:

- Folder and file names are lowercase kebab-case, English (`seed-backup`, not
  `SeedBackup`). The text inside the design is the product copy (English).
- Shared pieces (colour styles, components such as buttons and inputs) live in
  `design/client/nest/nest.figcraft`; its screens use them as instances.
  FigCraft files here are standalone, with no cross-file libraries.
- A folder that starts with an underscore is tooling or shared material, not a
  surface.

## Naming and versioning of `.figcraft` files

- File name: `<surface-or-screen>.figcraft`, with no version in the name. The
  file is the current state; its history is the repository history.
- Inside the file, pages are `Tokens`, `Icons` and `Components`, then one page
  per part of the journey (`First run`, `Chat`, `Settings`, `Phone`, ...) and
  a `<part> states` page for its refusals and waits (`nest/README.md` lists
  them). Top-level frames are named `<part> / <screen>`, for example
  `Chat / conversation`; a render takes the frame name with `/` written as `_`.
- `renders/` holds only the latest set; review feedback lives with the change
  under review, not in this folder.
- Once a design has passed review, its `.figcraft` file is frozen. A later
  change is reviewed again as a new change.
- Build files with the CLI when the design is scripted
  (`figcraft-cli run <script.json> --out <file>.figcraft`) and keep the script
  next to the file, so the design can be rebuilt (`<name>.script.json`). Files
  edited by hand in the FigCraft app need no script.

## Rendering review PNGs

Review PNGs go in `design/<surface>/renders/`, named after the frame. The Nest
builder renders every page for you; to render by hand, run from `design/`:

```
# one PNG per top-level frame of a page (Chat _ conversation.png, ...)
figcraft-cli export client/nest/nest.figcraft -o client/nest/renders/ \
  --page Chat --scale 2 --no-system-fonts

# one frame
figcraft-cli export client/nest/nest.figcraft \
  -o client/nest/renders/chat-conversation.png --node "Chat / conversation" \
  --scale 2 --no-system-fonts
```

Use scale 2 for review. Keep the renders folder to what the review needs, and
delete obsolete ones.

## Review

```
.figcraft + renders
   -> feasibility: can it be built in Dioxus, desktop and mobile?
   -> security: sensitive screens only
   -> accessibility
   -> implementation, linked to the reviewed design
```

1. **Feasibility.** Can it be built in Dioxus for desktop and mobile from the
   same code? The review looks at layout, scrolling, touch target sizes,
   components that need a platform API, and the cost of anything unusual.
2. **Security**, for sensitive screens: seed display and backup, unlock,
   devices, the QUIC warning on private networks (ADR 0003), governance. The
   screen states what is at risk in plain words, no secret is shown without an
   explicit action, warnings cannot be dismissed by accident, and error text
   leaks nothing.
3. **Accessibility.** Text contrast of at least 4.5:1 (3:1 for large text
   and for UI component borders), a full keyboard path with a visible focus
   state, an order and labels that a screen reader can follow, targets of at
   least 44x44 px on mobile, and meaning never carried by colour alone.

Findings go to the designer, who fixes the design and re-renders; review repeats
until every check passes. Reviewers do not edit the design under review.

## Licensing

`.figcraft` and `.png` files cannot carry an SPDX header. `REUSE.toml` has one
annotation that covers everything under `design/` (AGPL-3.0-only, copyright
"Pigeon Swarm contributors"), so no per-file sidecars are needed. Text files in
this folder (README, scripts) are covered by the same annotation. Do not add
third-party images or fonts here unless their licence is compatible and is
recorded in `REUSE.toml`.
