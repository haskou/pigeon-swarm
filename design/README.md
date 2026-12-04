<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Design

Every user interface of Pigeon Swarm (client screens, landing page,
documentation site) is designed in FigCraft **before** anyone writes it.
This folder holds those designs. Nothing here is product code.

The rule (user decision, 2026-10-23, "Design before code"):

1. The ux-designer makes the design in a `.figcraft` file under this folder.
2. The agents concerned review it (see [Review loop](#review-loop)).
3. The user approves it, looking at rendered PNGs.
4. Only then is the implementation card moved to Ready; its brief links the
   approved design.

The screens themselves follow the client design file (`design/client/nest/README.md`)
and are reviewed against it. Design copy is English, in plain language and sentence case, with actionable
error messages. Localisation comes later.

## Tooling and privacy

FigCraft runs locally through `figcraft-cli` (version 0.7.0, notarized). It is
registered as the local MCP server `figcraft`, confined to this folder:

```
figcraft-cli mcp \
  --automation-read-root  <repo>/design \
  --automation-write-root <repo>/design
```

Reads are allowed only inside a read or write root, writes only inside the
write root; everything else is refused. Because the roots are fixed to
`design/`, an agent writes only here.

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

- `figcraft-cli run` and `render` in 0.7.0 do not accept the `--automation-*`
  flags (only `mcp` does). Run them from inside `design/` and never point `-o`
  or `--out` outside it.
- Pass `--no-system-fonts` (or set `FIGCRAFT_NO_SYSTEM_FONTS=1`) so renders use
  the built-in fonts and look the same on every machine. Re-rendering an
  unchanged file then gives byte-identical PNGs.
- `figcraft-cli commands --filter <text>` lists the commands and their
  parameters.

Behaviours of FigCraft that the client kit (`client/_build/`) relies on, found the
hard way (PS-252):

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
- The client kit checks all three on every frame at build time (`framecheck.py`:
  width, vertical rhythm and scroll folds), so a new screen fails the build rather
  than reaching a reviewer with one of these defects.

Build prerequisites for the client designs (`python3 design/client/_build/build_all.py`):

- macOS with `figcraft-cli` at `/Applications/figcraft-cli/` (the build runs it
  from `design/` with the built-in fonts).
- Plain `python3` (3.9 or newer is enough, no packages to install). Run it from
  anywhere; the scripts do not write byte code (`sys.dont_write_bytecode`) and
  write only under `design/client/`.
- The project logo at `docs/assets/logo.png`: the one image the designs place
  (`figkit.LOGO_PATH` is `../docs/assets/logo.png`, relative to `design/`, where
  the CLI runs). Without it the welcome and unlock screens fail to build.

## Where to start

The client is designed in `client/nest/nest.figcraft`. Its README lists the
pages and the rules the screens follow; `python3 -B design/client/_nest/build.py`
rebuilds the file and its renders.

<p align="center">
  <img src="./client/nest/preview/chat.png" alt="The desktop client: chats on the left, a one-to-one conversation on the right" width="860">
</p>

## Folder layout

One subfolder per surface; one subfolder per screen for the client:

```
design/
  README.md
  landing/                  landing page (PS-206)
    landing.figcraft
    renders/
  docs-site/                documentation site
    docs-site.figcraft
    renders/
  client/
    nest/                   the current client design: one file with tokens,
      nest.figcraft         components and every screen (see nest/README.md)
      preview/              the one render kept in git, shown in the project README
      renders/
    _nest/                  the scripts that build nest.figcraft
    prototype/              the clickable HTML prototype the look was chosen in
    flows/<flow>/           the first, low-fidelity account flows; nest/ redraws
      <flow>.figcraft       them with the same words
      renders/
    _build/                 the scripts that build flows/ and foundations/
  _sample/                  pipeline example (see below)
```

Rules:

- Folder and file names are lowercase kebab-case, English (`seed-backup`, not
  `SeedBackup`). The text inside the design is the product copy (English).
- Shared pieces (colour styles, components such as buttons and inputs) live in
  `design/client/_shared/shared.figcraft` and are copied into the screens that
  use them; FigCraft files here are standalone, with no cross-file libraries.
- A folder that starts with an underscore is tooling or shared material, not a
  surface.

## Naming and versioning of `.figcraft` files

- File name: `<surface-or-screen>.figcraft`, with no version in the name. The
  file is the current state; history is the board and, once the user allows
  commits, the repository.
- Inside the file, one page per state set: `Default`, `States` (hover, focus,
  disabled, error), `Mobile`, `Desktop`. Top-level frames are named
  `<screen> / <variant>`, for example `Unlock / error`.
- `renders/` holds only the latest set; the reviewer's feedback and the
  revision number live in the card notes (`./kw note`).
- A design that the user approved is marked on its card; the `.figcraft` file
  is then frozen. A change after approval is a new card and a new approval.
- Build files with the CLI when the design is scripted
  (`figcraft-cli run <script.json> --out <file>.figcraft`) and keep the script
  next to the file, so the design can be rebuilt (`<name>.script.json`). Files
  edited by hand in the FigCraft app need no script.

## Rendering review PNGs

Review PNGs go in `design/<surface>/renders/`, named after the frame:

```
# whole first page
figcraft-cli render design/landing/landing.figcraft \
  -o design/landing/renders/landing.png --scale 2 --no-system-fonts

# one PNG per top-level frame (Home.png, Unlock.png, ...)
figcraft-cli export design/client/unlock/unlock.figcraft \
  -o design/client/unlock/renders/ --scale 2 --no-system-fonts

# one frame
figcraft-cli export design/client/unlock/unlock.figcraft \
  -o design/client/unlock/renders/unlock-error.png --node "Unlock / error" \
  --scale 2 --no-system-fonts
```

Use scale 2 for review. Keep the renders folder to what the reviewers and the
user need, and delete obsolete ones.

## Review loop

```
ux-designer: .figcraft + renders
   -> client-engineer: feasible in Dioxus, desktop and mobile?
   -> security-lead: only for sensitive screens
   -> accessibility check
   -> user approves the PNGs
   -> implementation card Ready (brief links the approved design)
```

1. **Feasibility (client-engineer).** Can it be built in Dioxus for desktop and
   mobile from the same code? Looks at layout, scrolling, touch target sizes,
   components that need a platform API, and the cost of anything unusual.
2. **Security (security-lead)** for sensitive screens: seed display and backup,
   unlock, devices, the QUIC warning on private networks (ADR 0003),
   governance. Checks that the screen states what is at risk in plain words,
   that no secret is shown without an explicit action, that warnings are not
   dismissible by accident, and that error text leaks nothing.
3. **Accessibility check.** Text contrast of at least 4.5:1 (3:1 for large text
   and for UI component borders), full keyboard path with a visible focus
   state, order and labels that a screen reader can follow, targets of at
   least 44x44 px on mobile, and meaning never carried by colour alone.
4. **User approval.** The producer sends the PNGs to the user. A screen needs
   the approval before its implementation card is moved to Ready.

Reviewers write their findings on the card (`./kw note` or the review
decision). The ux-designer fixes the design and re-renders; the loop repeats
until all reviews pass. A reviewer never edits the design under review.

## Licensing

`.figcraft` and `.png` files cannot carry an SPDX header. `REUSE.toml` has one
annotation that covers everything under `design/` (AGPL-3.0-only, copyright
"Pigeon Swarm contributors"), so no per-file sidecars are needed. Text files in
this folder (README, scripts) are covered by the same annotation. Do not add
third-party images or fonts here without a licence entry in
`docs/assets.md` (once it exists); nothing from Blue Archive.

## Example: `_sample/`

`_sample/` is kept as documented example tooling. It proves the pipeline and
shows how to script a component:

```
cd design/_sample
figcraft-cli run card.script.json --out card.figcraft --no-system-fonts
figcraft-cli render card.figcraft -o renders/card.png --scale 2 --no-system-fonts
```

It is not a product screen and is never implemented.
