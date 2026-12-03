<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Nest: the client design file

`nest.figcraft` is the working design file of the client in direction A
("Nest"), the look chosen in the HTML prototype
(`../prototype/`). Open it in FigCraft to work on it; `renders/` holds review
PNGs. Branch `design/ui-chat-1to1`, outside the board.

It is a design system, not a set of pictures:

- **Tokens** are FigCraft variables (collections `Color`, `Spacing`,
  `Radius`) and text styles. Every fill and stroke is bound to a colour
  variable and every text layer uses a text style, so changing a token changes
  the whole file. See-through colours (`teal/bg`, `orange/bg`, `danger/bg`)
  are defined from their base colour.
- **Icons** are 44 main components (`Icon/<name>`, 24 x 24, stroke 2). They
  are placed as instances and swapped through a `Glyph` property.
- **Components** are main components and component sets with variant, text,
  boolean and instance-swap properties (button, chip, avatar, left-bar slot,
  chat row, composer, message head, reaction, link card, call row, call
  button, call tile, and more). Each has a description where the rule is not
  obvious.
- **Screens** contain only instances, tokens and styles. Editing a main
  component updates every screen.

Pages: `Tokens`, `Icons`, `Components`, then one page per part of the journey:

- `First run`: welcome, I already have an account, choose a node (and a node
  that refuses new accounts), protect this device (hardware and password;
  password only with a short password), recovery seed (before, shown), check
  your notes, group did not match, how people see you, account ready.
- `Unlock and restore`: unlock (password, wrong password, no password), device
  key lost, restore (type the seed, too short, is this your account, no
  account found, recovering, done).
- `Link a device`: on the new device (code shown, expired, safety number,
  numbers differ, linking, linked) and on the existing one (scan, confirm to
  send, safety number, numbers differ, linked).
- `Contacts`: empty home, add a contact, who is this, first message, incoming
  request.
- `Chat`: conversation, attach photos, link preview, photo viewer, stickers,
  emoji.
- `Security`: chat details, verify, keys and devices, keys changed, three
  networks.
- `Calls`: calling, incoming, in a call, deafened, video, sharing your screen,
  kept small, muted, talking while muted, the microphone, hearing and camera
  menus, headset plugged in, device unplugged, no microphone, the other side
  muted, reconnecting, ended, before sharing your screen, and the voice and
  video settings page.
- `Settings`: my account, devices, device linked alert, remove a device,
  device removed, this device was removed, security and recovery, check my
  paper copy (type, right, does not match), change password (form, compromised
  ticked, confirm, replacing keys, keys changed, quick change done), if your
  seed may be exposed, my networks.
- `Phone`: welcome, chats, add a contact, conversation, stickers, chat details,
  keys changed, incoming call, call deafened, video call, call muted, the
  sound sheet of a call, voice and video settings (390 x 844).
- `Phone flows`: protect this device, recovery seed, check your notes, unlock,
  link (code shown, scan, safety number), devices.
- `First run states`, `Unlock states`, `Link states`, `Settings states`,
  `Phone states`: see the next section.

## Account flows and the approved designs

The account flows (`_nest/flows.py`) redraw the approved flows of
`design/client/flows/` in the Nest look, with the approved words taken from
`design/client/_build/strings.py`. `flows.py` draws the main path of each
flow; `states.py` draws every other approved state on the pages `First run
states`, `Unlock states`, `Link states`, `Settings states` and `Phone states`:
refusals, waits, confirmations, key store and memory faults, the interrupted
password change, the text code, the profile popover and full profile.

Not redrawn, on purpose: the "scrolled to the bottom" duplicates (a FigCraft
frame here grows with its content), the image size sheet (`PF-05`), and the
profile popover inside a community (`PF-02c`; communities are outside this
branch). On the phone the states drawn are the ones the approved mobile pages
had as their own screens, not a phone copy of every desktop state.

Two things differ from the approved flows:

- Setup has five steps, not four: "How people see you" (display name and
  username, `internal/design/username.md`) is step 5, after the seed check.
- The first-run welcome keeps the approved title, body and buttons, with two
  of the three value points as chips.

## Calls

`_nest/calls.py`. The rules the screens follow:

- **Two parts per button.** Microphone, hearing and camera each have a button
  that turns the thing on or off and a small arrow that opens its list of
  devices. Changing device never ends or pauses the call.
- **Mute and deafen.** Mute turns your microphone off. Deafen turns off what
  you hear and your microphone together. Both show on your tile, so the other
  side knows why you do not answer.
- **Noise reduction** is a switch in the microphone menu, on by default. It
  runs on the device before the sound is encrypted; nothing is sent anywhere
  to be cleaned.
- **The level meter** in the microphone menu shows what the other side gets,
  after noise reduction.
- **A device that appears or goes** during a call: a plugged-in headset is
  offered, never taken without asking; when the device in use is unplugged the
  call falls back to the system default and says so.
- **The camera menu shows a preview** that only you see until the camera is
  on.
- **Screen sharing** asks first, then the system picks the screen or window;
  a red bar stays on top while sharing.
- **On a phone** the same choices are one sheet: speaker, phone, a connected
  headset, and the noise reduction switch.
- Device names stay on the device; the other side is never told which
  microphone or camera is in use.

These screens are a proposal until the call design is fixed (calls spike, call
ADR): which noise reduction is used, and whether a platform can list and
switch devices as drawn, are open.

## A colour for every person

Page `People colours`; rule and check in
`_nest/usercolor.py`. Each device works a person's colour out from the account
identifier (bytes 0 and 1: one of 360 hues; byte 2: one of 3 tones), so the
same person has the same colour everywhere and nothing is stored or sent.
Lightness and colour strength are fixed per tone in OKLCH. The darker shade
fills an avatar without a picture; the lighter one writes the name in a chat.
The build checks all 1080 colours (white initial on the fill, the name on the
chat, panel and raised backgrounds, minimum 4.5) and stops when one fails.

Everybody sees the same colour for the same person, their own included, so a
colour can be said out loud ("the green Dani"). Nothing is shifted per device.

It is decoration, never a cue of identity: two people can share a colour or have close ones (about one pair in six has
hues within 30 degrees), and anyone can make accounts until one has a given colour. A private network's mark on a community takes its colour from the network's
identifier with the same rule, so two networks with the same first letter
still differ; pointing at the mark names the network. The screens still draw
the three sample networks with fixed colours.

Which bytes of which
identifier are used is a proposal for the spec, not a decided value. Open
point: hues near the error red are allowed; a name is never drawn where an
error is.

That is every screen of the HTML prototype. The prototype stays as the clickable reference; this file is the
source for tokens, components and screens from now on.

## Rebuilding

```
python3 -B design/client/_nest/build.py
```

It needs `figcraft-cli` 0.19 or newer on `PATH`. The script
(`nest.script.json`) is generated from `design/client/_nest/`: `tokens.py`
(values and the contrast pairs; the build stops when a pair fails),
`icons.py`, `kit.py` (the builder), `components.py`, `screens.py`. The CLI
runs confined to `design/` (it may also read `docs/assets/`), with the
built-in fonts only, and no sharing or collaboration command is used
(`design/README.md`, "Tooling and privacy").

A file edited by hand in the FigCraft app is overwritten by a rebuild. Once
hand editing starts, the file is the source and the script is retired, or the
change is made in `_nest/` first.

## Known limits

- The built-in fonts have no emoji, so a reaction's emoji is a small picture
  (`assets/emoji-*.png`, drawn from Noto Color Emoji, SIL OFL 1.1).
- After a `Glyph` swap or a variant change FigCraft resets the icon's size and
  colour; `kit.py` puts them back. In the app, set them again by hand.
- Photos, avatars and stickers come from `../prototype/assets/` (generated
  locally, stand-ins for user content).
