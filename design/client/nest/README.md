<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Nest: the client design file

`nest.figcraft` is the design file of the client ("Nest"). Open it in
FigCraft to work on it; `renders/` holds review PNGs.

It is a design system, not a set of pictures:

- **Tokens** are FigCraft variables (collections `Color`, `Spacing`,
  `Radius`) and text styles. Every fill and stroke is bound to a colour
  variable and every text layer uses a text style, so changing a token changes
  the whole file. See-through colours (`teal/bg`, `orange/bg`, `danger/bg`)
  are defined from their base colour.
- **Icons** are 46 main components (`Icon/<name>`, 24 x 24, stroke 2). They
  are placed as instances and swapped through a `Glyph` property.
- **Components** are main components and component sets with variant, text,
  boolean and instance-swap properties (button, chip, avatar, left-bar slot,
  chat row, composer, message head, reaction, link card, call row, call
  button, call tile, the not-built-yet marker, and more). Each has a description
  where the rule is not obvious.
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
  request, and the first-release frames (see "The first macOS release").
- `Chat`: conversation, attach photos, link preview, photo viewer, stickers,
  emoji, and the first-release frames (see "The first macOS release").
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
  seed may be exposed, node, my networks. The settings menu has five items:
  My account, Devices, Security and recovery, My networks and Node. "Voice
  and video" is part of the call proposal and shows only on its own page.
- `Profile`: edit your profile, picture too large, your username (and every
  refusal of a username), publish in a network (and every refusal), profile
  popover, full profile, picture sizes.
- `Phone`: welcome, chats, add a contact, conversation, stickers, chat details,
  keys changed, incoming call, call deafened, video call, call muted, the
  sound sheet of a call, voice and video settings (390 x 844).
- `Phone flows`: protect this device, recovery seed, check your notes, unlock,
  link (code shown, scan, safety number), devices.
- `First run states`, `Unlock states`, `Link states`, `Settings states`,
  `Phone states`: see the next section.

## Account flows

The account flows are in `_nest/flows.py`, which draws the main path of each flow; `states.py` draws every other state
on the pages `First run states`, `Unlock states`, `Link states`, `Settings
states`, `Profile` and `Phone states`: refusals, waits, confirmations, key store
and memory faults, the interrupted password change, the text code, the
profile popover and the full profile. Each frame has a screen id (`CA-` first run, `UL-` unlock and restore, `LN-`/`LE-` linking,
`RD-`/`DL-` devices, `SR-` security, `CP-` password, `SE-` seed exposure,
`PF-` profile, `ND-` node; `M` on the phone).

Not drawn, on purpose: the "scrolled to the bottom" duplicates (a FigCraft
frame here grows with its content) and the profile popover inside a community
(communities are outside this file). On the phone the states drawn are the
ones that have their own screen there, not a copy of every desktop state.

Setup has five steps: "How people see you" (display name and username; see the
username design) is step 5, after the seed check.

## Security rules the frames follow

The claims `SEC-01` to `SEC-52` in `NOTES.md`, section 1, bind the frames. The rules that
decide how a frame is drawn:

- **A secret is masked.** A field that takes the recovery seed (restore, check
  my paper copy) shows dots and ends in a Show control; Hide appears after Show.
  The seed never appears in clear unless the person chose Show, and no error
  repeats a character of it.
- **After a failed send, secret fields are empty** and the button waits until
  they are filled again. A local mistake (two new passwords that differ) keeps
  the fields.
- **The seed screen has no way back.** On the steps that show or check the seed
  there is no Back arrow: Cancel setup opens the stop dialog, and the dialog
  stands on an opaque backdrop with nothing behind it. A screen that cannot be
  left while it works (replacing keys) has neither Back nor Cancel.
- **The safe action comes first and has the focus** in a dialog that cannot be
  undone: Cancel in a removal or a confirmation, Keep going in the stop dialog.
- **A changed key says what is true.** The mark appears only when there is proof
  that the contact's old key signed conflicting keys, so the key may have been
  stolen or broken. Linking another device or restoring an account keeps the key and never causes it.
  A verified contact has sending paused; an unverified one gets a warning and
  can still be written to.
- **A search by name shows who is who.** Results are never preselected, each one
  says Not verified and shows its fingerprint, and no result has a badge or a
  mark next to its name. The search names the network it looks in.
- **Publishing a username is a choice per network.** Nothing is published by
  default, and a network joined later starts as not published.
- **A device with no key store keeps a banner under the title bar on every
  screen.** It cannot be closed.
- **No control on the security page changes the protection of the device.**
- **The refusal sheets** show the name of each refusal in the code as a grey
  note to developers. That name is never shown to people.
- **Accepting a request cannot be undone, and the screens say so.** The node
  does not block (ADR 0021, section 2.6.1), so nothing in the first release takes
  back the permission to write that an accepted person received. Block is drawn with
  the not-built-yet marker, and the request says "You cannot undo this".
  Delete says the person can still write to you.
- **A request with changed keys cannot be accepted until the numbers match.**
  Accept is off and Compare number is the main action; nothing else turns it on.

Where a frame goes beyond the claims: a request has a local "Not now". The
remedy sentence of a changed key ("compare the number again") is not yet
written in ADR 0025, section 10.

## The not-built-yet marker

`Todo marker` (`_nest/components.py`) shows that a part is drawn but not built.
It is an icon and the words "Not built yet", so it never relies on colour. It
has two kinds: `inline`, a small pill on or beside one control, and `panel`, a
card that covers a whole panel with one line of detail. Each has a `default`
and a keyboard `focus` state (white ring). Its text meets 4.5:1 and its ring
3:1; the pairs are in the contrast list and the build stops when one fails.
Screens place it with `components.todo(key, kind, ...)`; the key names the part
in the layer and is not shown.

The rule for every control that is not built yet:

- It shows a marker (`TodoMarker` in the client), and the control beside it does
  nothing when used.
- The code next to the marker carries a `// Not built yet: <what>` line that
  says what is missing. The line and the marker carry no tracker id.
- A part that protects the person (a row marked "security control: yes") is
  never a marker: it is built, or the flow that needs it refuses. The screen
  rules are in `docs/security/desktop-client.md`, section 3.

## The first macOS release

The first macOS client is text-only: one-to-one chat, contacts and the account
screens, with no communities, calls, photos, stickers or emoji. The older
frames of `Contacts` and `Chat` keep the full look for later releases. The
frames below are the first-release set, drawn from the same components; they
use a shell with a left bar that has only the home button, a conversation list
with text previews, and a user panel whose settings button opens a menu.

- `Contacts`, entry points: user menu (My account, Devices, Security and
  recovery, Node), username not published, publish my username, username
  published, username change refused.
- `Contacts`, adding people: add by username, add by pasting a card (with the
  card shown as a QR code and as text), card refused, username not found, who
  is this with the safety number.
- `Contacts`, people you know: contact list, contact details (not verified,
  verified, keys changed for a verified contact, keys changed for an unverified
  contact), compare numbers, numbers do not match, rename, delete,
  unreadable contact. Block is on the contact details with the marker.
- `Contacts`, message requests: message request (Accept, Not now, Block with the marker),
  request with changed keys (Accept stays off until the numbers match). Not now
  keeps the request in the list and tells the sender nothing.
- `Contacts`, refusals: one sheet each for adding a contact card, finding a
  person, comparing numbers, accepting a request and publishing a username.
  Every typed refusal has its own words and says what to do next.
- `Chat`: conversation (text only, links as plain text), older messages
  loading, delivery states (waiting to send, sent, delivered, not delivered
  with Try again), empty conversation, chat details, keys changed (verified
  contact: sending paused; unverified contact: a warning and the composer
  stays on), unreadable contact (sending refused, composer off).
- `Chat`, a contact held by username (see "Writing to a contact held by
  username"): nothing sent yet, delivery states, not delivered, send refused,
  records did not check, answered, details. The `Contacts` frame "first message"
  is drawn by the same rule.

A part that a later release builds carries the not-built-yet marker; a part
that nothing builds is not drawn. A part that protects the person is never
only a marker.

| Control | Page | Todo key | Security control |
| --- | --- | --- | --- |
| Scan a contact code with the camera | Contacts: add a contact | `contact-qr-scan` | no |
| Reset a contact that cannot be read | Contacts: contact list, unreadable contact | `contact-unreadable` | no |
| Block a contact | Contacts: contact details, message request | `contact-block` | no |
| Confirm a contact held by username | Chat: held contact, details | `held-confirm` | no |
| Profile of a contact held by username | Chat: held contact, details | `held-profile` | no |
| Use another node | Settings: node, node change | `node-change` | no |
| Join a network | Settings: my networks | `join-network` | no |

The reset is a recovery step, not the protection. The protection is the refusal:
a contact that cannot be read is treated as never verified, and sending to it
is refused (the Chat frame "unreadable contact" shows the composer off). The
contact stays listed as "Cannot be read" and has to be verified again after a
reset.

Block carries the marker in the first release, because the node cannot block
yet. A contact receives the permission to write to you when you accept, and
nothing in this release takes it back: the request says accepting cannot be
undone. Delete removes the contact from the list and says it does not stop the
person writing to you.

Not drawn in the first release, with no marker: voice and video calls, photos
and the photo viewer, link previews (a link stays plain text), stickers, emoji,
reactions, reply quotes, the typing line, unread badges, system notifications,
the "Photos, files and links" and "Notifications" rows of the details panel,
the "Voice and video" item of the settings menu, and the communities and
add-network buttons of the left bar.

## Writing to a contact held by username

A contact held by username, or by a card from an earlier session, is written
to as a request: the first message reaches the contact's introduction queue,
and the contact sees it when it opens Pigeon Swarm and chooses to accept or
ignore it. Nothing comes back before it accepts, and an ignored request is not
reported. The frames are the `Chat` frames named "held contact" and
"Contacts / first message", which shows the first message sent from the "Who is
this" sheet in the full look: one rule, the composer stays on after the first
message, and the line under it is the same as for any contact.

What the conversation shows:

- **Header and list:** the name, the chip Not verified, an initial avatar with
  no picture and no banner (the profile of a held contact is not fetched).
- **Start card:** the name and username, and "Only you and the owner of this
  username can read what happens here." The usual "Only you and Alice" is not
  used: the person was not verified.
- **A standing note above the composer**, tone info: "Alice has not written back
  yet" and "Your messages go to Alice as a request. They can accept or ignore
  it. You are not told if they ignore it." It shows only while the history holds
  no message from the contact; the first message from the contact removes it for
  good, because that message proves the contact accepted. The route of the
  contact is not the test: a contact stays held after it accepted.
- **The composer** is the normal one: placeholder "Message Alice", Send, the
  same limits. Nothing in it says the contact is unconfirmed; the note and the
  chip do.
- **Details panel:** Not verified yet, Verify Alice (the safety number, as for
  any contact), Rename, Delete. Confirm Alice and Profile carry the
  not-built-yet marker; Block keeps its own.

Send states. A held contact gets exactly the lines every contact gets. A
request nobody answers stays "Sent" under the standing note: the client shows
it as sent, never as delivered and never as failed, and the sender is not told
that it was ignored. "Not delivered" for a held contact comes only from a
reason the client can produce (it waited too long, the node could not be
reached, a device removed, an account closed), never from the lack of an
answer.

| State | Line under the message | String |
| --- | --- | --- |
| The send runs | Sending… | `SENDING` |
| No node took it yet | Waiting to send. It goes out as soon as a node is reachable. | `WAITING` |
| A node took it | Sent | `SENT` (never Delivered, read or accepted) |
| An unanswered request | Sent, with the standing note above the composer | `SENT`, `HELD_NOTE` |
| It will not go out | Not delivered. Alice may not have it. / the reason line of a normal contact (for example "It waited too long.") + Try again | `NOT_DELIVERED`, `not_delivered_why`, `TRY_AGAIN` |

Failures that stop a send before it is stored use the notes above the
composer that every contact gets (`send_fault`): Not sent (node unreachable or
refused), the conversation or the history is full, too long, nothing to send,
records did not check out, own account, device removed, busy, account closed.
For a held contact the two that can happen only here are drawn: "Your node
refused the message. Try again later." (the node limits first messages, and the
limit is not named) and "This contact's records did not check out. Nothing was
sent." A sent line and the standing note stay on screen beside them.

New strings, for `apps/client/src/model/shell/strings/chat.rs`. A name goes
into a sentence only as a `Framed` slot.

| Constant | Text | Replaces |
| --- | --- | --- |
| `HELD_NOTE` (`NamedNotice`, tone info) | title: "{name} has not written back yet"; text: "Your messages go to {name} as a request. They can accept or ignore it. You are not told if they ignore it." | `HELD_ONLY_NOTE` |
| `HELD_PRIVATE` (`&str`) | "Only you and the owner of this username can read what happens here." | used instead of `PRIVATE` for a held contact |
| `HELD_EMPTY` (`Framed`) | "Say hello. {name} gets your first message as a request." | used under the start card instead of the empty line |
| `HELD_CONFIRM` (`NotBuilt`) | what: "Confirming a contact added by username" | `HELD_ONLY` (the composer is built; the confirm is not) |
| `HELD_PROFILE` (`NotBuilt`) | what: "The profile of a contact added by username" | new |

The note, the start line and the empty line show while `Gate::HeldOnly` holds
and the history has no received message. `HELD_ONLY`, `HELD_ONLY_NOTE` and the
refusal `Gate::HeldOnly` go away: the composer is the open one. Every other
string above is an existing constant. The five constants of the table are the new ones.

Not drawn, with no marker: a "request accepted" line (nothing tells the sender).
There is no extra cap on messages before the contact answers: the outbox limit
of the library and its note (`SendFault::OutboxFull`) are the bound.

## Keyboard and focus

- **Focus is drawn for every control**: a 2 px white ring outside it, 2 px away,
  never removed. The `Components` page draws it for buttons (primary, neutral,
  ghost, danger, link), icon buttons, chat rows, person rows, menu rows,
  settings items, radio cards, segments, switches, checkboxes, fields and the
  not-built-yet marker. A text link is underlined, so it is not told apart by
  colour alone.
- **Tab order is the visual order.** In the shell: the home button, search, the
  new message button, the chat rows, the page's main action, its list, the
  details panel, then the settings button of the user panel. In settings: the
  menu items, Back to chats, then the content.
- **A dialog traps focus.** The first stop is the first field or the safest
  action. In a removal the first stop is the password; in a confirmation that
  cannot be undone the safe action comes before the red one. Esc closes a
  dialog, a popover and the full profile, a click outside closes the popover,
  and focus goes back to what opened it. The full profile also has a Close
  button.
- **Segments and menus** move with the arrow keys.
- **A not-built-yet marker is a tab stop** named "Not built yet: <name of the
  control>". The control beside it is disabled for assistive technology,
  described by the marker, and does nothing. The control and its marker are two
  siblings in a row, never one inside the other.
- **Names for icon-only controls**: User settings, Chat details, Send, New
  message, Add a contact, Close, Back, Home, Attach, Stickers, Emoji, Voice call,
  Video call, Previous and Next. Each is also shown as a tooltip.
- **A disabled button** is exempt from the contrast rule, but the sentence that
  says why it is off is full contrast text.

## Text size and window size

- Buttons, chips, the marker and segments have a minimum height and padding.
  Their labels wrap, never clip, and the text scales to 200 %.
- The smallest window is 960 x 640. The frames are drawn at 1440 x 900. Below
  1100 px wide the details panel opens over the list instead of beside it.
- A control that is only an icon is at least 36 px square on a desktop and 44 px
  on a phone.

## Sample data

Sam's account number (`4HTD 9P2K XW6M R3QA`) is the same 16 characters as the
suffix of his username (`sam#4HTD-9P2K-XW6M-R3QA`). The device name "Tablet" in
the device-linked frames is a placeholder: the name shown there must come from
data the new device cannot choose.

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

These screens are a proposal until the call design is fixed: which noise
reduction is used, and whether a platform can list and switch devices as
drawn, are open.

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

This file is the source for tokens, components and screens.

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
- Photos and avatars come from `assets/` (generated locally, stand-ins for
  user content); stickers come from the sticker pack in `design/stickers/`.
