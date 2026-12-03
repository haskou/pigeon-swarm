<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Pigeon Swarm contributors -->

# Client prototype: everything up to a 1:1 chat

High-fidelity, clickable HTML prototype of the client, from the first screen to
a 1:1 conversation with images, stickers, links and calls. It is design
material, not product code. It runs from local files only; nothing here is
uploaded anywhere.

Branch `design/ui-chat-1to1`, outside the board. Each milestone is approved
before the next one starts.

## Intent

Pigeon Swarm should feel familiar to someone who comes from Discord, and still
be its own thing: relaxed, friendly, not gamer. The cryptography is strong
(P2P, end-to-end, post-quantum) and the app must stay easy in spite of it.

## Decisions

- **Format:** HTML and CSS prototype only for these views; FigCraft is not used
  for them. The client is Dioxus, which renders HTML and CSS, so tokens and
  components carry over. The approved FigCraft flows (account, unlock, devices,
  password, profile) stay as they are and get the new look later.
- **Stickers:** the ones in `design/stickers/` are placeholders and are not
  used. New art comes from the approved icon (`docs/assets/logo.png`).
- **Icon:** approved, may not be final.

Defaults (designer's call, open to
correction at any milestone):

- **Security is calm.** The chat looks like a normal chat. One discreet cue
  says it is private; the interface speaks up only when something needs the
  user (unverified contact, new device, changed key). Technical detail lives in
  a side panel.
- **Calls:** voice, video and screen sharing are all designed.
- **Mascot with character:** the pigeon appears in empty states, welcome,
  errors and loading, and the palette comes from the icon.

Earlier decisions that still bind: dark theme only, no presence indicator, link
previews are built by the sender, copy in plain English sentence case, WCAG AA
contrast, 44 px touch targets on mobile.

## Goals, non-goals, anti-goals

- Goals: every view a person needs to go from opening the app to a full 1:1
  chat; desktop first, mobile for every key screen; one token set.
- Non-goals: communities, small groups, polls, light theme, product code.
- Anti-goals: a Discord clone in grey; a gamer look; security jargon in the
  main path; a screen that needs the manual.

## Approach

Considered: (1) continue the scripted FigCraft wireframes, (2) HTML prototype,
(3) both. Picked (2): it is what the product will be made of, it can be used
and not only looked at, and it iterates fast. Cost: two design sources until
the old flows are restyled.

## Milestones

1. **Visual direction** (`directions.html`): the chat screen in three
   directions; one is picked.
2. **Foundations:** tokens and components in the chosen direction.
3. **Shell and chat list:** rail, direct messages, start a chat, add a contact,
   empty states.
4. **Conversation:** messages, replies, reactions, composer, images, links.
5. **Stickers:** new pack made with Moss from the icon, picker, sending.
6. **Calls:** incoming, outgoing, in call, minimised, video, screen sharing.
7. **Security moments and mobile:** verification, new device, details panel;
   mobile versions of the key screens.

## Files

- `directions.html`: milestone 1. Open it in a browser; the bar at the top
  switches direction (also `#a`, `#b`, `#c` in the address).
  Chosen: direction A (Nest), as first drawn.
- `journey.html`: from first launch to a 1:1 chat, fifteen screens in direction
  A. The bar at the top steps through them (arrow keys work, `#1` to `#15`).
  Screens 1 to 3 restyle approved FigCraft screens with their words unchanged.
  It follows the designs that are decided but not built: usernames
  (`internal/design/username.md`), the structure of section 6.2 and one
  identity in several networks (`internal/design/product.md`,
  `internal/design/networks.md` 4.7), first contact through the intro queue and
  the safety number (`docs/architecture/how-it-works.md`, sections 5.4 and
  5.6).
- `networks.html`: how communities sit inside networks. Network names wrapped
  over two lines in the left bar were rejected. Options still
  open: 2 (left bar, a network mark on each community) and 3 (no left bar,
  networks as folding sections), each at home and inside a community with its
  channels (`#2`, `#2c`, `#3`, `#3c`). Dropped: folders, and one network at a
  time (people pile up communities). **Picked:
  option 2**; `journey.html` screen 14 uses it. Open point: two private
  networks with the same initial need a second cue (colour or a chosen icon).
- `chat.html`: the full conversation and calls, twelve screens in the same
  shell as `journey.html` (`#1` to `#12`): photo, reactions, link preview,
  reply, sticker, missed call, attaching photos, the sender-made link preview
  in the composer, photo viewer, sticker picker, and calls (calling, incoming,
  in a call, video, screen sharing, call kept small, deafened). Deafen is one
  button beside mute that turns off what you hear and your microphone together. Calls print "Private ·
  relayed" (relay-only by default). The call design
  itself is not fixed (calls spike, call ADR), so these screens are a proposal.
- `foundations.html`: the design guide page in direction A: colours with their
  use, the contrast table, type, spacing, corners, icons, and every piece with
  every state (buttons, fields, chips, notes, left bar, chat rows, messages,
  call controls, whole-screen empty, loading, offline and error), plus the
  rules for words.
- `contrast.py`: computes WCAG 2.1 contrast for every colour pair the
  prototype draws (see-through colours flattened on their backdrop) and exits
  with 1 when a pair is below its minimum. `foundations.html` prints its table.
  It made six colours darker (four avatar and network colours, call answer,
  call end) and gave fields their own border colour (`--border-field`).
- `mobile.html`: ten key screens at 390 x 844 (welcome, chats, add a contact,
  conversation, stickers, chat details, keys changed, incoming call, in a call
  deafened, video call). The left bar with network marks stays on the chats
  screen. The bottom tabs (Chats, Requests, You) are a proposal.
- `assets/`: sample pictures (avatars, a banner, photos) and a draft pigeon sticker
  pack (`stk-*.png`), all generated locally for this prototype. The pictures
  stand in for user content. The stickers are a first draft from the approved
  icon: the character is not yet on-model from one sticker to the next.

## Security-lead conditions applied (independent run, 2026-12-03)

- **Search in a chat:** removed. The security-lead's
  pick (a scan in memory, this chat only, no index) stays on record in case it
  comes back. "Find or start a chat" in the side column looks up contacts,
  not messages.
- **In common:** computed on the device from what the viewer already holds as a
  member; never a node lookup; never a network the viewer is not in or one
  where the contact is not published; not shown for strangers or requests; not
  styled as a trust cue.

## Still to do before this is a design guide

The design moved to FigCraft (`../nest/README.md`), which is now the source;
this prototype stays as the clickable reference of the first look. Still not
designed anywhere: a sticker pack with the character on-model from one sticker
to the next.
