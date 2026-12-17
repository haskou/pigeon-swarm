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
- `Contacts`: empty home, add a contact, who is this, first message, and the
  first-release frames (see "The first macOS release").
- `Message requests`: the side column entry, the list, one request with its
  first message, accept, delete one, delete all, an empty list, keys changed,
  and the privacy setting (see "Message requests").
- `Full history`: the notice of a full history, deleting the history of one
  chat, and how many messages each chat keeps (see "A full history").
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
  seed may be exposed, node, my networks. The settings menu has six items:
  My account, Devices, Security and recovery, Privacy, My networks and Node. "Voice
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
  back the permission to write that an accepted person received. The request
  says "You cannot undo this". Delete says the person can write again.
- **A request with changed keys cannot be accepted until the numbers match.**
  Accept is off and Compare number is the main action; nothing else turns it on.

Where a frame goes beyond the claims: the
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
  contact), compare numbers, numbers do not match, set an alias, delete,
  unreadable contact. Block is on the contact details with the marker.
- Message requests are on their own page, `Message requests` (see below), not in
  the contact list.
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
| Block a contact | Contacts: contact details | `contact-block` | no |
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
  any contact), Set alias, Delete. Confirm Alice and Profile carry the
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

## Set an alias for a contact

A contact can be given an alias that only this profile keeps. It is never
published, signed or sent: no other device of the user and no contact learns it.
The name the contact chose is untrusted text and stays reachable; the alias the
user gave leads everywhere the client names the contact. Page `Contacts`.

| Frame | What it shows |
| --- | --- |
| `Contacts / set an alias` | The dialog "Alias for Alice", with the field focused and the name the contact chose in the field. The help says only the user sees the alias and that the contact's own name stays the same. |
| `Contacts / set an alias, empty` | Save with nothing typed is refused. The field is in the error state and says "Type an alias to save." Nothing is saved. |
| `Contacts / set an alias, alias too long` | The field in the error state: "This alias is too long. Use a shorter one." |
| `Contacts / set an alias, alias not allowed` | The field in the error state: an alias cannot hold a tab, a line break or another character that does not print, and the text says to remove it. |
| `Contacts / set an alias, not saved` | The alias is fine and could not be stored. A note under the field: "The alias was not saved. Nothing was changed. Try again." The same Save tries again. |
| `Contacts / set an alias, contact not in the list` | The contact is no longer held on this device. The note says to cancel and check the contacts. |
| `Contacts / set an alias, account closed` | The account closed while the dialog was open: the shared notice of the shell, "Your account is closed. Start Pigeon Swarm again." |
| `Contacts / contact with an alias` | The chats column, the list row and the details lead with the alias; the handle stays under it, and one line under the handle says "Their own name: " and the name the contact chose. The menu rows use the alias, and a row "Remove alias" ("Shows Alice Martin again", no chevron: it acts at once) sits under "Set alias"; it shows only while an alias is set. |
| `Contacts / alias removed` | After "Remove alias": the name the contact chose shows again everywhere, the second line and the action are gone. It takes effect at once, with no confirmation, because the alias can be set again. |
| `Contacts / change an alias` | The dialog for a contact that already has an alias: the title and the help name the contact by the name it chose ("Alias for Alice Martin"), never by the alias, and the field holds the alias. |

A refusal never closes the dialog and never changes the alias. A refusal about
the text is the help of the field; a refusal about the store, the contact or the
account is a note under the field. Removing the alias is its own action, never
an empty Save: an empty Save is a refusal.

## Message requests

Page `Message requests`, drawn by `_nest/msgreq.py`. A first message from someone
who is not a contact, and not a person the user added, is a request. Requests live
in a list of their own and never mix with the chats. The user can delete one
request or all of them, and can refuse requests from people they have not added;
that setting is off by default.

How the user sees that requests exist:

- **The side column has one quiet entry**, "Message requests", under the search
  field and above the chats, with the count in words on a second line ("3 waiting",
  "None"). It has no orange count, no dot and no bold name, so it cannot be read
  as the unread count of a chat. A chat with unread messages keeps its orange
  count; a request never gets one.
- **A request gives no notification:** no system notification, no sound and no
  badge on the app icon. The page says so in one line ("You get no notification
  for requests").
- **The list is separate from the chats.** It is a page of its own, opened from
  the entry. A request leaves the list when the user accepts or deletes it. The
  list holds at most 64 requests: when a new one arrives at 64, it removes the
  oldest.

What each frame shows:

| Frame | What it shows |
| --- | --- |
| `Requests / in the side column` | A chat is open. The entry and its count sit above the chats, with no badge. |
| `Requests / list` | Three requests, each with the sender's name, account number, the first line of the message, "Not confirmed" and when it arrived. Delete all, and a link to the privacy setting. |
| `Requests / one request with its first message` | One request open: the whole first message as plain text, a note that it comes from an unconfirmed sender, Accept and Delete, and what each does. |
| `Requests / accept` | The confirmation. Cancel comes first and has the focus; Accept and add is last. It says accepting cannot be undone. |
| `Requests / accepted` | The request left the list, the count went down, and one line says the sender was added to the contacts and their messages are now in the chat. |
| `Requests / accepted, messages deleted` | The same, with a second line: how many messages from a device the person has since removed were deleted on accept (one and many forms). |
| `Requests / accept refused, history full` | Drawn on the page `Full history` (see "A full history"): accept was refused, nothing changed, and the note gives the two ways to free space. |
| `Requests / one request with several messages` | A request with 3 messages: the label says how many and that the oldest is first, and the texts scroll in a box of fixed height. A request keeps at most 61 texts. |
| `Requests / delete one` | The confirmation. It says what is removed and that the person is not told. |
| `Requests / delete all` | The confirmation, with the count in the title. |
| `Requests / request without a message` | A small frame: the panel of a request that has no message. It shows REQ_NO_TEXT where the message would be; the list row shows the same words in its first line, in grey. |
| `Requests / request with messages not kept` | A small frame: the panel of a request where the device kept some of the messages, not all (the sdk says only yes or no, never how many). REQ_NOT_KEPT shows under the text. |
| `Requests / delete all, one not deleted` | What the user sees when a request cannot be read and delete all leaves it. |
| `Requests / empty` | No requests: how they appear, and that they give no notification. |
| `Requests / keys changed` | The key of the account may have been stolen or broken: Accept is off and Compare number is the main action. |
| `Settings / privacy, refusing requests off` and `on` | The setting in Privacy, with what it does and what it does not do. |

Rules of the frames:

- **The sender is unconfirmed everywhere.** Every row, the detail panel and the
  confirmations say "Not confirmed" or "The sender is not confirmed". The chip is
  an outline, not a warning colour: a normal request is not an alarm. Nothing
  shows a picture or a banner of the sender.
- **A name from a stranger is untrusted text.** It sits on its own line, plain,
  one line only, cut at 32 characters with an ellipsis. It is never in a button,
  a dialog title or a sentence of ours: buttons and dialogs say "this request".
  The request panel puts "The sender chose this name." under it, so a name such
  as a friend's or a support team's is not read as ours. When there is no name
  (the client has one only from a verified profile it holds) the row says "No
  name" and the panel has no such line. The account number is always shown, because it
  is the one thing the sender cannot choose.
- **The first message is untrusted text too.** It is shown as plain text: no
  markup, no clickable link, no image or preview loaded. A list row shows only
  its first line, cut at 44 characters. A note under the message says so. One
  message is labelled "First message"; several are labelled "N messages, oldest
  first" and scroll inside a box of fixed height. Names and texts are isolated
  from the words around them, and their control and bidirectional characters are
  escaped, so a name cannot reorder the account number or a sentence beside it.
- **A request can have no message, or only some of its messages kept.** A request
  with no message shows REQ_NO_TEXT, in the panel and as the first line of the
  row. When the device kept only some of the messages (the library says yes or
  no, never how many) the panel shows REQ_NOT_KEPT under the text, and so does the
  page after accept. After accept, REQ_ACCEPTED ("Their messages are now in the
  chat") shows only when the request had a message, every message was kept and at
  least one of them was not deleted on accept;
  otherwise REQ_ACCEPTED_NO_TEXT shows, alone for a request with no message and
  followed by REQ_NOT_KEPT when only some were kept.
- **A cut text ends with one ellipsis.** Spaces and punctuation before the cut are
  dropped, so a row reads "gym…", never "gym.…".
- **Accept moves the messages into the chat.** It is refused, with nothing
  changed, when the message history on this device is full. Messages from a device
  that the person has since removed are deleted on accept, and the page says how
  many.
- **Delete is not a block.** The copy says what is true and no more: deleting
  removes the request and what this device kept of it, the app does not tell the
  person, and they can write again. Block stays on the contact details with the
  not-built-yet marker; requests have no block control.
- **Accept cannot be undone.** The detail panel and the confirmation both say so.
  Accept is off for a request whose key may have been stolen or broken, until the
  numbers match.
- **The setting is one switch in Privacy, off by default.** It applies to this
  device only, it does not touch people the user added on this device and did not
  delete, or the requests already in the list, and it is not a block of one
  person: it affects everyone the user has not added, and people the user
  deleted, whatever the message. Messages dropped while it is
  on cannot be recovered. No text says that nobody can know about a refusal or
  that spam stops: a node still keeps what it is sent.
- **No gender is assumed.** The copy says "this person", "the sender" and "they";
  the drawings use names and avatars only.

Strings. This table lists the constant and the English text. The Spanish text
(Spain, informal second person) of every constant is in
`design/client/_nest/msgreq_copy.py`, the one file that holds it; both languages
are in the same table there. The build prints this table with
`python3 -B design/client/_nest/msgreq.py`. `{count}`, `{when}` and `{number}` are
filled in by the client.

| Constant | English |
| --- | --- |
| `REQ_ENTRY` | Message requests |
| `REQ_ENTRY_NONE` | None |
| `REQ_ENTRY_ONE` | 1 waiting |
| `REQ_ENTRY_MANY` | {count} waiting |
| `REQ_INTRO` | These people are not in your contacts. The sender is not confirmed. |
| `REQ_NO_NOTIFY` | You get no notification for requests. Look here when you want to. |
| `REQ_NOT_CONFIRMED` | Not confirmed |
| `REQ_NO_NAME` | No name |
| `REQ_RECEIVED` | Received {when} |
| `REQ_ACCOUNT` | Account {number} |
| `REQ_FIRST_MESSAGE` | First message |
| `REQ_MESSAGE_NOTE` | This text is from an unconfirmed sender. It is shown as plain text: links do not open and nothing is loaded. |
| `REQ_ACCEPT` | Accept |
| `REQ_DELETE` | Delete |
| `REQ_DELETE_ALL` | Delete all |
| `REQ_CANCEL` | Cancel |
| `REQ_ACCEPT_HINT` | If you accept, this person can write to you and is added to your contacts. You cannot undo this. |
| `REQ_DELETE_HINT` | Deleting removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear. |
| `REQ_ACCEPT_TITLE` | Accept this request? |
| `REQ_ACCEPT_BODY` | The sender is not confirmed. If you accept, this person can write to you and is added to your contacts. You cannot undo this. |
| `REQ_ACCEPT_CONFIRM` | Accept and add |
| `REQ_ACCEPTED` | Added to your contacts. Their messages are now in the chat. |
| `REQ_ACCEPTED_NO_TEXT` | Added to your contacts. |
| `REQ_NO_TEXT` | This request has no message. |
| `REQ_NOT_KEPT` | Some messages of this request were not kept on this device. |
| `REQ_NAME_NOTE` | The sender chose this name. |
| `REQ_ACCEPTED_REMOVED_ONE` | 1 message from a device the person has since removed was deleted. |
| `REQ_ACCEPTED_REMOVED_MANY` | {count} messages from a device the person has since removed were deleted. |
| `REQ_MESSAGES_MANY` | {count} messages, oldest first |
| `REQ_MESSAGES_NOTE_MANY` | These texts are from an unconfirmed sender. They are shown as plain text: links do not open and nothing is loaded. |
| `REQ_DELETE_TITLE` | Delete this request? |
| `REQ_DELETE_BODY` | This removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear. |
| `REQ_DELETE_ALL_TITLE_ONE` | Delete the request? |
| `REQ_DELETE_ALL_TITLE_MANY` | Delete all {count} requests? |
| `REQ_DELETE_ALL_BODY_ONE` | This removes the request in the list and what this device kept of it. We do not tell the person. They can write again, and a new request may appear. |
| `REQ_DELETE_ALL_BODY_MANY` | This removes every request in the list and what this device kept of them. We do not tell anyone. Those people can write again, and new requests may appear. |
| `REQ_DELETED` | Request deleted. |
| `REQ_DELETED_ALL` | All requests deleted. |
| `REQ_UNREADABLE_TITLE_ONE` | 1 could not be deleted |
| `REQ_UNREADABLE_TITLE_MANY` | {count} could not be deleted |
| `REQ_UNREADABLE_TEXT_ONE` | This device cannot read it, so it was not deleted. |
| `REQ_UNREADABLE_TEXT_MANY` | This device cannot read them, so they were not deleted. |
| `REQ_EMPTY_TITLE` | No message requests |
| `REQ_EMPTY_TEXT` | When someone you have not added writes to you first, a request may appear here. You get no notification. |
| `REQ_KEYS_TITLE` | The key of this account may have been stolen or broken |
| `REQ_KEYS_TEXT` | Talk to the sender outside Pigeon Swarm, for example on a call you trust, and compare the number before you accept. |
| `REQ_KEYS_WAIT` | You can accept once the numbers match. |
| `REQ_COMPARE` | Compare number |
| `REQ_PRIVACY_LINK` | Privacy settings |
| `REQ_PRIVACY_HINT` | You can refuse requests from people you have not added. |
| `REQ_SETTING_PAGE` | Privacy |
| `REQ_SETTING_INTRO` | Choose who can send you a first message. |
| `REQ_SETTING_CARD` | Message requests |
| `REQ_SETTING_TITLE` | Refuse requests from people you have not added |
| `REQ_SETTING_TEXT` | When it is on, first messages from people you have not added are dropped. You cannot get them back. |
| `REQ_SETTING_OFF` | Off |
| `REQ_SETTING_ON` | On |
| `REQ_SETTING_ADDED` | People you added on this device can still write to you. |
| `REQ_SETTING_LIST` | Requests already in the list stay until you accept or delete them. |
| `REQ_SETTING_DEVICE` | This setting applies to this device. |
| `REQ_SETTING_NOT_BLOCK` | It is not a block of one person. It affects everyone you have not added, and people you deleted. |
| `REQ_SETTING_ON_NOTE` | Messages dropped now are gone. If you want to hear from someone, add that person first. |

## A full history

Page `Full history`, drawn by `_nest/history.py`. The history of a chat is kept
on this device only, inside two size bounds (one chat, and all chats together).
A bound never deletes anything to make room: at a bound a send is refused with
nothing sent and the text kept, and the acceptance of a request is refused with
nothing changed. The user gets room in two ways, both drawn here: delete the
history of one chat, or choose how many of the newest messages each chat keeps.

What each frame shows:

| Frame | What it shows |
| --- | --- |
| `History / send refused, chat full` | The conversation with the typed text still in the box. A warn notice above the composer says the chat is full, that nothing was sent and the text is still there, with two buttons: Delete the history of this chat, Choose how many messages to keep. |
| `History / send refused, history of the device full` | The same, when the whole history is full (the other bound). Deleting this chat may not be enough, so the buttons are Delete the history of a chat (opens the list of chats) and Choose how many messages to keep. |
| `Requests / accept refused, history full` | A request with its panel open. The notice says the request was not accepted, nothing changed, the request is still in the list, and gives the same two buttons as the full device. |
| `History / choose a chat` | The list of chats, opened by Delete the history of a chat. Picking one opens the confirmation for that chat. |
| `History / chat details, delete history` | The chat details panel with one new row in a group of its own: "Delete chat history", "On this device only". The usual way in. |
| `History / delete history` | The confirmation. It says what is removed, on this device only and that it cannot be undone; it shows whose chat it is (avatar and name); it says the other person keeps their own copy, is not told, and stays in the contacts. Cancel comes first and has the focus; Delete history is last. |
| `History / delete history, Spanish` | The same dialog in Spanish. Not in the Nest file (the language check keeps Spanish out of every file but the copy file): `python3 -B design/client/_nest/build.py --spanish <folder>` draws it, with the Spanish keep-fewer dialog, into a folder. |
| `History / delete history, not deleted` | The call failed with a store error: nothing was removed, try again. |
| `History / delete history, not readable` | The history of this chat does not read back: nothing was removed (the sdk clears only a counter it can read). |
| `History / history deleted` | After the deletion the chat is empty, the typed text is still in the box, and one line says the history was deleted from this device. |
| `Settings / privacy, message history` | A second card on the Privacy page: how full the history is (percent of the bound of the whole history), and two choices: Keep every message (the default) or Keep only the newest messages of each chat. |
| `Settings / privacy, message history, keep the newest` | The second choice on: a field for the number of messages each chat keeps, with its range and a line on how to free space. |
| `Settings / privacy, message history, number out of range` | A number outside 100 to 100,000, or not a whole number: the field shows the error and Save is off. |
| `Settings / privacy, keep fewer messages` | The confirmation before Save when retention is turned on or lowered: older messages in every chat are deleted from this device now, and again later; it cannot be undone. |
| `Settings / privacy, keep fewer messages, Spanish` | The same dialog in Spanish, drawn by the same command. |
| `Settings / privacy, message history saved` | After Save: each chat keeps its newest N messages. |
| `Settings / privacy, message history, keep everything saved` | After choosing Keep every message: no confirmation is needed because nothing is deleted. |
| `Settings / privacy, message history not saved` | The call failed: nothing changed, try again. |

Rules of the frames:

- **The way out is on the notice.** A refused send or accept gives two buttons
  that open the two actions; no notice leaves the user with a sentence and no
  way to act. The notice is warn, not danger: nothing is lost.
- **The two bounds say different things.** "This chat is full" has "Delete the
  history of this chat" as its first button. "The message history of this
  device is full" cannot know which chat to delete, so it opens the list.
- **The text is kept.** Both send notices say so; the client keeps the text in
  the box until the user sends it or clears it.
- **Delete says what it removes and no more.** It removes the history of one
  chat from this device only and cannot be undone. It does not say the other
  person loses anything, or that anything is deleted at a node, and it does not
  delete the contact. The name of the chat is shown in the dialog so the wrong
  chat is easy to see.
- **The retention is a count, not a time.** The library keeps the newest N
  messages of each chat, N from 100 to 100,000, or nothing is deleted on its
  own (the default). The frames show no preset and no unit of time. Turning it
  on or lowering N deletes older messages at once, so those two actions ask for
  confirmation; raising N or turning it off deletes nothing and does not.
- **The confirmation cannot say how many messages go.** The library gives the
  size of the history in bytes only, not a count of messages, so the dialog
  names the number the user typed, never a count to be deleted.
- **The retention is honest about its limit.** A chat with a message still
  waiting to be sent is not cleaned until it is sent, and a number above what a
  chat holds frees nothing; both are said in the frames.
- **A full history can also lose a received message.** The usage card says a
  message you receive may not be kept. There is no frame for the received case
  yet (see the open questions of the card).
- **Plain numbers, not units.** The space card shows a percent of the bound.
  Numbers are formatted by the client for the language (1,000 and 1.000).

Strings. This table lists the constant and the English text; the Spanish text
(Spain, informal second person) is in `design/client/_nest/msgreq_copy.py`, the
one file that holds Spanish. The build prints this table with
`python3 -B design/client/_nest/history.py`. `{count}`, `{percent}`, `{min}` and
`{max}` are numbers the client fills in.

| Constant | English |
| --- | --- |
| `HIST_SEND_CHAT_TITLE` | This chat is full on this device |
| `HIST_SEND_CHAT_TEXT` | Nothing was sent. Your text is still in the box. Free some space on this device, then send it again. |
| `HIST_SEND_DEVICE_TITLE` | The message history of this device is full |
| `HIST_SEND_DEVICE_TEXT` | Nothing was sent. Your text is still in the box. Free some space by deleting the history of a chat or by keeping fewer messages, then send it again. |
| `HIST_ACCEPT_TITLE` | This request was not accepted |
| `HIST_ACCEPT_TEXT` | The message history of this device is full. Nothing changed, and the request is still in the list. Free some space, then accept it again. |
| `HIST_ACTION_DELETE_THIS` | Delete the history of this chat |
| `HIST_ACTION_DELETE_ANY` | Delete the history of a chat |
| `HIST_ACTION_KEEP` | Choose how many messages to keep |
| `HIST_MENU_TITLE` | Delete chat history |
| `HIST_MENU_SUB` | On this device only |
| `HIST_CANCEL` | Cancel |
| `HIST_DELETE_TITLE` | Delete the history of this chat? |
| `HIST_DELETE_BODY` | This removes every message of this chat from this device only. You cannot undo this. |
| `HIST_DELETE_NOTE` | The other person keeps their own copy and is not told. They stay in your contacts. |
| `HIST_DELETE_CONFIRM` | Delete history |
| `HIST_DELETE_FAILED_TITLE` | The history was not deleted |
| `HIST_DELETE_FAILED_TEXT` | Nothing was removed. Try again. |
| `HIST_DELETE_DAMAGED_TEXT` | This device cannot read the history of this chat, so nothing was removed. |
| `HIST_DELETED` | The history of this chat was deleted from this device. |
| `HIST_EMPTY` | No messages in this chat on this device. |
| `HIST_PICK_TITLE` | Delete the history of which chat? |
| `HIST_PICK_BODY` | Pick a chat. You are asked to confirm before anything is removed. This removes the history on this device only. |
| `HIST_CARD` | Message history |
| `HIST_INTRO` | Your messages are kept on this device so you can read them again. You choose how many each chat keeps. |
| `HIST_SPACE_TITLE` | Space for messages on this device |
| `HIST_SPACE_USED` | {percent}% used |
| `HIST_SPACE_TEXT` | When it is full, you cannot send messages, and a message you receive may not be kept. |
| `HIST_KEEP_ALL_TITLE` | Keep every message |
| `HIST_KEEP_ALL_TEXT` | Nothing is deleted on its own. This is the default. |
| `HIST_KEEP_NEWEST_TITLE` | Keep only the newest messages of each chat |
| `HIST_KEEP_NEWEST_TEXT` | Older messages are deleted from this device only, now and again later. You cannot get them back. |
| `HIST_KEEP_FIELD` | Messages to keep in each chat |
| `HIST_KEEP_HELP` | From {min} to {max}. A chat with fewer messages is not changed. |
| `HIST_KEEP_RANGE` | Enter a whole number from {min} to {max}. |
| `HIST_KEEP_FREE_NOTE` | To free space, pick a number below how many messages your fullest chat holds. |
| `HIST_KEEP_SAVE` | Save |
| `HIST_KEEP_SAVED` | Saved. Each chat now keeps its newest {count} messages. |
| `HIST_KEEP_ALL_SAVED` | Saved. Every message is kept. |
| `HIST_KEEP_FAILED_TITLE` | The setting was not saved |
| `HIST_KEEP_FAILED_TEXT` | Nothing changed. Try again. |
| `HIST_KEEP_TITLE` | Keep only the newest {count} messages of each chat? |
| `HIST_KEEP_BODY` | Older messages in every chat are deleted from this device now, and again later to stay within this number. You cannot undo this. |
| `HIST_KEEP_NOTE` | Nothing is deleted for the people you talk to. A chat with a message still waiting to be sent is left as it is until that message is sent. |
| `HIST_KEEP_CONFIRM` | Delete older messages |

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
