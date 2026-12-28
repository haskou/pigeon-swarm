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
- `Restore in a new folder`: what the app says in the place of a restore when the
  profile folder already has an account, on Linux and on a Mac.
- `Link a device`: on the new device (code shown, expired, safety number,
  numbers differ, linking, linked) and on the existing one (scan, confirm to
  send, safety number, numbers differ, linked).
- `Contacts`: empty home, add a contact, who is this, first message, and the
  first-release frames (see "The first macOS release").
- `Message requests`: the side column entry, the list, one request with its
  first message, accept, delete one, delete all, an empty list, keys changed,
  and the privacy setting (see "Message requests").
- `Full history`: the notice of a full history, also for a received message that was not saved, deleting the history of one
  chat, and how many messages each chat keeps (see "A full history").
- `Device notices`: every change to the devices of the own account, the answers,
  the bar over the open app, the unlock and the screen of a removed device, and
  notices that cannot be read (see "Notices about the devices of the own
  account").
- `Contact devices`: the line in a chat when a device of the contact was
  removed or added (see "A device of a contact was removed or added").
- `Not official`: the chip at an account that is not verified and calls itself like
  the app or a reserved name.
- `New messages`: the count in the list of chats, the line in a chat and the way
  back to the newest message (see "New messages in a chat"); and a very long
  message (see "A message that is too long to draw at once").
- `Chat`: conversation, attach photos, link preview, photo viewer, stickers,
  emoji, the first-release frames (see "The first macOS release"), deleting a
  message that still waits (see "Deleting a message that still waits"), and
  messages that are paused (see "A message that is paused"), and the causes of a
  message that did not go through (see "A message or an add that did not go
  through").
- `Security`: chat details, verify, keys and devices, keys changed, three
  networks.
- `Calls`: calling, incoming, in a call, deafened, video, sharing your screen,
  kept small, muted, talking while muted, the microphone, hearing and camera
  menus, headset plugged in, device unplugged, no microphone, the other side
  muted, reconnecting, ended, before sharing your screen, and the voice and
  video settings page.
- `Settings`: devices, device linked alert, remove a device,
  device removed, this device was removed, replacing the keys (a later design:
  compromised ticked, confirm, replacing keys, keys changed), if your seed may be
  exposed, my networks. The settings menu has six items:
  My account, Devices, Security and recovery, Privacy, My networks and Nodes. "Voice
  and video" is part of the call proposal and shows only on its own page.
- `Security and recovery`: the page on each protection level, also a level that
  is not known and an account with no number held; check my paper copy.
- `Change password`: the form, every refusal, the change while it runs, its three
  ends, the unlock after a change that is not confirmed, and the page for an
  account that may be compromised.
- `Nodes`: the entry node and the other saved nodes, the node of the account that
  cannot be read, the question before a saved node is removed, removed, not removed.
- `Profile`: profile popover, full profile, picture sizes.
- `Account and username`: my account, edit your profile, your username, every
  help text, the questions, the ends, waiting and renewal, every answer of the node.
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
`PF-` profile, `ND-` node, `DN-` device notices; `M` on the phone).

Not drawn, on purpose: the "scrolled to the bottom" duplicates (a FigCraft
frame here grows with its content) and the profile popover inside a community
(communities are outside this file). On the phone the states drawn are the
ones that have their own screen there, not a copy of every desktop state.

Setup has five steps: "How people see you" (display name and username; see the
username design) is step 5, after the seed check.

### The seed and its check letters

The seed is 16 groups of 4 characters. After each group comes its check letter,
a letter or a digit, in a small box of its own (`CA-17`, `CA-18`, `CA-24`,
`CAM-05`). The box and the gap set it apart, not a colour. A screen reader says
the group and then "check letter" and the character. The letter is the one the
library gives; the client never works it out.

- One line above the groups says what the letters are for: they help find a
  copying mistake. No text says that they make the seed stronger or that they
  repair a mistake.
- "Check your notes" takes the 4 characters of the group (`CA-21`), or these and
  the check letter (`CA-21b`). With anything else Check stays off. If such
  an answer is submitted all the same, the field is empty again and its help says
  what to type (`CA-20b`). Nothing is checked, so the seed is not lost.
- Restore and "Check my paper copy" take the 16 groups with all the check
  letters or with none.

The Spanish text is in `design/client/_nest/msgreq_copy.py`. The two texts whose names
start with `restore-` are older, and the app is right: its restore says
`first-run-restore-body` and `first-run-restore-seed-placeholder`.

| Message | English |
| --- | --- |
| `first-run-existing-restore-text` | Use the 16 groups you wrote down when you made your account, with or without the check letters. Choose this if you no longer have another device. |
| `first-run-seed-gate-point-paper` | Have a pen and paper ready. You will write down 16 groups of 4 characters, each with its check letter. The seed works with or without these letters. |
| `first-run-seed-check-letters` | The letter or digit in the box after each group is its check letter. Write it down too: it helps find a copying mistake. The seed works with or without these letters. |
| `first-run-seed-screen-reader-text` | Each group is spoken one character at a time and then its check letter, saying zero and letter o, one and letter l. Check that nobody can hear it and that nothing is recording. |
| `first-run-spoken-check-letter` | check letter |
| `first-run-check-answer-help` | Type the 4 letters or digits of the group. You can add its check letter or leave it out. Capital letters are fine. |
| `first-run-check-answer-placeholder` | 4 or 5 characters |
| `first-run-check-answer-malformed` | That was not a whole group, so nothing was checked. Type its 4 letters or digits, with or without its check letter. |
| `restore-seed-body` | Type or paste the 16 groups you wrote down, with all their check letters or with none. Spaces, dashes and capital letters are fine. |
| `restore-seed-placeholder` | 16 groups |

### Security and recovery, and the check of the paper copy

The page has five parts: the password, how this device is protected, the
recovery seed and account number, devices, and what to do if the account may be
exposed (`SR-01`, `SR-03`, `SR-04`). `_nest/security_pages.py` draws them.

- The level is the verified protection of the open profile. A level that is not
  known says so (`SR-04b`) and never takes the words of another level.
- With no account number held, a sentence takes its place (`SR-04c`). The
  number is never guessed.
- The card "If your account may be exposed" has a small button, "I think my
  account was compromised", under its text and in a form of its own that sends
  nothing. It opens `CP-15`, which says how to make a new account. The button
  changes nothing by itself.
- Nothing on the page adds a password, turns it off or leads to a guide that is
  not built. A device with no password (`SR-02`) is a later design: the app
  has none today.
- "Check my paper copy" has one secret field for the whole seed (`SR-05`,
  `SR-06`). "Check" is off while the field is empty, and it says "Checking" and
  is off while the check runs (`SR-06b`). Back works all the time.
- After every answer the field is empty and has the focus. The person types the
  whole seed again, never one group.
- The right seed gives the number of this account (`SR-08`, `SR-08b` with no
  number held). The title speaks of the seed that was typed and not of the
  paper, because a pasted seed gets the same answer.
- Another seed (`SR-09`) says that the account number differs and never where.
- A check letter that does not fit names its group (`SR-07b`, `SR-07c`). It is
  found in the typed text alone, before anything is compared, and the text says
  so. It never says that the paper is wrong.
- A text that cannot be a seed gets one sentence for every cause (`SR-07`).
- A check that did not run (`SR-07d`) is not a match and not another seed.

| Message | English |
| --- | --- |
| `security-intro` | Keep your account safe, and know how to get it back. |
| `security-password-change` | Change password |
| `security-password-text` | You type your password each time you open Pigeon Swarm. A new password applies to this device only. |
| `security-protection-title` | How this device is protected |
| `security-hardware-text` | A key in this computer's security chip protects your data, so it cannot be opened on another computer. A password adds a second lock. |
| `security-unknown-text` | Pigeon Swarm could not tell how the key of this device is protected. It may depend on your password alone. Use a long password. |
| `security-system-login-text` | Programs running as you can read that key. Keep your system login strong so others cannot use your account on this computer. |
| `security-password-only-text` | No hardware or system key store protects this account. Your password is the only thing that protects your data on this device. |
| `security-capture` | Pigeon Swarm blocks screenshots and screen recordings of itself where your system allows it, and this cannot be turned off. On Linux and on the web it cannot block them. |
| `security-seed-title` | Recovery seed and account number |
| `security-seed-once` | A recovery seed is shown only once, when the account is created. It is the only way to get your account back if you lose all your devices, and it cannot be shown again. We cannot recover it for you, and nobody else can. |
| `security-seed-paper` | Keep your paper copy somewhere safe and offline. Anyone who sees it can take over your account. |
| `security-account-number` | Account number |
| `security-check-open` | Check my paper copy |
| `security-devices-text` | Removing a device does not lock out someone who already unlocked it. Only a new account with a new seed protects you. It does not stop them using the old one. |
| `security-devices-open` | Manage devices |
| `security-exposed-title` | If your account may be exposed |
| `security-exposed-text` | If someone may have seen your recovery seed, or you do not know a device that has your account, changing your password does not help. Only a new account with a new seed protects you. It does not stop them using the old one. |
| `security-check-title` | Check your paper copy |
| `security-check-body` | Type all 16 groups from your paper, with the check letters if you wrote them down. Spaces, dashes and capital letters are fine. Nothing is changed and nothing leaves this device. |
| `security-check-label` | Recovery seed |
| `security-check-placeholder` | 16 groups |
| `security-check-show` | Show recovery seed |
| `security-check-busy` | Checking |
| `security-check-right-title` | The seed you typed is right |
| `security-check-right-text` | The seed you typed gives the account number below, the same as this account. It was cleared from this screen. |
| `security-check-right-no-number` | The seed you typed belongs to this account. It was cleared from this screen. |
| `security-check-other-title` | That is not the seed of this account |
| `security-check-other-text` | The seed you typed gives a different account number. Look at your paper copy and type the seed again. Nothing was changed, and the seed you typed was cleared. If you left out the check letters, type them too: most slips are then named by their group. |
| `security-check-group` | The check letter does not fit in group { $groups }. Look at that group on your paper, then type the whole seed again. Nothing was compared with your account. |
| `security-check-groups` | The check letter does not fit in groups { $groups }. Look at those groups on your paper, then type the whole seed again. Nothing was compared with your account. |
| `security-check-no-seed` | That cannot be a recovery seed. A seed has 16 groups of 4 letters or digits. Type the check letter after every group, or leave all of them out. |
| `security-check-not-run-title` | The copy was not checked |
| `security-check-not-run-text` | The seed you typed was cleared. Type it again. |

### A new password for this device

`_nest/password_pages.py` draws the screens. They change the password and nothing
else. Replacing the keys (`CP-02` to `CP-05`, `CP-09` to `CP-12b`) is a later
design.

- The form has three secret fields (`CP-01`). After a submit that started a
  change all three are empty and a line says so. After a refusal of the client
  they stay, masked, but for the repeated one at a space at an end (`CP-08` to
  `CP-08d`). The pictures of these states, and of the same ones when the
  password is set for the first time (`CA`), still show empty fields and the
  older sentences: the words win.
- A wrong current password has the sentence of the unlock under its field
  (`CP-07`). Memory, key store and device key have the notices of the unlock
  (`CP-07b` to `CP-07f`).
- The change runs on when the person leaves the page. Its page (`CP-13`) and the
  card "Password" (`CP-13b`) say that it runs. There is no value and no time.
  When it ended meanwhile, the card says the title of the result, and "Change
  password" opens the result.
- There are three ends: done (`CP-06`), nothing was changed (`CP-07g`) and not
  confirmed (`CP-14`). An error that the client does not know is "not confirmed",
  because the change may have been written.
- "Not confirmed" has one text in four places: the page, the closed account
  (`CP-14b`, with no "Done"), over the chats (`CP-14c`) and the unlock (`CP-16`).
  On the unlock it stays through wrong tries (`CP-16b`).
- "I think my account was compromised" is a button below the form and in a form
  of its own, so it sends no password. Its page (`CP-15`) says when a new password
  helps and when it does not. The texts under its line are the ones of the guide for
  an exposed seed. The page opens from two places, this one and the page "Security and
  recovery" (`SR-01`), and Back returns to the one that opened it.

| Message | English |
| --- | --- |
| `password-title` | Change password |
| `password-body` | Choose a new password for this device. Your recovery seed does not change. |
| `password-current` | Current password |
| `password-new` | New password |
| `password-repeat` | Repeat new password |
| `password-show-current` | Show current password |
| `password-show-new` | Show new password |
| `password-cleared` | Your passwords were cleared. Type all three again. |
| `password-compromised-open` | I think my account was compromised |
| `password-busy-title` | Changing your password |
| `password-busy-text` | If Pigeon Swarm closes now, try your new password first. If it does not open, use your old one. |
| `password-busy-card` | Your password is being changed. |
| `password-done-title` | Your password was changed |
| `password-done-text` | Use your new password the next time you open Pigeon Swarm. Your keys were not replaced, and your other devices keep their own passwords. |
| `password-done-old-copy` | An older copy of the files of this device, for example a backup, may still open with your old password. |
| `password-unsure-title` | Your password may have changed |
| `password-unsure-text` | Pigeon Swarm could not confirm the change. Try your new password first. If it does not open, use your old one. |
| `password-not-changed-title` | This try did not change your password |
| `password-not-changed-text` | Wait a moment, then try again. If it fails again, close Pigeon Swarm and open it again. |
| `password-compromised-title` | If you think your account was compromised |
| `password-compromised-copied` | If someone copied the files of this device and knows your old password, a new password does not help. The copy still opens with the old one, and your recovery seed is inside. |
| `password-compromised-keys` | Pigeon Swarm cannot replace the keys of this device yet. |
| `password-compromised-seen` | If someone only saw your password and could not copy these files, go back and change it now. |

### A removal of a device that is not finished

`RD-07` is the devices page while a removal still waits: the text stands between the sentence of the page and
the list. It is plain text of the page. It has no box, no mark, no button, no time and no count, and nothing on
another page shows it. It is read when the page opens and again by itself, and it goes when nothing waits.
The texts are `REMOVAL_WAITS` in `design/client/_nest/msgreq_copy.py`. One is drawn at a time; when several
things wait, it is the first of this table. The last of these is not about a removal: a removal is finished when
the node took the new key.

| Message | Cause | English |
| --- | --- | --- |
| `shell-devices-removal-refused` | The node refused the new key. | Removing a device is not finished. Your node did not accept the new key of your inbox. Until it does, the removed device can still leave messages in this inbox. Pigeon Swarm tries again by itself while it is open. |
| `shell-devices-removal-local` | This device could not read or write. | Removing a device is not finished. Pigeon Swarm could not read or save data on this device. Check that this device has free space. It tries again by itself while it is open. |
| `shell-devices-removal-no-answer` | The node gave no answer, or has no room now. | Removing a device is not finished. This device has not been able to change the key of your inbox at your node yet. Until it does, the removed device can still leave messages in this inbox. Pigeon Swarm tries again by itself while it is open. |
| `shell-devices-removal-messages` | Messages to contacts wait. | The inbox of this device is new or has changed. Some contacts have not been told yet, so their messages can take longer to arrive. Pigeon Swarm tries again by itself while it is open. |

No text says how long it takes, that all is safe, that the removed device cannot read messages, or that it can
no longer leave any. It is not a live region: a screen reader meets it before the list.

### The page Nodes and a saved node that is removed

`_nest/nodes_pages.py` draws the page `Nodes` (`ND-01`) and one action on it: a
saved node that is not the entry node can be removed (`ND-07`).

- **Which rows have a button.** The card "Other saved nodes" lists the nodes of the
  settings file except the node of the account, which is read from the encrypted
  profile. With no other saved node the card is not there. When the node of the
  account is not known (`ND-01b`), the rows stay and no row has a button.
- **The question.** "Keep the node" is first and has the focus. Escape, the close
  button and the backdrop mean the same. It says what stops (the check at each
  start), what does not change, what the removal does not undo (the owner of the
  node may already have seen when and from where the app was started), and that
  messages which are still sent to that node can be read only by using it again.
- **Removed** is said only after the file was written. The row is gone, and the
  focus goes to the title of the page.
- **Not removed** (`ND-07c`): the list stays as it was and the focus goes back to
  the button of the same row. When the last other node goes, the node of the account
  takes its place in the file; an address that the file refuses is "not removed" too,
  and that text does not blame the folder (`ND-07d`).
- **A fifth node** (`ND-05i`) is not saved: a file lists at most four, and none is
  dropped to make room. The form for another entry node says it and stays open. When no node can be
  removed (`ND-01b`), it says to use one of the four (`ND-05j`).
- Every row has the same visible word, "Remove". The spoken name has the name of the
  node. A name comes from a file, so it is drawn as text only.

| Key | English text |
| --- | --- |
| `shell-nodes-listed-title` | Other saved nodes |
| `shell-nodes-listed-text` | These nodes are saved on this device, and none of them is your entry node. You can remove the ones you do not use. |
| `shell-nodes-listed-locked` | You cannot remove a node now, because Pigeon Swarm does not know which one your account uses. |
| `shell-nodes-remove` | Remove |
| `shell-nodes-remove-named` | Remove { $name } |
| `shell-nodes-remove-title` | Remove this node? |
| `shell-nodes-remove-text` | From the next start, Pigeon Swarm does not check this node. Your account and the messages on this device do not change. Nothing is deleted on the node. |
| `shell-nodes-remove-seen` | The owner of this node may already have seen when and from which internet address you started Pigeon Swarm. Removing it does not undo that. |
| `shell-nodes-remove-again` | If your contacts still send messages to this node, you can read them only if you use it again. For that you need its name and port, and you have to compare its ID again. |
| `shell-nodes-remove-keep` | Keep the node |
| `shell-nodes-removed-title` | Node removed |
| `shell-nodes-removed-text` | From the next start, Pigeon Swarm does not check { $name }. |
| `shell-nodes-not-removed-title` | The node was not removed |
| `shell-nodes-not-removed-text` | Pigeon Swarm could not write the settings file of this profile. Check that the profile folder is yours and closed to other users, then try again. |
| `shell-nodes-switching-text` | Your account cannot move to another node yet. Before Pigeon Swarm saves a node, it asks that node for your account, so its owner can see that someone asked for it and from which internet address. If you do change node, messages from your contacts can keep going to your old node, which keeps them only for a limited time: switch back to read them. Switching deletes nothing on this device. Pigeon Swarm still checks your old node once at each start, so its owner can see when and from which internet address you start it. After you switch, you can remove the old node on this page. |
| `shell-nodes-full-title` | Four nodes are already saved |
| `shell-nodes-full-text` | Go back to the list and remove one, then save this one. |
| `shell-nodes-full-locked` | Four nodes are already saved on this device. Use one of them. |
| `shell-nodes-not-removed-refused-text` | Nothing was changed. |

### A node that does not have the account

`_nest/node_account.py` draws what happens when the person picks an entry node
that says it does not have the account. The words are signed and stand in one
group, so that the refusal and the question can go away together when an account
can be published on a second node.

- **The ask** (`ND-08b`) starts with "Save and use this node" and writes nothing.
  Only that button is off, and it says "Checking the node". A text above the
  buttons says what is asked, for how long, and that nothing is saved. It shows
  only while the ask runs, and it is the same in the question about a new ID
  (`ND-08d`) and in the step after an unlock (`ND-08e`). "Back", "Cancel" and "Keep
  the saved ID" work the whole time and end the ask; an answer that comes later is
  dropped. `ND-08d` shows the end of each ID; the app shows the whole IDs.
  "Check the node" never asks for the account.
  In a low window the text moves the buttons down, so the page scrolls once to
  the end of them when the ask starts. Nothing lies over the page.
- **Not checked** (`ND-08c`). Every answer that cannot be used has the same words.
  They never say that the node does not have the account. The note about the
  current node stays, because a later save is possible.
- **Refused** (`ND-09`): the node says it does not have the account, and a node
  that has it still serves. The form stays open with the typed address, which is
  not marked as wrong. The note about the current node is left out while the
  refusal shows, and comes back when the person edits the address or checks again.
- In both cases the button that was pressed is gone, so the notice takes the
  focus and is read first, as for a node that could not be saved.
- **The question** (`ND-10`): no node that has the account serves. The first
  sentence says why, in one of three forms (`ND-10`, `ND-10c`, `ND-10d`); the rest
  is the same: two paragraphs that always show together, above the box. "Cancel" has the
  focus, and Escape, the close button and the backdrop mean the same. "Use this node anyway" is off until the box is ticked
  (`ND-10b`). The box starts empty each time the question opens. The node is named
  by the name and port in the box at the top, never in the title or a button.
- When the node of the account was set up again (`ND-10d`), this question follows
  the one about the new ID and takes its place. Only one question is open.
- In a small window the head and the foot of the question stay and its body
  scrolls (`ND-10e`, `ND-10f`). "Cancel" has the focus and is at the end, so without this
  the question would open with its title out of sight.
- In a very low window (`ND-10g`, 320 px) the whole question scrolls, with its title
  and its buttons, because a body between a fixed head and foot has no room. It
  opens at its title: the focus on "Cancel" alone would scroll it to its end.
- **The notice** (`ND-11`) is in the row at the top of every page while the node of
  the account says that it does not have it. No page and no dialog covers it and
  it cannot be closed. Its button opens the page `Nodes`; on that page the button is
  not there (`ND-11b`). It goes when another node is saved.
- **A node that takes no new accounts** (`ND-12`) opened no inbox. This is the
  notice of an open that failed, in the main pane, with "Try again". The notice at
  the top is not shown with it.

| Key | English text |
| --- | --- |
| `node-account-asking` | Before it saves this node, Pigeon Swarm asks this node whether it has your account. This can take up to a minute. Nothing is saved while it asks. |
| `node-account-refused-title` | This node says it does not have your account |
| `node-account-refused-text` | Nothing was changed. With this node, new people could not find you or write to you, and messages from your contacts would keep going to the node you use now. Moving an account to another node is not possible yet, so keep using the node that has it. |
| `node-account-question-title` | Use this node without your account? |
| `node-account-question-not-working` | This node says it does not have your account, and the node you use now is not working for you. If it may come back, wait for it. |
| `node-account-question-not-known` | This node says it does not have your account. If you know the node you used before, choose that one. |
| `node-account-question-neither` | This node says it does not have your account, and neither does the node you use now. |
| `node-account-question-text` | If this node takes new accounts, you can write to some of your contacts with it, but they may not see that the message is from you, and most of their answers will not reach you. If it does not, you cannot write to anyone. |
| `node-account-question-more` | New people cannot find you or write to you, and your recovery seed cannot restore your account from this node. Nothing on this device is deleted, and you can choose another node later. |
| `node-account-question-box` | I understand that most messages will not reach me |
| `node-account-question-use` | Use this node anyway |
| `node-account-unchecked-title` | Your account could not be checked |
| `node-account-unchecked-text` | Pigeon Swarm could not finish the check of your account, so it did not save the node. Try again. |
| `node-account-missing-title` | Your node says it does not have your account |
| `node-account-missing-text` | New people cannot find you or write to you through this node, and messages from your contacts may not reach you. If the node you used before still works, choose it again in Settings, Nodes. |
| `node-account-closed-title` | Your node takes no new accounts |
| `node-account-closed-text` | It did not open an inbox for you, so you cannot send or receive messages. Ask its owner, or choose the node that has your account in Settings, Nodes. |

### A restore next to an account that is already there

`_nest/restore_pages.py` draws one screen, `UL-22` on Linux and `UL-22b` on a Mac.
"Restore from seed" leads to it when the profile folder holds account data, damaged
or not, or cannot be read.

- The app does not restore there. It asks for no seed, no node and no password, and it
  writes nothing in the folder.
- The screen shows one line for the system the app runs on. Only the path in it is
  translated. The line is a constant with an example path in straight single quotes: it
  takes no value and never holds a path of this computer. It can be selected and copied.
- The person copies the line before the app is closed, because the screen goes with it.
- "Back" is the only button, has the focus and returns to the screen before.
- No text says that something was restored or removed, that the old folder may be
  deleted, or names an item of the key store.
- "Your account is restored" (`UL-20`) names no old profile: from the new folder the
  app knows no other one. The question that removes old data (`UL-21`) is not built. It says that a copy of
  the folder is not deleted but can stop opening (`profile-remove-copy-text`), because a folder and its copy use one key.

| Key | English text |
| --- | --- |
| `first-run-restore-folder-title` | Restore in a new profile folder |
| `first-run-restore-folder-text` | Pigeon Swarm does not restore over the data in this folder. Open a terminal, copy this line into it and change the path. Then close Pigeon Swarm and run the line: |
| `first-run-restore-folder-line-linux` | pigeon-client --profile-dir '/full/path/of/a/new-folder' |
| `first-run-restore-folder-line-macos` | open -n -a "Pigeon Swarm" --args --profile-dir '/full/path/of/a/new-folder' |
| `first-run-restore-folder-path` | Put the full path of your new folder, which starts with /, in the place of the example. Keep the quotes around it, and use no ' in the path. The folder above it must exist, and the new folder must not be inside this one. Pigeon Swarm makes the new folder itself. |
| `first-run-restore-folder-then` | Choose “I already have an account” there. From then on, that line opens the account in the new folder. |
| `first-run-restore-folder-double-click-macos` | A double click does not open it. It opens the default folder of the app, or brings the window that is already open to the front. |
| `first-run-restore-folder-double-click-linux` | A start without that line does not open it. It opens the default folder of the app. |
| `first-run-restore-folder-nothing` | If nothing opens, check that the path is a full one. |
| `first-run-restore-folder-keep` | Keep this folder. The seed does not bring back the messages and contacts that are only here. Restoring in a new folder does not remove this device from your account. |

### The own username

`_nest/username_pages.py` draws the account page (`PF-01`), the form of the profile
(`PF-06`) and the page of the username (`PF-07` to `PF-11d`).

- **The full username is the text of the library.** The app joins and splits nothing,
  and a screen reader gets it spelled. A username that is not published has no full
  form, so only the name shows. A click on the box selects the whole username, as on
  the contact card; there is no Copy button.
- **One form** has the name and who can find it. With nothing published there are two
  choices and none is picked, so nothing is published by default (`PF-08`).
- **A chip says what this device asked for.** While the node has not confirmed a change
  or a renewal is due, the only chip is "Waiting for your node". When a fault leaves the
  state not known (`PF-11b`, `PF-11c`), there is no chip.
- **Two questions come first:** to stop publishing (`PF-10`) and to change the name
  (`PF-10b`). The safe answer is first and has the focus.
- **The change can be left while it is sent** (`PF-08b`). Nothing says that it is done.
- **An answer of the node** (`PF-09` to `PF-09f`) never says that nothing was published,
  because a part may be. When the list for the name is full, the full username is already
  published, and the page behind `PF-09` shows that. A change of the name can be refused after the old one was
  withdrawn; that is `PF-09g`. "Take sam back" shows only when the library allows it.
- **Only this device renews the username**, while the app is open and unlocked. A renewal that was
  refused (`PF-08i`) is drawn only when the node no longer lists a part of it; else it is still due (`PF-08h`).
- **"No username published" speaks of this device,** because another device can have published one.

The frames of these pages:

- The form of the profile: `PF-06`, and a picture that is too large (`PF-06b`).
- The form of the username: every help text (`PF-07b`), a name that is not allowed (`PF-07c`), changed too
  recently (`PF-07e`), while it is read (`PF-07f`), it could not be read (`PF-07g`).
- After a change: published by name (`PF-08c`), with the full username only (`PF-08d`), changed (`PF-08e`), no longer
  published (`PF-08f`), the node has not confirmed it (`PF-08g`).
- The answers of the node: no room for this name (`PF-09`), no room for another change (`PF-09b`), the node is
  full (`PF-09c`), the limit of accounts (`PF-09d`), not accepted (`PF-09e`), a newer version (`PF-09f`).

| Key | English text |
| --- | --- |
| `username-title` | Your username |
| `username-intro` | People use it to find you and to add you. It does not unlock anything. |
| `username-full-label` | Your full username |
| `username-full-text` | The second part comes from your account. It is extremely hard for anyone else to get this same full username, but only the safety number proves who someone is. |
| `username-rule` | Your contacts keep you when you change it. You can change it once every 24 hours. |
| `username-by-name-text` | Anyone who searches for this name can find you. |
| `username-chip-waiting` | Waiting for your node |
| `username-save` | Save and publish |
| `username-publish` | Publish |
| `username-spoken-hash` | number sign |
| `username-spoken-dot` | dot |
| `username-spoken-underscore` | underscore |
| `username-sending-title` | Sending the change to your node |
| `username-sending-text` | Pigeon Swarm is signing your username and sending it. This can take a few seconds. |
| `username-published-title` | Your username is published |
| `username-published-by-name-text` | People who use your node can now find you by the name { $name }. |
| `username-published-full-text` | People who use your node and have your full username can now find you. |
| `username-keep-text` | Only this device renews it, while Pigeon Swarm is open and unlocked. Open the app here at least once every four weeks. If you do not, people may stop finding you until you open it again. |
| `username-renamed-title` | Your username is now { $name } |
| `username-renamed-text` | People can no longer add you with your old username, so give them the new one. Your contacts stay. |
| `username-withdrawn-title` | Your username is no longer published |
| `username-withdraw-title` | Stop publishing { $name }? |
| `username-withdraw-text` | People will no longer find you by this username. Your contacts and chats stay. You can publish it again later if your node has room for the name. |
| `username-withdraw-note` | For up to three months, someone who looks up this username may still see that it was yours and that you withdrew it. |
| `username-withdraw-keep` | Keep it published |
| `username-withdraw-confirm` | Stop publishing |
| `username-rename-title` | Change your username to { $name }? |
| `username-rename-text` | First { $name } is withdrawn, then the new username is published. If your node refuses the new one, people may not find you until you publish again. |
| `username-rename-note` | For up to three months, someone who looks up your old username may still see that it was yours and that you withdrew it. The second part of your full username stays the same. Your contacts stay. You can change your username again after 24 hours. |
| `username-rename-confirm` | Change username |
| `username-waiting-title` | Your node has not confirmed this yet |
| `username-waiting-text` | Until it does, what people find may differ from what you chose. Pigeon Swarm sends it again by itself while it is open and unlocked. If you were changing your username, open this page again later: the new one may not be published yet. |
| `username-renewing-title` | Your username is being renewed |
| `username-renewing-text` | Until your node confirms it, people may not find you by it. This happens by itself while Pigeon Swarm is open. |
| `username-renew-refused-title` | Your username was not renewed |
| `username-renew-refused-text` | Your node did not take it again, so people may no longer find you by it. Choose who can find you to publish it again. |
| `username-too-short-help` | Use at least 3 characters. |
| `username-too-long-help` | Use 24 characters or fewer. |
| `username-character-help` | Use only the letters a to z, numbers, dot and underscore. |
| `username-first-letter-help` | Start with a letter from a to z. |
| `username-ends-help` | Do not end with a dot or an underscore. |
| `username-separators-help` | Put a letter or a number between two dots or underscores. |
| `username-email-help` | A username cannot be an email address. Choose a name without @. |
| `username-phone-help` | Use 6 digits or fewer, so that nobody takes your username for a phone number. |
| `username-reserved-help` | That name is kept for Pigeon Swarm. Choose another one. |
| `username-too-soon-title` | Try again later |
| `username-too-soon-text` | Your last username was published less than 24 hours ago. You can change it in about 14 hours. This change was not made. |
| `username-refused-title` | This change did not finish |
| `username-key-full-title` | There is no room left for this name |
| `username-key-full-text` | Your node cannot list one more account named { $name }. Choose another name, or let people find you only with your full username. Your full username may already be published. |
| `username-choose-another` | Choose another name |
| `username-account-cap-title` | Your account has no room for another change |
| `username-account-cap-text` | Your node keeps a limited number of usernames for each account. Old ones keep their place for up to three months, even after you withdraw them. Try again in a few weeks. People can still add you with your contact card. |
| `username-network-full-title` | Your node has no room for more usernames right now |
| `username-network-full-text` | It cannot store more usernames at the moment. Try again later. |
| `username-node-limit-title` | Your node cannot take more accounts |
| `username-node-limit-text` | It has reached its limit of accounts. Ask the owner of the node to raise it. |
| `username-not-accepted-title` | Your node did not accept your username |
| `username-not-accepted-text` | Something in the change did not pass the checks of your node. Try again. If that does not help, ask the owner of the node. Part of the change may already be published. |
| `username-newer-held-title` | Your node has a newer version |
| `username-newer-held-text` | Another of your devices may have changed your username, or the date or time on this device is wrong. Check both, then try again. Part of the change may already be published. |
| `username-rename-stopped-title` | Your new username was not accepted |
| `username-rename-stopped-text` | { $name } is withdrawn, and your node did not take all of the new username. People may not find you until you publish again. |
| `username-take-back` | Take { $name } back |
| `username-none-title` | This device has no published username to change |
| `username-none-text` | Type a username, choose who can find you, and publish it. |
| `username-store-title` | This device could not keep the change |
| `username-store-text` | It is not known whether the change is complete. If the disk is full, free some space. Then open this page again. |
| `username-unclassified-title` | Something went wrong |
| `username-unclassified-text` | It is not known whether your username changed. Open this page again to see it, then try again. |
| `profile-display-name-limit-help` | Room for { $count } plain letters or digits. Accented letters, other alphabets and emoji take more room, so fewer fit. |
| `profile-bio-limit-help` | Up to { $count } characters. A line break counts as one, and some emoji count as several. |
| `profile-not-confirmed-title` | Your last change may not be published |
| `profile-not-confirmed-text` | What you see here is saved on this device, but your node has not confirmed it. Other people may still see your earlier profile, or none. To send it again, choose Edit profile and then Save. You do not have to change anything. |
| `username-loading` | Reading your username |
| `username-not-read-title` | Your username could not be read |
| `first-run-names-body` | You can change both names later in the settings, in My account. |
| `shell-account-handle-none` | No username published from this device |
| `shell-home-not-published-title` | No username published from this device |
| `shell-home-not-published-text` | This device has no published username. People can still add you with your contact card. |

## Security rules the frames follow

The claims `SEC-01` to `SEC-68` in `NOTES.md`, section 1, bind the frames. The rules that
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
  A notice about the own devices is the exception: its heading has the focus,
  so no key pressed by habit answers it or leaves it.
- **A changed key says what is true.** The mark appears only when there is proof
  that the contact's old key signed conflicting keys, so the key may have been
  stolen or broken. Linking another device or restoring an account keeps the key and never causes it.
  A verified contact has sending paused; an unverified one gets a warning and
  can still be written to. Both have the button "Compare number".
- **A search by name shows who is who.** Results are never preselected, each one
  says Not verified and shows its account number, and no result has a badge or a
  mark next to its name. The search names the network it looks in.
- **Publishing a username is a choice per network.** Nothing is published by
  default, and a network joined later starts as not published. The page of the
  username has the one network that the app uses today.
- **An account that the password alone protects keeps a banner under the title
  bar on every screen.** A level that is not known has a banner of its own
  (`SR-04b`). Neither can be closed.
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
  loading, delivery states (waiting to send, sent, no confirmation
  with Try again), empty conversation, chat details, keys changed (verified
  contact: sending paused; unverified contact: a warning with "Compare number"
  under it, and the composer stays on), unreadable contact (sending refused, composer off).
- `Chat`, a contact held by username (see "Writing to a contact held by
  username"): nothing sent yet, delivery states, may be lost, send refused,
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
| Keys and devices of a contact | Security: keys and devices | `keys-devices` | no |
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
reactions, reply quotes, the typing line, system notifications,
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
  username can read what happens here." The usual "Only you and
  whoever holds this account" is not used: the contact is known by the username.
- **A standing note above the composer**, tone info: "No message from this person
  on this device yet" and "Until this person accepts you, your messages arrive as
  a request, which can be accepted or ignored. You are not told if it is ignored."
  A contact added by card has it too (`Chat / empty conversation`). It shows only
  while the library says that no message of the contact was stored since the contact
  was added, and no received message is on the screen. The first message from the
  contact that is stored removes it for good: a deleted history does not bring it
  back. When the library does not know, for example for a contact from a request,
  there is no note.
  It says "on this device", because the person may have written to another device
  of this account.
- **The composer** is the normal one: placeholder "Write a message", Send, the
  same limits. Nothing in it says the contact is unconfirmed; the note and the
  chip do.
- **Details panel:** Not verified yet, Verify this person (the safety number, as for
  any contact), Set alias, Delete. Confirm Alice and Profile carry the
  not-built-yet marker; Block keeps its own.

Send states. A held contact gets exactly the lines every contact gets. A request
nobody answers says "Sent" first and, once the wait for an answer is over, "No
confirmation so far. This person may have it.": never as delivered and never as
failed, and the sender is not told that it was ignored. A message that the app
gave up for a reason of its own (it waited too long, no node could be reached,
an account closed) has the same line in orange: a node can have had a copy. "This
message couldn’t be sent." stands only under a message that no node can have
had: this device was removed from its account, or the use of its network ended
here, before the message was sealed.

| State | Line under the message | String |
| --- | --- | --- |
| The send runs | Sending… | `SENDING` |
| No node took it yet | Waiting to send. Pigeon Swarm keeps trying while it is open and unlocked. / under the newest one: Until this person answers you, only a few messages can go out. The others wait. | `WAITING`, `shell-chat-waiting-answer` |
| A node took it | Sent | `SENT` (never Delivered, read or accepted) |
| An unanswered request | Sent; once the wait is over: No confirmation so far. This person may have it. / If you send it again, it may arrive twice. + Try again. The standing note stays above the composer | `SENT`, `NO_ANSWER`, `shell-chat-partly-lost-more`, `TRY_AGAIN`, `HELD_NOTE` |
| The app gave it up | No confirmation so far. This person may have it. / the reason when it is known (for example "It waited too long.") / If you send it again, it may arrive twice. + Try again; where the button does not stand, the first two only | `NO_ANSWER`, `ended_why`, `shell-chat-partly-lost-more`, `TRY_AGAIN` |
| No node can have had it | This message couldn’t be sent. | `NOT_DELIVERED` |

Failures that stop a send before it is stored use the notes above the
composer that every contact gets (`send_fault`): Not sent (node unreachable or
refused), the conversation or the history is full, too long, nothing to send,
records did not check out, own account, device removed, busy, account closed.
For a held contact the two that can happen only here are drawn: "Not sent. A
node did not give the answer that this message needs. Try again later." (the node
limits first messages, and the limit is not named) and "This contact’s records did
not check out. Nothing was sent." A sent line and the standing note stay on screen beside them.

New strings, for `apps/client/src/model/shell/strings/chat.rs`. A name
never goes into a sentence: the text says "this person".

| Constant | Text | Replaces |
| --- | --- | --- |
| `HELD_NOTE` (`Notice`, tone info) | title: "No message from this person on this device yet"; text: "Until this person accepts you, your messages arrive as a request, which can be accepted or ignored. You are not told if it is ignored." | `HELD_ONLY_NOTE` |
| `HELD_PRIVATE` (`&str`) | "Only you and the owner of this username can read what happens here." | used instead of `PRIVATE` for a held contact |
| `HELD_EMPTY` (`&str`) | "Say hello." | the line of an empty chat, shown with the note |
| `HELD_CONFIRM` (`NotBuilt`) | what: "Confirming a contact added by username" | `HELD_ONLY` (the composer is built; the confirm is not) |
| `HELD_PROFILE` (`NotBuilt`) | what: "The profile of a contact added by username" | new |

The note and the empty line show together, by the rule of the note above. Neither
holds the name of the contact: the header has it. `HELD_ONLY`, `HELD_ONLY_NOTE` and the
refusal `Gate::HeldOnly` go away: the composer is the open one. Every other
string above is an existing constant. The five constants of the table are the new ones.

Not drawn, with no marker: a "request accepted" line (nothing tells the sender).
Before the contact answers only a few messages go out and the others wait (see
"A message or an add that did not go through"). The outbox limit of the library
and its note (`SendFault::OutboxFull`) are the bound for those that wait.

## Deleting a message that still waits

On the page `Chat`, drawn by `_nest/delete_waiting.py`. Only an own message that still waits to be sent can be deleted by itself.

| Frame | What it shows |
| --- | --- |
| `Chat / waiting message, delete` | The line "Waiting to send..." and beside it the small button Delete, in the place where "Try again" stands under a message that nobody confirmed. |
| `Chat / waiting message, delete it?` | The question. It shows the text of the message. "Keep the message" is first and has the focus. |
| `Chat / waiting message, deleted and not sent` | The text is gone and a quiet line stands in its place: the message was not sent. |
| `Chat / waiting message, deleted and may arrive` | The same place, with the alert icon: it will not be sent again, but it may have arrived or may still arrive. |
| `Chat / waiting message, not deleted, it stopped waiting` | The message stays with the state it has now, and a line says that nothing was deleted. |

Rules:

- **Only a message that waits has the button.** On any other message people would read it as "delete for everyone", and nothing can
  take back a message that a node or the contact may have. A message that still waits for one of the devices of the contact has it too.
- **The question promises nothing about the sending.** Whether something left this device is known only after the press, so the question
  says that the message may already be on its way or may have arrived. It has the same text for every message.
- **Two answers, never mixed.** "It was not sent" is drawn only when the library answers that no copy was ever prepared for sending. In every
  other case the line says that it may have arrived or may still arrive. The answer is kept with the message, so the
  line is the same after a restart.
- **The text is gone everywhere:** in the chat, in the question and in the list, where the row says `shell-chats-deleted`.
  The place and the time of the message stay.
- **The sending goes on while the question is open.** "Keep the message", Esc and Close change nothing. When the message stops waiting in that
  time, the press on Delete changes nothing and the fifth frame is shown.
- **When the call fails** with an error, the message stays and goes on waiting, and `shell-chat-delete-failed` stands under its line in the
  colour of danger, in the place that the fifth frame shows. The button stays. When no answer came, the chat is read again, and what is stored decides which line is drawn.
- **Focus.** After "Keep the message", Esc and Close it goes back to the button. After Delete the button is gone, so the focus goes to the line that came in
  (`tabindex` -1), and a screen reader reads it once. After a failed call it goes back to the button, which the line describes.
  None of this uses the status region of the chat.
- **Screen reader.** The name of the button is `shell-chat-delete-spoken`, and the waiting line is its description. The icons are hidden.

The Spanish text is in `design/client/_nest/msgreq_copy.py`. The build prints this table with
`python3 -B design/client/_nest/delete_waiting.py`.

| Message | English |
| --- | --- |
| `shell-chat-delete` | Delete |
| `shell-chat-delete-spoken` | Delete this message |
| `shell-chat-delete-title` | Delete this message? |
| `shell-chat-delete-text` | Its text is removed from this device and Pigeon Swarm stops sending it. You cannot undo this. |
| `shell-chat-delete-limit` | It may already be on its way, or may have arrived. |
| `shell-chat-delete-keep` | Keep the message |
| `shell-chat-deleted-not-sent` | Message deleted. It was not sent. |
| `shell-chat-deleted-may-arrive` | Message deleted here. It will not be sent again, but it may already have arrived or may still arrive. |
| `shell-chats-deleted` | Deleted on this device |
| `shell-chat-delete-stopped` | Nothing was deleted. This message is no longer waiting to be sent. |
| `shell-chat-delete-failed` | The message was not deleted. Try again. |

## A message that is paused

When the keys of the contact changed, Pigeon Swarm can hold a message back. On the page `Chat`, drawn by `_nest/paused.py`, and the button
in `Chat / keys changed, not verified`.

| Frame | What it shows |
| --- | --- |
| `Chat / paused messages, verified contact` | Three paused messages and the bar "Sending is paused", which has "Compare number". Only the newest paused message is orange. |
| `Chat / paused messages, contact not verified` | The warning over the composer, with "Compare number" under it. The newest message is paused for some of the places only. |
| `Chat / paused messages, in the list of chats` | The four states side by side: paused, paused for some places, waiting, and no confirmation so far. |

Rules:

- **Loud once in a chat.** The newest paused message has the alert icon, the orange line and under it what to do. Every older one keeps its
  first line, quiet, with the clock. A line never goes away, because a message with no line reads as sent. "Paused" and "paused for some of
  the places" count together: one orange line in a chat, not one for each. A message in another state changes nothing.
- **Orange, not red.** A pause needs a look. Red stays for "This message couldn’t be sent.", which is an end. A message that may be lost is orange too, because it may also have arrived.
- **One way out.** A paused message has no "Try again" and no button to compare. "Compare number" is over the composer: in the bar for a
  verified contact, and under the warning for one who is not verified. There it is small and neutral, at the left, because Send is the main
  action. It is drawn whenever the warning is drawn, with or without a paused message.
- **In the list** the row follows the newest message only, and a pause is always orange with the alert icon, because one row is one chat.
  Its words are never cut: a message with too little room beside them goes under them.
- **Not by colour alone.** The words are different in every state. The icons are hidden from a screen reader, the words are read as text, and
  the lines are no live region.
- **No promise.** No text says that the message goes out after the number was compared, because a message that waited too long still ends.

The Spanish text is in `design/client/_nest/msgreq_copy.py`. The build prints this table with
`python3 -B design/client/_nest/paused.py`.

| Message | English |
| --- | --- |
| `shell-chat-paused` | This message is paused. |
| `shell-chat-partly-paused` | This message is paused for some of the places where this person uses Pigeon Swarm. |
| `shell-chat-send-paused-text` | The keys of this contact changed. Compare the number first. |
| `shell-chats-paused` | Paused |
| `shell-chats-partly-paused` | Paused for some places |
| `shell-trust-keys-changed-title` | This person’s key may have been stolen or broken |
| `shell-trust-keys-changed-not-verified-text` | You can still write, but do not trust this chat until you have talked to this person outside Pigeon Swarm. |
| `shell-trust-hold-bar-text` | Sending is paused. Talk to this person outside Pigeon Swarm, for example on a call you trust, before you trust this chat. |
| `shell-chat-compare-number` | Compare number |

## A message or an add that did not go through

On the pages `Chat` and `Contacts`, drawn by `_nest/real_cause.py`. The app says what it knows about the cause and what to do next, and never guesses.

| Frame | What it shows |
| --- | --- |
| `Chat / waiting until this person answers`, `…, smallest window` | Nobody answered yet. Two messages wait. The newest one has a second line: only a few messages can go out until the person answers. |
| `Chat / sent again, the older one points to it` | The older message keeps its line, "No confirmation so far. This person may have it.", says that the same text is in a message below, and has no button. |
| `Chat / not sent in an earlier run, below the same text` | The app was locked or closed before the message below was sent. That one has no time, says "Not sent." and has "Try again" and "Delete message". The older one says that the same text is in a message below, and has no button. |
| `Chat / no confirmation so far, try again`, `Chat / no confirmation so far, smallest window` | The wait is over and nobody confirmed. The line is quiet. Under it: a second send may arrive twice, and "Try again". |
| `Chat / no confirmation so far, sent again`, `…, smallest window` | The older message says that the same text is in a message below and has no button. The message below waits. |
| `Chat / message too long, many characters`, `one character` | The notice over the message box says how many characters at the end do not fit. The text stays in the box. |
| `Contacts / add refused, keys changed`, `…, from a search` | An add by card and one from a search. The chip says "Keys changed" and the one way on is "Compare number". From a search, the note "Names are not unique." stays, with the text `shell-name-ask`, because the other one speaks of the time after the add. |
| `Contacts / add refused, compare the number` | The comparison, in the same dialog. |
| `Contacts / add refused, the numbers do not match`, `the account changed meanwhile` | The two answers that keep the comparison open. Nobody is added. |
| `Contacts / the numbers match, not added yet` | The chip says "Number compared". "Add this contact" is back, and only a press of it adds the person. |

Rules for a message:

- **A message that waits says the rule, not its cause.** The second line stands only while no message of the contact was stored since the contact was
  added, as the note over the message box. The app cannot know why one message waits: a node that is away looks the same as a full queue.
- **Once in a chat.** Only the newest waiting message has the second line. Every older one keeps its first line, as with paused messages. In the
  smallest window the two lines take four rows in Spanish, and under every message they would hide the messages.
- **"Try again" stands only under a message with no confirmation** that the app does not send again by itself. The words are the same for all of them. A
  request whose wait for an answer is over is quiet, because nothing says that it is lost; any other one is orange, also one to a person who
  never answered that waited too long, because it may be lost. None is red and
  none says "This message couldn’t be sent." A device that was removed from the account has no such button.
- **Of equal texts only the last one can be sent again.** When a later own message of the chat, or one below it that was not sent, has the same text,
  the older one says that the same text is in a message below, and has no button. The app reads this from the messages, so it is the same after a restart.
- **The button is under the words,** never beside them, so the words keep the whole width.
- **Not read aloud when it comes.** The lines are plain text under the message, with no live region. The icons are hidden.
- **Too long:** under "This message is too long." stands "The last character does not fit. Shorten the message, then send." or "The last
  { $count } characters do not fit. Shorten the message, then send." The number is counted once, at the press of Send.

Rules for an add that is refused because the keys of the account changed:

- **"Compare number" is drawn only when the account library names the account** that the profile holds for this card or search result. If not, the
  text `shell-add-keys-text` stands with no way on. No button deletes a record as a way out.
- **Before the add nothing says contact, verified or safe,** except the label of the button. A match says that the numbers are the same, no more, so
  its note is neutral and not green.
- **A match adds nobody.** One press of "Add this contact" makes one add with the same card or result. If the keys changed again, the first frame comes back.
- **A dialog that is taller than the window** scrolls between its title and its buttons.

The other texts of these frames are texts the app already has. The Spanish text is in `design/client/_nest/msgreq_copy.py`. The build prints this
table with `python3 -B design/client/_nest/real_cause.py`.

| Message | English |
| --- | --- |
| `shell-chat-waiting-answer` | Until this person answers you, only a few messages can go out. The others wait. |
| `shell-chat-same-text-below` | The same text is in a message below. |
| `shell-add-keys-first-text` | The key of this account may have been stolen or broken. Talk to this person outside Pigeon Swarm, for example on a call you trust, and compare the number with them. You can add them once the numbers match. |
| `shell-add-compare-intro` | Ask this person for the safety number in their app. They can read it to you or show it on a call you trust, not in a message. Type it here. |
| `shell-add-compare-mismatch-text` | This person was not added. Check each group with them and type it again. If it still does not match, do not add this account. |
| `shell-add-compare-matched` | The numbers match. This person is not added yet. |
| `shell-add-compare-changed-title` | This account changed while you were checking. |
| `shell-add-compare-changed-text` | Compare the number once more. |

## An account that calls itself official

On the page `Not official`, drawn by `_nest/not_official.py`. The chip "Not official" stands at an account that is not verified and has a name like the one of
the app or a reserved name, such as "Support". It is the chip that a search result already has for "Not verified": the same component, colour and alert icon.
All frames have the size of the smallest window, 960 x 640, and the longest names that get the chip.

| Frame | What it shows |
| --- | --- |
| `Not official / list of chats and head` | In the list the chip has a line of its own, under the number when the row has one, else under the name. The verified "Support" has no chip. In the head it stands after "Not verified"; the name gets shorter, never a chip. |
| `Not official / details`, `details, with an alias` | The chip is beside "Not verified yet". With an alias it is under the name that the account chose, and neither the alias nor its row in the list has it. |
| `Not official / a search result` | "Not verified" and "Not official" stand one under the other. Side by side they leave too little room for the account number in the smallest window. |
| `Not official / list of requests`, `a request, open` | In the list the chip is under the number, also when the list is narrow beside an open request. In the open request it is beside "Not confirmed" and goes to a second line when both do not fit. |
| `Not official / list and head of a removed device` | As in the list and in the head of an account in use. |

Rules:

- **The account number is never cut.** In a narrow row it takes two lines. The name is what ends with "…".
- **A chip is never shortened** and never only an icon.
- **No chip never means that an account is official.** The chip is a hint, and no text says the opposite.
- The chip is drawn together with the name, never after it.

The Spanish text is in `design/client/_nest/msgreq_copy.py`. The build prints this table with `python3 -B design/client/_nest/not_official.py`.

| Message | English |
| --- | --- |
| `shell-trust-chip-not-official` | Not official |

## Set an alias for a contact

A contact can be given an alias that only this profile keeps. It is never
published, signed or sent: no other device of the user and no contact learns it.
The name the contact chose is untrusted text and stays reachable; the alias the
user gave leads everywhere the client names the contact. Page `Contacts`.

Only the dialog is drawn (`Contacts / rename a contact`). The table lists the
states the app has.

| State | What it shows |
| --- | --- |
| `Contacts / set an alias` | The dialog "Set alias", with the field focused and the name the contact chose in the field. The help says that only the user sees the alias and that it changes nothing for anyone else. |
| `Contacts / set an alias, empty` | Save with nothing typed is refused. The field is in the error state and says "Type an alias to save." Nothing is saved. |
| `Contacts / set an alias, alias too long` | The field in the error state: "This alias is too long. Use a shorter one." |
| `Contacts / set an alias, alias not allowed` | The field in the error state: an alias cannot hold a tab, a line break or another character that does not print, and the text says to remove it. |
| `Contacts / set an alias, not saved` | The alias is fine and could not be stored. A note under the field: "The alias was not saved. Nothing was changed. Try again." The same Save tries again. |
| `Contacts / set an alias, contact not in the list` | The contact is no longer held on this device. The note says to cancel and check the contacts. |
| `Contacts / set an alias, account closed` | The account closed while the dialog was open: the shared notice of the shell, "Your account is closed. Start Pigeon Swarm again." |
| `Contacts / contact with an alias` | The chats column, the list row and the details lead with the alias; the handle stays under it, and one line under the handle says "Name without your alias" and the name the contact chose. The menu rows hold no name, and a row "Remove alias" ("Shows the contact without your alias", no chevron: it acts at once) sits under "Set alias"; it shows only while an alias is set. |
| `Contacts / alias removed` | After "Remove alias": the name the contact chose shows again everywhere, the second line and the action are gone. It takes effect at once, with no confirmation, because the alias can be set again. |
| `Contacts / change an alias` | The dialog for a contact that already has an alias: the title and the help are the same and hold no name, and the field holds the alias. |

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
| `Requests / delete one, history damaged` | The deletion was refused because the history of another chat does not read back. Nothing was deleted. The button is off, and no text advises a restart, because neither repairs the history. The question about many requests says the same. |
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
| `REQ_ACCEPT_HINT` | Accepting adds this person to your contacts and lets them message you. You can’t undo this decision. |
| `REQ_DELETE_HINT` | Deleting removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear. |
| `REQ_ACCEPT_TITLE` | Accept this request? |
| `REQ_ACCEPT_BODY` | It’s not confirmed who sent this request. Accepting adds them to your contacts and lets them message you. You can’t undo this decision. |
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
| `History / received message not saved, chat full` | A received message that this device could not save. "Not saved on this device" stands under it, with no time in its head. The notice above the message box says why and what it means, with the same two buttons as a refused send. |
| `History / received message not saved, history of the device full` | The same for the other bound, with its title and its buttons. |
| `History / received message not saved, chat not open` | The row of the chat says "Not saved on this device" in the place of the preview, with the alert icon. It has no time. An orange number is there only for stored messages that are new, never for this one: the first row has none, the second has 3. |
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
  message you receive may not be kept. When it happens, the message is shown
  once and three frames say so (`History / received message not saved`).
- **The notice of a received message names a cause that the library gave.** It is
  drawn only when the library says that this chat, or the whole history, is full.
  After any other failed write the line under the message stands alone.
- **It says what may be lost and promises nothing.** The message is not stored, and a
  lock or a quit clears it from the window. The device of the sender may send it once
  more, so the notice says "you may not be able to read it again". No button
  offers to save the message or to get it back. The notice holds no part of
  its text and is not stored.
- **One notice at a time.** A refused send takes the place of this notice, because
  its words are about the text in the box. This notice goes when the history was deleted or
  fewer messages are kept. The line under the message stays. Deleting the history
  of this chat takes the message off the window too, and the notice says so. It belongs to the chat of the
  sender and is never drawn over another chat.
- **The row of a chat that is not open** keeps its place in the list and says it until the chat is
  opened, also when the chat has no stored message. Its icon and its colour are the app's: no message can draw them, so a message with the same words is not taken for it.
  With no such word, a person could close the app and never learn of it. It is part of the name of the row
  and is not announced.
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
| `HIST_RECEIVED_TEXT` | A message you received is shown here but is not saved. You may not be able to read it again after you close or lock Pigeon Swarm, or delete the history of this chat. Free some space, so that the next ones can be saved. |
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

## Notices about the devices of the own account

Page `Device notices`, drawn by `_nest/notices.py`. The app shows every change to the devices of the
own account that this device did not make itself, one by one, until the person answers it. A device that
was removed from the account opens for reading only, and can delete the account data it holds. The rules
come from ADR 0027, section 2.4. The frames are for the desktop client; the phone is not drawn. Like
the rest of this file they have a dark look only.

What each frame shows:

| Frame | What it shows |
| --- | --- |
| `DN-01 a device was added` | The kind `DeviceAdded`. The whole window is one change: what happened, the fingerprint, when this device saw it, the sentence about the seed, the two answers and "Decide later". |
| `DN-01b the answers are not ready yet` | The first 700 ms of every change, compared with `DN-01`: the same places, words and sizes, and the three buttons with an outline or plain words instead of their colours. |
| `DN-02 a device was added and removed` | `DeviceAddedAndRemoved` for one device. |
| `DN-02b several devices were added and removed` | The same kind as a count: there is no fingerprint to show, and the text says so. |
| `DN-03 another device was removed` | `SiblingRemoved`. |
| `DN-04 this device was removed` | `ThisDeviceRemoved`, after the unlock. |
| `DN-05 another device may take this place` | `ThisDeviceDisplaced`. The fingerprint can be the one of either device, and the text says so. |
| `DN-06 more changes than this device can list` | `ObservationFull`. No fingerprint. |
| `DN-07 several at once, the removal first` | Four changes wait. One is drawn, the removal of this device first, with how many wait after it. |
| `DN-08 one change with two parts` | One change that added a device and may displace this one. The part about this device is the heading and the first part. One answer covers both parts, so both are drawn. |
| `DN-09 one change with many parts`, `DN-09b` in the smallest window | The parts scroll. The sentence about the seed and the answers stay in view, and the number of parts is in words. `DN-09b` shows the focus on the parts, after Tab. |
| `DN-09c many parts, this device was removed` | The same with the removal of this device among the parts: it is the heading and the first part, never below the scroll. |
| `DN-10 keyboard focus on the first answer` | The focus ring on "This was not me", the first answer in the tab order. |
| `DN-11 saving the answer` | Every button is off until the answer is stored. |
| `DN-12 the answer was not saved`, `DN-12b` not ready yet | The change stays and its buttons work again after the same 700 ms. The box with the fault moves the buttons down, so without the wait a double click could give the other answer. The guide does not open. |
| `DN-13 the list changed` | The change on screen was replaced before the answer. The next one is drawn, with one line that asks to read it. |
| `DN-14 after This was not me` | The guide for an exposed seed, opened only after the answer was stored. |
| `DN-14b opened from the link` | The same screen from the link of a notice. Back returns to the notice, which still waits. |
| `DN-15 bar over a chat`, `DN-15b` over the settings | The bar while the app is open. The draft and the open page stay as they are. |
| `DN-16 bar, cannot be read` | The list could not be read while the app is open. The app goes on under the bar. |
| `DN-17 unlock, this device was removed`, `DN-17b` with a lost draft | The unlock after the app locked because this device was removed. |
| `DN-18 removed device`, `DN-18b` with a notice that waits | The first screen of a removed device, before any chat, with the way to the messages stored on it. |
| `DN-18c removed device, the changes cannot be read` | The removal first, then a box that says there may be other changes. It does not stop the reading. |
| `DN-19 cannot be read at the unlock`, `DN-19b` reading again | The list of changes cannot be read. The start waits: "Try again" and "Lock Pigeon Swarm". |
| `DN-19c the state of this device cannot be read` | The same screen with words of its own. It wins when both cannot be read. While it reads again, "Try again" is off and keeps its words. |
| `DN-20 the chats, for reading only` | What "Read the messages on this device" opens: the chats, no chat open yet. |
| `DN-21 one chat`, `DN-21b` with a notice that waits | The history. A line of text stands where the composer was. |
| `DN-22 a message that was never delivered` | An own message that waited or failed when the device was removed. It has no "Try again" and promises no sending. |
| `DN-23 a chat with no messages`, `DN-23b` nothing is stored | The two empty cases. `DN-23b` speaks of chats and not of messages, because message requests may be stored. |
| `DN-24 the messages cannot be read` | The history of one chat could not be read. The other chats stay open to the person. |
| `DN-25 with the deletion of the account data` | `DN-18` with the offer to delete the account data on this device. |
| `DN-26 delete the account data?` | The question. "Keep it" is first and has the focus. The delete button is off, because no password is typed. |
| `DN-26b the question is not ready yet` | Its first 700 ms. |
| `DN-26c the password is typed` | The delete button works. |
| `DN-26d wrong password` | Nothing was closed and nothing deleted. The field is empty again and "Keep it" has the focus. |
| `DN-26e the account is still being sent` | This device still sends the account to another one, so the deletion is refused for now. |
| `DN-26f password not checked, key store`, `DN-26g` not enough free memory, `DN-26h` no memory was given, `DN-26i` unexpected result | The account is still open. The question stays, with the notice of the unlock for that cause under "Nothing was deleted". |
| `DN-26j device key unavailable, deletion by hand` | Without that key no password can be checked, so the field and the delete button are gone. The text says how to delete the folder by hand, and the folder is shown. |
| `DN-26k the same, folder not shown` | The name of the folder cannot be drawn as it is. Then neither the folder nor the help is there. |
| `DN-26l the same, smallest window` | `DN-26j` in 960 x 640: the text scrolls inside the dialog. |
| `DN-27 deleting` | Nothing can be pressed until the answer comes. |
| `DN-28 nothing was deleted, key store`, `DN-28c` no known reason | Refused after the account was closed and before anything was deleted. |
| `DN-28b did not finish, open elsewhere` | Another window holds the folder when what is left is deleted. |
| `DN-29 the deletion did not finish` | Files may be gone and files may be left, and the text says both. |
| `DN-30 an entry in the key store is left`, `DN-30b` a small file, `DN-30c` a damaged file | The messages are deleted and something is left: the screen names it. "Continue" is the one button and has the focus. After the deletion of `DN-32` it says `removed-stopped-left-gone` in the place of `removed-delete-left-gone`. |
| `DN-31 the end, the first screen` | The first screen of the app, with one line that says what was deleted. After the deletion of `DN-32` that line is `removed-stopped-done`. |
| `DN-32 a deletion that stopped half way`, `DN-32b` not ready yet | The start of the app in a folder with a key file and no messages. It asks before it deletes. |
| `DN-32c after Keep it` | The same words, and only "Close Pigeon Swarm". |
| `DN-33 the folder cannot be read` | At the start, or after "Try again" on `DN-28b` and `DN-29`. It offers no deletion and no new account. The restore leads to the page about a new profile folder and writes nothing. |
| `DN-33b the folder does not exist` | The folder went away after the start. Only "Close Pigeon Swarm": a folder that came back has to pass a start. |
| `DN-34 the key file cannot be used` | The key file is damaged, or another version made it, and the messages are there. No "Try again", because it gives the same answer, and no deletion, because another version may open it. |

Rules of the frames:

- **One change at a time.** The order is: a change that removed this device, then one that may displace
  it, then the oldest. "3 more changes wait after this one" is above the heading. There is no control that
  answers all of them.
- **An answer covers the whole change**, so every part is on the page. No part is folded, cut or behind a
  "show more". The parts have one order: this device removed, this device displaced, the full list, a
  device added, added and removed again, another device removed. When this device was removed or may be
  displaced, that is the heading, whatever else the change holds. The list of parts takes the focus, so
  the arrow keys scroll it. When the card is taller than the window, for example at 200 % text, the whole card scrolls.
- **Focus.** When a notice opens, or the next one replaces it, the focus goes to the heading. Enter and
  Space do nothing there, so a key pressed by habit after the password never answers. Tab then goes to the
  link, "This was not me", "I did this on another of my devices" and "Decide later". "This was not me" is
  first because a wrong press there only opens the guide, and a wrong press on the other one hides a theft.
- **A double click answers once.** The next change takes the same place, so the answers do nothing for
  700 ms after they are drawn (`DN-01b`, `DN-12b`; the cases are in `NOTES.md`, SEC-59). The change can be read at once. Nothing moves and no text or
  spinner appears; only the look of the buttons changes, with no animation. "Decide later" waits too, so
  the three buttons have one rule. The link to the guide does not wait: it stores nothing.
- **The two answers look the same:** same colour, same width. "Decide later" is a text button under a line,
  the lightest control of the card.
- **Escape does nothing in a notice,** and the notice has no close button. Escape on the screen of the
  guide is Back when the link opened it, and nothing after an answer. The close button of the window
  closes the app and stores no answer: the notice is first again at the next unlock.
- **"Decide later" stores nothing.** At the unlock it opens the app with the bar over it; from the bar it
  returns to the page the person left; on a removed device it opens `DN-18b`.
- **The bar has no close button and no timeout,** and no page, dialog or flow covers it. It is a status for
  assistive technology, read once when it appears or its number changes.
- **A removal while the app is open has no notice of its own.** The app locks at once, over any page or
  dialog, and the unlock says why (`DN-17`). The reason is kept in memory only: after a start of the app the
  unlock has no such line, and the notice comes after the password.
- **`DN-18` replaces the frame `RD-06`** ("this device was removed") in the desktop client. It names
  nothing that has no button: no new link of this device, and no deletion before it is built. `DN-25` is
  the same screen with the deletion.
- **A removed device reads and does nothing else.** `DN-20` to `DN-24` have no search, no "new message", no
  message requests, no contact details, no settings and no connection state, because each of them leads to
  an action or speaks of the network. None of them is drawn as a button that is off. The list of chats, the
  history and "Show older messages" stay. In the place of the composer there is a line of text; in the
  place of the settings there is "Lock Pigeon Swarm". When message requests are stored, or cannot be counted,
  a line under the chats says that they may be there and are not shown.
- **The line about the removal is over every page of `DN-20` to `DN-24`,** with the sentence about the seed,
  the link to the guide and "Back", which returns to `DN-18`. It cannot be closed. The bar of a notice that
  waits is above it. Escape does nothing. "Lock Pigeon Swarm" is on `DN-18` and under the chats.
- **The mark of a contact ("Verified") is the last one this device knew.** The line "Only you and this person
  can read what happens here" is not shown on a removed device: somebody else may have the seed.
- **The deletion is only on `DN-25`,** after the unlock and only when this device is known to be removed.
  The question asks for the password again. The delete button is off until one is typed. Escape and the
  close button mean "Keep it". The question says that the message requests go too, that Pigeon Swarm cannot
  bring anything back, and that the settings file stays. Enter in the password field deletes nothing: the
  deletion needs its own button.
- **A copy of the profile folder is not deleted, but it can stop opening,** because a folder and its copy use one key. `DN-26` to `DN-26i`
  and `DN-32` to `DN-32c` say it right after what is deleted (`profile-remove-copy-text`). `DN-26j` to `DN-26l` do not: the
  app can remove nothing there, and a folder that the person deletes by hand leaves the key of a copy alone.
- **A double click never deletes.** The two answers of a deletion are one under the other on the left, and
  every button that opens the question is on the right, so the second press lands on no button. The answers
  also wait 700 ms, as in a notice (`DN-26b`, `DN-32b`).
- **"Nothing was deleted" has few cases:** a password that was wrong or could not be checked
  (`DN-26d`, `DN-26f` to `DN-26j`), an account that is still being sent to another device (`DN-26e`), and a
  refusal that comes after the account was closed and before anything was touched (`DN-28`, `DN-28c`).
- **While the account is open, the question stays.** After each refusal of `DN-26d` to `DN-26i` the password
  field is empty and "Keep it" has the focus. On `DN-26j` nothing that is typed can work, so only "Keep it" is there. The unlock is never shown over an account that is still open.
  On `DN-28` and `DN-28c` the account is closed, so their one button, "Continue", opens the unlock. Every
  other answer says "The deletion did not finish".
- **The question that opens again shows its reason.** It scrolls once to its end, so "Nothing was deleted", the field and
  the button that deletes are in sight. The focus is on "Keep it", as at the first question. The question of a restore
  that cannot be finished does the same.
- **`DN-26j` scrolls inside.** Its text can be taller than the window. The title with the close button and the foot with
  "Keep it" are always in sight, and only the text between them scrolls (`DN-26l`). The scroll area can take the focus after
  "Keep it", so the arrow keys scroll it.
- **The folder on `DN-26j` is shown, never used.** It is the folder that the app opened at the start, in a box of its own
  under a label, left to right. It is never part of a sentence or of a line for a terminal, and no button opens or
  deletes it. When its name holds a character that cannot be drawn, `DN-26k` is drawn.
- **The question offers no attempt with less memory.** `DN-26g` has the words of the unlock about memory and
  not its button.
- **"Try again" on `DN-28b` and `DN-29` reads the folder again.** Messages there: the unlock. Only the key
  file there: the question `DN-32`. Nothing there: the first screen. A folder that cannot be read: `DN-33`.
  No folder: `DN-33b`. A key file that this version cannot use: `DN-34`.
- **The start of the app tells these folders apart:** nothing in it (the first screen), an account (the
  unlock), a key file without the file of the messages (`DN-32`), a key file that this version cannot use
  (`DN-34`), and one that it cannot read (`DN-33`), which it takes for none of the others. A key file without the messages can be a deletion that
  stopped half way, or messages that somebody moved away, so the app asks and never deletes by itself. It
  asks for no password there, because there may be none that opens anything. After "Keep it" the only way
  is to close the app.
- **Something left:** the screen names it and has one button, "Continue". It has no "Try again", which would
  only read the folder and delete nothing. "Continue" opens the first screen without the line of
  `DN-31`, which is only for a deletion that left nothing.
- **After the deletion of `DN-32` no text says that the messages or the account data were deleted.** Only the
  key file was there, and somebody may have moved the messages file to another folder. So `DN-30` to `DN-30c` and
  `DN-31` have words of their own for that end: `removed-stopped-left-gone` and `removed-stopped-done`.
- **After "This was not me".** `DN-14` and `DN-14b` show the whole guide for an exposed seed. `CP-15` has the same
  parts under its own texts. The app opens the guide in these three places. `SE-01` and `SEM-01` have it as a page of
  the settings and on the phone, for the links of later designs. One function, `seed_guide` in `_nest/flows.py`, draws
  all five, so they cannot differ. The guide has no button that makes an account: a new one needs a folder of its own.
  It shows the line that starts the app in a new folder, the same two messages as the page of a new profile folder
  (`first-run-restore-folder-line-linux` and `-macos`): the app draws the one of the system it runs on, and the frames
  draw the one of Linux. The four points under the line are read before the app is closed, because the page goes with
  it; so the words that close the app stand in the point that also says not to restore or link the old account.
  The phone will need other words for that part, because an app on a phone is not started with `--profile-dir`.
- **No device name.** A notice knows a kind, a fingerprint, a count and a time, and nothing that another
  device wrote. So no text of a notice comes from the network. The fingerprint is always whole, 16 symbols,
  in the code style, plain text that never opens anything.
- **The time is the clock of this device** when it saw the change, and the label says so.
- **Words that no text of these frames uses:** who or which device made the change, when it was made, that
  the account is out of danger after "I did this", that somebody lost access after "This was not me", that
  there are no changes, that messages were or were not read, that the account was deleted, or that an
  answer reaches anybody. One sentence denies such a claim and is meant to: "Your old account is not
  stopped".

Messages. The key is the id in the catalogue of the client, `{ $count }` is a number the client fills in,
and " / " separates the form for one from the form for the others. The Spanish text is in
`design/client/_nest/msgreq_copy.py`. The build prints this table with
`python3 -B design/client/_nest/notices.py`, and `build.py --spanish <folder>` draws every frame in Spanish.

| Message | English |
| --- | --- |
| `notices-added-title` | A device was added to your account |
| `notices-added-text` | An added device can send and receive messages as you. |
| `notices-added-removed-title` | A device was added to your account and removed again |
| `notices-added-removed-text` | This device saw the change only after the removal. Until the removal, that device could send and receive messages as you. |
| `notices-added-removed-many-title` | { $count } device was added to your account and removed again / { $count } devices were added to your account and removed again |
| `notices-added-removed-many-text` | This device knows only how many there were, not their fingerprints. Until the removal, an added device could send and receive messages as you. |
| `notices-sibling-title` | Another device was removed from your account |
| `notices-sibling-text` | To use that device with your account again, it has to be linked again. |
| `notices-removed-text` | It can no longer send messages or get new ones. The removal deletes nothing on this device. |
| `notices-removed-read` | Read the messages on this device |
| `notices-displaced-title` | Another device may take this device's place |
| `notices-displaced-text` | If it does, this device may no longer be able to send or receive messages for your account. The fingerprint below can be the one of the other device or of this one. |
| `notices-full-title` | There are more device changes than this device can list |
| `notices-full-text` | The list of changes on this device is full, and at least one change is missing from it. Your account may have a device that is not shown here. |
| `notices-change-title` | The devices of your account changed |
| `notices-parts` | This change has { $count } parts. Read all of them: your answer is for the whole change. |
| `notices-more` | { $count } more change waits after this one / { $count } more changes wait after this one |
| `notices-seen` | Seen on this device on |
| `notices-seed-line` | If you did not make this change, someone else has your recovery seed. |
| `notices-help-link` | What to do if your seed may be exposed |
| `notices-question` | Did you make this change? |
| `notices-not-mine` | This was not me |
| `notices-mine` | I did this on another of my devices |
| `notices-answer-note` | You cannot change your answer later. It stays on this device and changes nothing in your account. |
| `notices-later` | Decide later |
| `notices-later-note` | The notice stays and comes first again at the next unlock. |
| `notices-saving` | Saving your answer |
| `notices-not-saved-title` | Your answer was not saved |
| `notices-not-saved-text` | The notice stays until an answer is saved. Answer again. If this keeps happening, check that this device has free space. |
| `notices-changed` | The list of changes is different now. Read this one before you answer. |
| `notices-bar` | { $count } change to the devices of your account waits for your answer. / { $count } changes to the devices of your account wait for your answer. |
| `notices-bar-open` | View now |
| `notices-unreadable-title` | The changes to your devices cannot be read |
| `notices-unreadable-text` | A notice can say that a device was added to your account, or that this device was removed. Pigeon Swarm goes on only after it has read them. If this keeps happening, the data on this device may be damaged. |
| `notices-unreadable-removed-text` | There may be other changes to your devices that cannot be shown now. |
| `notices-reading` | Reading the notices |
| `notices-help-saved` | Your answer is saved on this device. |
| `notices-help-title` | If your recovery seed may be exposed |
| `notices-help-new-title` | Only a new account with a new seed protects you |
| `notices-help-new-text` | Anyone who has your recovery seed can use your account as you. Changing your password does not help: it protects only this device. Removing a device does not stop them either. |
| `notices-help-how-title` | How to make a new account |
| `notices-help-how-text` | Open a terminal, copy this line into it and change the path. Read the points under it before you run it: |
| `notices-help-how-path` | Put the full path of a new folder, which starts with /, in the place of the example. Keep the quotes around it, and use no ' in the path. The folder above it must exist. Pigeon Swarm makes the new folder itself: use no folder that has held an account. |
| `notices-help-how-new` | Close Pigeon Swarm and run the line. In the window that opens, choose “Create a new account” and write down the new seed. Do not restore or link your old account: that would use the same seed again. |
| `notices-help-how-wrong` | If that window asks you to unlock Pigeon Swarm, the folder already holds an account: close the window and use another path. If it says that it could not open the folder, or nothing opens, check the path. |
| `notices-help-how-again` | Keep the line with your path, and start Pigeon Swarm with it every time. Without it, also with a double click, Pigeon Swarm opens its usual folder, which can hold your old account. If you see “Create a new account” again, the path is not the same: close the window and check it. |
| `notices-help-old-title` | Your old account is not stopped |
| `notices-help-old-text` | Whoever has the seed can still use your old account and message your contacts as you. A new account does not change that. It gives you an identity they do not hold. |
| `notices-help-lose-title` | What you lose |
| `notices-help-lose-contacts-title` | Your contacts |
| `notices-help-lose-contacts-text` | Each contact has to accept your new account and verify it again. To them it shows as unverified until they do. |
| `notices-help-lose-username-title` | Your username |
| `notices-help-lose-username-text` | Your full username stays with your old account, and whoever has the seed can still use it. The one of your new account is different, even if you choose the same name. |
| `notices-help-lose-history-title` | Your history |
| `notices-help-lose-history-text` | No messages carry over. Your new account starts empty. |
| `notices-help-check-title` | Check each contact yourself |
| `notices-help-check-text` | Tell your contacts outside Pigeon Swarm, give them your new contact card and compare the safety number with each one. Meet each contact in person, or phone them on a number you already know. Tell them not to trust your old account any more: a message from it proves nothing, because anyone with the old seed can send it as you. Tell them not to write to it either: anyone with the old seed can receive those messages. |
| `first-run-unlock-removed-title` | This device was removed from your account. |
| `first-run-unlock-removed-text` | Unlock to see the notice. |
| `removed-read-bar` | This device was removed from your account. You can only read the messages stored on it. |
| `removed-read-status` | Reading only |
| `removed-read-pick` | Choose a chat to read it |
| `removed-read-none-title` | There are no chats on this device |
| `removed-read-none-text` | This device no longer gets new messages. |
| `removed-read-requests` | Message requests may also be stored on this device. They are not shown here. |
| `removed-state-title` | The state of this device cannot be read |
| `removed-state-text` | Pigeon Swarm cannot tell whether this device still belongs to your account. It goes on only after it has read that. If this keeps happening, the data on this device may be damaged. |
| `removed-delete-offer-title` | Account data on this device |
| `removed-delete-offer-text` | You can delete it when you no longer need to read it. |
| `removed-delete-action` | Delete the account data |
| `removed-delete-title` | Delete the account data on this device? |
| `removed-delete-body` | This deletes the messages, the message requests, the contacts and the keys of your account from this device. Pigeon Swarm cannot bring them back. |
| `removed-delete-note` | This changes nothing in your account or on your other devices. The settings file stays here. It holds your language and the address of your node. |
| `removed-delete-keep` | Keep it |
| `removed-delete-busy-title` | Deleting the account data |
| `removed-delete-busy-text` | Keep Pigeon Swarm open until this is done. |
| `removed-delete-refused-title` | Nothing was deleted |
| `removed-delete-refused-text` | Pigeon Swarm could not start the deletion. Unlock it, then try again. |
| `removed-delete-wrong-password` | Your password could not be confirmed. Type it again. |
| `removed-delete-linking-text` | This device is still sending your account to another device. Wait until that ends, then try again. It can take several minutes. |
| `removed-delete-partial-title` | The deletion did not finish |
| `removed-delete-partial-text` | Some of the account data may be gone, and some may still be on this device. Try again. If this keeps happening, check that you can change the files in the profile folder. |
| `removed-delete-left-title` | Something is left on this device |
| `removed-delete-left-gone` | The files with your messages and your contacts were deleted from this device. |
| `removed-delete-left-what` | What is left |
| `removed-delete-left-entry` | An entry of this profile may still be in the key store of this computer. It holds no messages, and it opens nothing without the deleted files. |
| `removed-delete-left-file` | A small file in the profile folder that says which key store was used. It holds no messages, and it opens nothing without the deleted files. |
| `removed-delete-left-damaged` | A damaged file in the profile folder that Pigeon Swarm cannot use. An entry of this profile may still be in the key store of this computer. Trying again does not change this. To make a new account, use another profile folder. |
| `removed-delete-done` | The account data was deleted from this device. |
| `removed-stopped-title` | The account data in this folder is incomplete |
| `removed-stopped-text` | The key file is here, but the file with the messages is not. A deletion that did not finish leaves this. If you moved the messages file away, this key file is the only one that opens it, and nothing can replace it. |
| `removed-stopped-delete` | Delete what is left |
| `removed-stopped-done` | What was left of the account in this folder was deleted. |
| `removed-stopped-left-gone` | The key file was deleted from this folder. |
| `removed-delete-lost-text` | Without that key Pigeon Swarm cannot check your password, so it cannot delete the data here. |
| `removed-delete-lost-by-hand` | You can delete it yourself. First read what you still need: after Pigeon Swarm is closed, this data may never open again. Then close Pigeon Swarm, check that the folder below holds nothing else you need, delete the whole folder and empty the trash. An entry of this profile may stay in the key store of this computer. It holds no messages, and it opens nothing without the deleted files. |
| `removed-delete-lost-folder` | Profile folder |
| `first-run-welcome-folder-missing-text` | If you moved or renamed it, put it back. Then close Pigeon Swarm and open it again. |
| `removed-key-file-title` | The key file in this folder cannot be used |
| `removed-key-file-text` | It is damaged, or another version of Pigeon Swarm made it. Without it, the messages in this folder cannot be opened. If you have a copy of the whole folder, keep it. If you used a newer version of Pigeon Swarm here, open the folder with that version. |

## A device of a contact was removed or added

Page `Contact devices`, drawn by `_nest/contact_devices.py`. When the list of a contact's devices loses
or gains a device, the chat with that contact says so. The rules come from ADR 0011, section 2.6.4, merge
list, point 6.6. The devices of the own account are another matter (the section above). An added
device is drawn when the library reports it.

| Frame | What it shows |
| --- | --- |
| `CD-01 one was removed` | The line at the end of the chat: what changed, what this device does now, and when it saw the change. The button that closes the line is not drawn in `CD-01` to `CD-03`. |
| `CD-01b a message came after the line` | A new message goes under the line. The line does not move. |
| `CD-01c no time is known` | A stored time is 0, because the clock could not be read. The sentence with the time is left out. |
| `CD-02 several were removed` | One line with the number, and the time of the last removal. |
| `CD-03 removed and added` | One line for each kind, each with its own number and time, the older one first. |
| `CD-04 closed by a button` | The small button that closes the line, "Got it". |
| `CD-04b the other line is left, keyboard focus` | The other line was closed. The focus is on the first sentence of the line that is left, not on its button. |
| `CD-04c two lines, not saved, keyboard focus` | Each line has its own button. Closing the first one failed: it stays and says so, and the focus is on that sentence. |
| `CD-05 the changes cannot be read` | A line at the end of the chat says that a device may have been removed or added. A line drawn before stays, and its button is off. |

Rules of the lines:

- **One line for each kind**, however many changes wait. The number of a removal is every removal that
  waits: the notices that name a device and the count of the notice that names none. A line for each device
  could fill the chat.
- **The number is not a total.** It counts the device keys this device learned about since the last "Got it". A
  phone that is linked again has a new key and counts again.
- **A line stands at the end of the chat** when the chat opens, or when the change is learned while the chat is
  open, so that it is seen. Later messages go under it. A change of the same kind that is learned while the
  line is there changes its number and its time in place.
- **It is quiet:** the device icon, grey text, no warning colour. Nothing has to be done about it. The list of
  chats shows no mark for it, and it gives no notification.
- **The time is the clock of this device** when it learned of the change, not when the change was made. The
  client writes it after the sentence with `shell-time-day` and `shell-time-clock`. The sentence is left out
  when any change in the number has no time (stored as 0), because the last one could then be another one.
- **The mark of the contact does not change.** The identity key of the contact is the same, so the safety
  number is the same: "Verified" stays, "Not verified" stays, and sending goes on. The line does not speak of
  it, because the same chat can hold a changed key for another reason, and that has its own warning.
- **When the changes cannot be read, the chat says so** (`CD-05`), at its end and as quiet as the other lines. It has no
  button. The app reads the changes again when it next wakes and when the chat is opened again, never on a timer. Lines
  that were drawn before stay, with their buttons off. An empty list draws nothing, so the two never look the
  same. The mark of the contact and sending do not change.
- **Words the line never uses:** the name of the contact (the head of the chat has it), who made the change or why, when it was made, which device it was, that
  messages were or were not read, that the contact is safe or in danger, how many devices there are now. It
  does not say that earlier messages are gone: they stay.

How a line ends (`CD-04`):

- **The person presses "Got it".** Nothing else closes the line: no showing, scroll, focus or timeout, no Escape,
  not leaving the chat, reading or sending a message, a lock, or closing the app. Only the deletion of the
  contact or of its request takes it away too. A line that was not closed is there again after a restart,
  with the same number and time. A closed line does not come back, and nothing keeps it.
- **Each button closes its own line,** and only the changes that were in the drawn number. The app then
  reads the list again and draws what is left, so a change learned in between stays.
- **If the closing was not saved,** the line stays and says so (`CD-04c`). The app reads the list again before the
  next press counts. If that fails too, the line of `CD-05` stands in the place of that sentence and takes the focus.
- **Keyboard.** The buttons come after the messages and before the message box, the upper line first. Enter
  and Space press them. After that the focus goes to the first sentence of the
  other line, or to the message box; after a closing that was not saved, to the sentence that says so. Enter and
  Space do nothing on a sentence. The focus never goes to a "Got it" button and never leaves a field in use.
- **Screen reader.** The button is "Got it", described by the first sentence of its line and, when it was not saved, by the
  sentence that says so too. No line is read aloud when it comes or changes, because a contact can cause it.
- **A double click closes one line.** A press counts only when it began 700 ms after the buttons last moved or
  their number last changed, as in a notice about the own devices (`NOTES.md`, SEC-59): closing the lower
  line moves the upper one into its place.

Messages. `{ $count }` is a number, and " / " separates the form for one from the form for the others. The
Spanish text is in `design/client/_nest/msgreq_copy.py`. The build prints this table with
`python3 -B design/client/_nest/contact_devices.py`.

| Message | English |
| --- | --- |
| `shell-chat-device-removed` | A device was removed from this person’s account. / { $count } devices were removed from this person’s account. |
| `shell-chat-device-removed-text` | Messages from that device are no longer accepted here. / Messages from those devices are no longer accepted here. |
| `shell-chat-device-removed-seen` | Seen on this device on / The last removal was seen on this device on |
| `shell-chat-device-added` | A device was added to this person’s account. / { $count } devices were added to this person’s account. |
| `shell-chat-device-added-seen` | Seen on this device on / The last addition was seen on this device on |
| `shell-chat-device-unread` | Pigeon Swarm could not read the changes to the devices of this person’s account. A device may have been removed or added. |
| `shell-chat-device-close` | Got it |
| `shell-chat-device-close-failed` | This was not saved, so the line stays. Try again. |

## New messages in a chat

Page `New messages`, drawn by `_nest/new_messages.py`. A message is new when this device received it and has
not shown it yet. The library counts it, on this device only (ADR 0028, section 2.10).

| Frame | What it shows |
| --- | --- |
| `NW-01 the list of chats` | An orange number on each chat with new messages, exact up to 99, then "99+". The preview is brighter. The open chat has none. |
| `NW-01b the same list, the chat not opened yet` | After a start: the numbers are there before any chat is open. |
| `NW-02 a chat opens at its end, with the line` | The chat opens at its newest message. The line "New messages" is above the first new one. |
| `NW-02b one new message` | The line has a form for one. |
| `NW-02c more new messages than the page holds` | 80 are new and the page holds 50. The person scrolled up to the first message drawn: the line is above it and says "80 new messages". |
| `NW-03 reading older ones, nothing came` | The end of the chat is out of view: a button over the end of the chat leads back to it. |
| `NW-04 reading older ones, two came` | The button says how many came, and the list has the same number. The view does not move. |
| `NW-04b the button, keyboard focus` | The button with the focus. |

Rules:

- **No number means nothing.** A chat with no number has no text beside it: nothing says "no new messages",
  "all read" or "up to date". When the list cannot be read, no number is drawn, and never a 0.
- **What has no number:** a message request, a message that could not be saved on this device, an own
  message, and a message that was deleted from this device. A message that the person opened on another
  device counts here until this device shows it. So the word is "new", never "unread" or "not read".
- **Nothing here is about the other person.** The number, the line and the button never say or suggest that the
  contact read something or is told that a message was opened. Nothing about it leaves this device.
- **When the number goes:** the chat is open and its end was in view, with the newest message drawn. The number of a
  chat that is open and scrolled up stays. A window behind another one counts as shown.
- **How the end is known.** One empty element, 1 px high, stands after the last message of the chat. The runtime
  tells the app when it comes into view or leaves it. It holds no text and is hidden from assistive
  technology. The app has no scroll listener. With no answer, or a damaged one, the number stays and no
  button is drawn.
- **The line** stands above the first new message. Its place is fixed when the chat opens, before the number goes. A
  message that comes later does not move it, and it goes when the chat is left. The form for one or for more follows
  the received messages under it.
- **More new messages than the page holds** (`NW-02c`): the line stands above the first message drawn and says how many are
  new, with `shell-chats-new-count` or, above 99, `shell-chats-new-many`. When "Show older messages" brings the first
  new one, the line moves there and says "New messages". Without it, 30 messages would lose their number and nobody would know.
- **No line** when the number and the page do not fit together. A wrong place is worse than none.
- **The button** is drawn only while the end of the chat is out of view, above the message box. A press goes
  to the end and moves the focus to the message box, or to the text that stands in its place. Above 99 it
  has the words of `shell-chats-new-many`.
- **Keyboard.** The button comes after the messages and before the message box. Enter and Space press it.
- **Screen reader.** A row of the list is read as name, number in words, state of the last own message,
  preview, time. The orange number itself is hidden, so nobody hears "three" alone. The line is plain
  text in its place. Neither the list nor the button is a live region.
- **One status region for the whole chat.** It stands beside the list of messages, never around it, takes no focus and
  holds no control. It is empty or holds one of three constant texts: `shell-chat-cut-spoken-more`,
  `shell-chat-cut-spoken-all` and `shell-chat-spoken-new`. None takes a value, so nobody else chooses a word
  that is read aloud. No other text may use it.
- **A received message is announced at most once in 30 seconds.** Those that come in that time are announced once,
  at its end. A message request, another chat, the opening of a chat, an older page, an own message and the state of a
  delivery announce nothing, and nothing is announced while a dialog is open. A wait ends with the chat, the lock and the quit.

Messages. `{ $count }` is a number, and " / "
separates the form for one from the form for the others. The Spanish text is in
`design/client/_nest/msgreq_copy.py`. The build prints this table with
`python3 -B design/client/_nest/new_messages.py`.

| Message | English |
| --- | --- |
| `shell-chats-new-count` | { $count } new message / { $count } new messages |
| `shell-chats-new-many` | More than 99 new messages |
| `shell-chats-new-cap` | 99+ |
| `shell-chat-new-line` | New message / New messages |
| `shell-chat-newest` | Go to the newest message |
| `shell-chat-spoken-new` | New message in this chat |

## A message that is too long to draw at once

Drawn by `_nest/new_messages.py` on the page `New messages`. One message can hold hundreds of thousands of
characters, or only empty lines. The app draws a bounded piece of it, so that a chat always opens.

| Frame | What it shows |
| --- | --- |
| `NW-05 cut` | The start of the message. Under it a box of the app: the message is longer, and a button that shows more. |
| `NW-05b after one press` | One more piece is drawn, and the same box is under it. The button keeps the focus. |

Rules:

- **The box is the app's, not the sender's.** It is outside the text of the message, with an icon, a border and
  a button. No message can draw one of them, so a text that copies its words still looks like a text.
- **It says one fact:** the message is longer than what is shown. It does not say how long it is, why it
  is long, or anything about the person who wrote it. An own long message has the same box.
- **One press, one more bounded piece.** The cut is by lines and by characters, because one line
  can be as long as many. No button draws the whole message at once. The box goes with the last piece.
- **The place that the person reads does not move:** the new piece opens under the text that was there.
- **Only the drawing is cut.** The stored message is whole, and what the app itself copies is whole. A selection
  with the mouse can hold only what is drawn; no text promises more.
- **After a lock, or when the chat is opened again,** the message is cut again.
- **Screen reader.** The sentence describes the button, so the two are read together. After a press the
  app says `shell-chat-cut-spoken-more`, or `shell-chat-cut-spoken-all` for the last piece, once and politely.
  Both go through the one status region of the chat.
- **Focus.** While something is left, the focus stays on the button. After the last press the button and the box
  are gone, and the focus goes to the piece that this press drew. It is a new element that can take the focus
  (`tabindex` -1), it starts where the box was, and so the view does not move and a screen reader goes on from
  there. The next Tab goes to the next control after this message. The focus never goes to the message box: the person is
  reading, and what is typed there stays as it is.

| Message | English |
| --- | --- |
| `shell-chat-cut-text` | This message is longer than what is shown here. |
| `shell-chat-cut-more` | Show more of it |
| `shell-chat-cut-spoken-more` | More of this message is shown now. |
| `shell-chat-cut-spoken-all` | The whole message is shown now. |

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

## Frames that differ from the app

The words of the frames follow the messages of the app (`apps/client/messages`). The frames below differ from the app. No frame says that a
message was delivered: the app does not say it yet (planned for M4), and the frames show it again when the app does. "Older"
means that the app is right and the frame is not to be followed. "Not built yet" means that the frame is drawn ahead of the app.

| Frames | State | What differs | When |
| --- | --- | --- | --- |
| The line "A device was added to this person’s account." in the history of a chat, in every frame that shows that history | Older, the app is right | The app draws the line as the page `Contact devices` does, with its time and its button. The line in the history has the same words in an earlier look. | - |
| The details of a contact: `Contacts / contact details`, `contact verified`, `contact keys changed` (both), `Chat / chat details`, `Chat / held contact, details` | Older, the app is right | The app has the rows "Send a message" and "Delete chat history". It has no "Confirm Alice", no marker for the profile and no number of devices. | - |
| `Contacts / contact list`, and the page "People" behind the dialogs of `Contacts` | Older, the app is right | The app has no page with a list of contacts: they are in the list of chats. | - |
| `Contacts / unreadable contact`, `Chat / unreadable contact, sending refused` | Not built yet | The app only counts the contacts that cannot be read, in the list of chats. It has no page for one of them and marks the reset as not built. The chat has the words that the app shows for a chat whose messages cannot be read. | M4 |
| `Contacts / compare numbers`, `Contacts / numbers do not match` | Older, the app is right | Only the layout: the app also shows the name under which the other person may see the user ("They may see you as"). | - |
| `Security / verify` | Older, the app is right | Only the layout: the texts are those of the app, and the person types the number. | - |
| The camera scan in `Security / verify` and in the dialogs that add a contact | Not built yet | The app marks "Scan a code" as not built. | M4 |
| `Contacts / add a contact`, `add by username`, `add by pasting a card` | Older, the app is right | The frames show a fingerprint for each result. The app shows the account number to compare, also for a card. After a person is chosen or a card is read, the question stands alone: the own contact card is only beside the search. | - |
| `Contacts / delete a contact` | Older, the app is right | Only the layout: the app also shows the name, the account number and the note that names are not unique. | - |
| `Contacts / who is this`, `Contacts / first message` | Older, the app is right | The app adds the contact first, then shows the safety number, as in `Contacts / who is this, with the number`. | - |
| `Contacts / publish my username`, `username published`, `username change refused`, `refusals, publish my username` | Older, the app is right | The page of the own username (`PF-07` to `PF-11d`) is what the app has. It has no text of its own for the cause `VersionExhausted`, and its text for `ReservedName` is longer. | - |
| `Contacts / refusals, accept a request` | Older, the app is right | The five texts are those of the app. The app has more causes, which the frame does not show: the request is gone or cannot be read, the history is full, the app is busy, the device was removed, the account closed. | - |
| `Security / keys and devices` | Not built yet | The app marks "Keys and devices" of a contact as not built. | M4 |
| `Security / three networks`, `Settings / my networks` | Not built yet | The app marks "Your networks" as not built. | M4 |
| `RD-02` to `RD-05`, `RDM-02`, `DLM-03` | Not built yet | The app marks "Removing a device" as not built. | M4 |
| `DL-01` to `DL-03`, `DLM-01`, `DLM-02` | Not built yet | The alert that a device was linked. | M4 |
| `CP-02` to `CP-05`, `CP-09` to `CP-12b`, `CPM-04` | Not built yet | Replacing the keys of this device. The app says that it cannot do it yet. | not before M2.10 |
| `SR-02`, `CA-07`, `CA-08`, `UL-05`, `UL-05b` | Not built yet | A device with no password. In `CA-07` only the choice between a password and a fingerprint: the app always asks for a password. | with the keys that need presence, on macOS |
| The pages `Link a device` and `Link states` (`LN-01` to `LN-09`, `LE-01` to `LE-10`) | Not built yet | The app marks linking as not built, on a new device and on one that is signed in. | M4 |
| `CA-03` | Not built yet | Only the list "Found on your network": the app marks finding nodes on the network as not built. | - |
| `CA-26` | Not built yet | Only the full username: the app marks showing it at this step as not built. The choice to be found by name also has no line under it in the app. | - |
| `CA-11`, `CA-12` | Older, the app is right | The app does not offer the protection of the system login as a choice. The only lower level a person can choose is "Use password only", as in `CA-12b`. | - |
| `UL-13` to `UL-19`, with `UL-14b` and `UL-17b` to `UL-17d`; `UL-20b` | Older, the app is right | The app asks one node that the person chose, not the network, and does not bring back the history. It has no "Continue anyway" and makes no empty profile. Its texts are `first-run-restore-…`. | - |
| `UL-21` | Not built yet | The question that removes old data. | - |
| `RD-01` | Older, the app is right | The app shows the fingerprint of each device. It has no name, no date and no "Browser" for a device. | - |
| `RD-06` | Older, the app is right | `DN-18` replaces it. | - |
| `PF-06b` | Not built yet | The app marks choosing a picture as not built. | M4 |
| `Chat / waiting message, …` (all) | Not built yet | Deleting a message that still waits. | M4 |
| `Chat / conversation`, `chat details` of the page `Security`, `attach photos`, `photo viewer`, `link preview`, `stickers`, `emoji`; the page of the calls; the frames of the phone | Not built yet | The full look and the phone, for later releases. Their texts were not compared any further. | - |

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

No call is built, so every frame of a call has the marker. Names leave the texts of these frames when the texts are written for the app: there a
sentence, a title or a button says "this person", never a name. The same holds for the link preview, the keys and devices of a
contact, the reset of a contact that cannot be read and the line that says that a contact was not checked.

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
