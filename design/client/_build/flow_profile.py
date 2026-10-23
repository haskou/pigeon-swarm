# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: the profile (PS-299; spec 3.1 Profile, 3.6.6, 6.2; user decision 2026-10-23 and the references shared on 2026-10-23).

The signed `Profile` carries two small inline thumbnails, an avatar and a banner; the originals are stored apart and
referenced by hash. This flow draws every place the two pictures appear, at the sizes the design really displays, so the
pixel sizes and byte caps in NOTES.md (section 10) rest on them:

- on desktop two views of a person: a compact popover anchored to the row that was clicked (chat row, member list row) with
  the banner, the avatar over its lower edge, the name, the handle, the bio, the networks and, in a community, the roles; and
  the full profile opened from "View full profile", which shows the same content larger: a bigger banner and avatar, the
  full bio, the networks, the roles, the account number and the Message button (no tabs, no activity, no social links);
- on a phone one full-screen profile;
- the user's own profile (Settings, My account), with a small status chip instead of a notice;
- the avatar in a chat list row, in a conversation header and in the messages, and a board with every size.

The pictures are placeholders: the logo and the project's own stickers (no other image is used); the banner is a gradient.
Names, handles, bios, networks, roles and messages are sample data made for the design.
"""

import sample
import ui
from a11y import spell
from flowkit import Flow

FLOW = Flow(
    "profile", "Profile: popover, full profile, avatar and banner",
    "Your own profile and the two desktop views of a contact: the compact popover anchored to a chat row or a member list row, "
    "and the full profile, the same content larger; one full-screen profile on a phone. A 3 to 1 banner, a round avatar over its lower edge, "
    "the display name with the handle next to it. The avatar also in a chat list row, a conversation header and the messages, "
    "with and without pictures, and a board with every size drawn. NOTES.md section 10 proposes the thumbnail sizes and byte caps.")
FLOW.status = ("Approved by the user on 2026-10-23 (recorded on card PS-299), after the client-engineer feasibility APPROVE and the security-lead input. "
               "There is no presence indicator in v1. PS-020 may use the sizes in NOTES section 10.")

LOGO = "../docs/assets/logo.png"
STICKER = {"hi": "stickers/renders/hi.png", "sent": "stickers/renders/sent.png", "encrypted": "stickers/renders/encrypted.png"}

# name, handle, picture, initial and tone for a fallback, bio (sample data, not copy)
OWN = ("Sam Rivera", "sam", LOGO, "S", "bg/raised", "Pigeon keeper. Coffee, bikes and the occasional bad pun.")
ALICE = ("Alice Martin", "alice", STICKER["hi"], "A", "info/bg",
         "Designer in Lisbon. I make interfaces for small teams and write about fonts. Ask me about kerning, bikes or the best custard tart in town. Always happy to swap book tips.")
CONTACTS = [
    ALICE,
    ("Bruno", "bruno", STICKER["sent"], "B", "success/bg", "Sends photos of every sunset."),
    ("Chen Wei", "chen", STICKER["encrypted"], "C", "warning/bg", "Security nerd."),
    ("Dana", "dana", None, "D", "bg/raised", "Back soon."),
    ("Eli", "eli", None, "E", "bg/raised", "Ok."),
]
LAST = ["See you at six", "Sent the photos", "Thanks, got it", "Call me later", "Ok"]
TIME = ["18:02", "17:40", "16:15", "Mon", "Sun"]  # the chat list time stays on the second line (user decision)
# author (0 is Alice, None is you), time, text: consecutive messages of one author are grouped
MESSAGES = [(0, "18:00", "Are we still on for six?"), (0, "18:01", "I booked the table by the window."),
            (None, "18:01", "Yes, I will bring the keys."), (None, "18:02", "See you there."),
            (0, "18:03", "See you at six")]
NETWORKS = ["Public network", "Family"]
COMMUNITY = "Pigeon Lovers"
ROLES = ["Moderator", "Member"]
CHANNELS = ["general", "photos", "help"]
MEMBERS = [ALICE, CONTACTS[1], CONTACTS[2], CONTACTS[3], CONTACTS[4]]


# ---- pieces -----------------------------------------------------------------------------------------------------------
def person_avatar(d, parent, person, size, images=True):
    name, handle, picture, initial, tone = person[:5]
    return ui.avatar(d, parent, size, picture if images else None, initial, tone)


def chips(ctx, parent, labels):
    """Network or role chips; they wrap, and a chip never truncates."""
    row = ctx.d.tag(ctx.d.frame(parent, "Chips", w="fill", layout="h", gap=8, wrap=True), "badge")
    for label in labels:
        ui.badge_chip(ctx.d, row, "neutral", label)
    return row


def close_button(d, parent, absolute_at=None):
    """Round close button (the accessible name is Close)."""
    kwargs = dict(absolute=True, x=absolute_at[0], y=absolute_at[1]) if absolute_at else {}
    node = d.frame(parent, str(d.cp("common.close")) + " [44 x 44 target on touch]", w=32, h=32, layout=None, radius=16,
                   fill="bg/app", **kwargs)
    d.path(node, "cross", "M10 10 L22 22 M22 10 L10 22", (32, 32), stroke="text/primary", sw=2)
    return node


def profile_card(ctx, parent, person, *, width, banner_h, size, images=True, own=False, close=False,
                 networks=True, roles=False, actions="none", pad=16, fill="bg/surface", shadow=False, bio_lines=None, account=False):
    """The profile card: banner (3 to 1) with the avatar over its lower edge, the display name with the handle next to it, the
    bio (cut at `bio_lines` lines in the popover, whole in the full profile), the networks and, in a community, the roles, the
    account number in the full profile, then the actions. `actions`: popover, message (just the Message button) or none."""
    d, mobile = ctx.d, ctx.mobile
    inner = width - 2
    name, handle, bio = person[0], person[1], person[5]
    card = d.frame(parent, "Profile card", w=width, h="hug", layout="v", gap=0, fill=fill, stroke="border/subtle", radius=12, shadow=shadow)
    ui.banner(d, card, inner, banner_h, filled=images)
    ring = size + 8
    holder = d.frame(card, "Avatar over the banner", w=ring, h=ring, layout=None, absolute=True, x=pad, y=1 + banner_h - ring // 2)
    person_avatar(d, holder, person, size, images)
    d.add("node.set", {"id": holder, "fills": [ui.COLORS[fill]], "cornerRadius": ring / 2})
    if close:
        close_button(d, card, absolute_at=(inner - 32 - 12, 12))
    info = d.frame(card, "Details", w="fill", h="hug", layout="v", gap=12, pad=[ring // 2 + 12, pad, pad, pad])
    who = d.frame(info, "Name and handle", w="fill", layout="v", gap=4)
    d.text(who, "display name", name, "title-mobile" if mobile or size < 96 else "title", "text/primary", role="lead")
    meta = d.tag(d.frame(who, "Handle and status", w="fill", layout="h", gap=8, cross="center", wrap=True), "small")
    d.text(meta, "handle (shown next to every display name, spec 3.6.6)", handle, "small", "text/secondary", w="hug")
    if own:  # only the owner sees it: a small chip, never a notice
        ui.badge_chip(d, meta, "neutral", d.cp("pf.propagation", done=2, total=3))
    else:
        ui.badge_chip(d, meta, "neutral", d.cp("pf.unverified"))
    if bio_lines:  # the popover clamps the bio to a few lines with an ellipsis; the full profile shows all of it
        cut = bio[:bio_lines * 40].rsplit(" ", 1)[0] + "\u2026" if len(bio) > bio_lines * 40 else bio
        d.text(info, "bio (clamped to 3 lines)", cut, "small", "text/secondary")
    else:
        d.text(info, "bio", bio, "body", "text/secondary")
    if networks:
        block = d.frame(info, "Networks", w="fill", layout="v", gap=8)
        d.ctext(block, "pf.networks", "small-strong", "text/secondary", role="lead")
        chips(ctx, block, NETWORKS)
    if roles:
        block = d.frame(info, "Roles", w="fill", layout="v", gap=8)
        d.ctext(block, "pf.roles", "small-strong", "text/secondary", role="lead", fmt={"community": COMMUNITY})
        chips(ctx, block, ROLES)
    if account:
        number = ui.static_card(d, info, "Account number", pad=16, gap=12, fill=fill)
        d.ctext(number, "pf.account_number", "small", "text/secondary")
        row = d.frame(number, str(d.cp("a11y.account_number", spelled=spell("".join(sample.ACCOUNT_NUMBER)))) + " [read on focus only]",
                      w="fill", layout="h", gap=12, wrap=True)
        for group in sample.ACCOUNT_NUMBER:
            d.text(row, "group", group, "seed-mobile" if mobile else "seed", "text/primary", w="hug")
    if actions != "none" and not own:
        row = d.tag(d.frame(info, "Actions", w="fill", layout="v" if actions == "popover" else "h", gap=8), "button")
        small = "md" if not mobile else "lg"
        ui.button(d, row, d.cp("pf.message"), "primary", "default", small, "fill" if actions == "popover" else "hug")
        if actions == "popover":
            ui.button(d, row, d.cp("pf.full_profile"), "secondary", "default", small, "fill")
    if own:
        ui.button(d, info, d.cp("pf.edit"), "secondary", "default", "lg" if mobile else "md", "hug")
    return card


def person_row(ctx, parent, person, index, selected=False, images=True, size=40, height=56):
    """A chat list row: avatar, the name with the handle next to it, and under it the last message with the time on the right.
    The time stays on the second line (user decision)."""
    d = ctx.d
    name, handle = person[0], person[1]
    row = d.tag(d.frame(parent, f"Chat row / {name}", w="fill", h=height, layout="h", gap=12, pad=[0, 12], cross="center",
                        fill="bg/raised" if selected else None, radius=8), "row")
    person_avatar(d, row, person, size, images)
    col = d.frame(row, "Text", w="fill", layout="v", gap=4)
    head = d.tag(d.frame(col, "Name and handle", w="fill", layout="h", gap=6, cross="center"), "lead")
    d.text(head, "display name", name, "body-strong", "text/primary", w="hug")
    d.text(head, "handle", handle, "caption", "text/muted", w="hug")
    line = d.frame(col, "Last message and time", w="fill", layout="h", gap=8, cross="center", main="spaceBetween")
    d.text(line, "last message", LAST[index], "small", "text/secondary")
    d.text(line, "time (second line, user decision)", TIME[index], "caption", "text/muted", w="hug")
    return row


def member_row(ctx, parent, person, images=True, selected=False):
    d = ctx.d
    row = d.tag(d.frame(parent, f"Member / {person[0]}", w="fill", h=44, layout="h", gap=12, pad=[0, 12], cross="center",
                        fill="bg/raised" if selected else None, radius=8), "row")
    person_avatar(d, row, person, 32, images)
    head = d.tag(d.frame(row, "Name and handle", w="fill", layout="h", gap=6, cross="center"), "lead")
    d.text(head, "display name", person[0], "small-strong", "text/primary", w="hug")
    d.text(head, "handle", person[1], "caption", "text/muted", w="hug")
    return row


def message_row(ctx, parent, person, time, text, first=True, hover=False, show_time=True, size=40):
    """One message. The first message of a group shows the avatar, the name with the handle and the time right next to the name.
    A continuation shows neither: the gutter where the avatar would be stays empty, and on hover (desktop only) it shows the short
    time. On a phone there is no hover: only the first message shows the time (a long press shows the details)."""
    d = ctx.d
    row = d.tag(d.frame(parent, f"Message / {person[0]}" + ("" if first else " (continuation)"), w="fill", layout="h", gap=12,
                        pad=[2, 8], cross="min", fill="bg/raised" if hover else None, radius=4), "row")
    if first:
        person_avatar(d, row, person, size)
        col = d.frame(row, "Text", w="fill", layout="v", gap=4)
        head = d.tag(d.frame(col, "Name and time", w="fill", layout="h", gap=8, cross="center"), "lead")
        d.text(head, "display name", person[0], "body-strong", "text/primary", w="hug")
        d.text(head, "handle", person[1], "caption", "text/muted", w="hug")
        if show_time:
            d.text(head, "time", time, "caption", "text/muted", w="hug")
        d.text(col, "message", text, "body", "text/primary")
    else:
        gutter = d.frame(row, "Gutter (where the avatar would be)", w=size, h=24, layout=None)
        if hover:
            d.text(gutter, "short time (on hover, desktop only)", time, "caption", "text/muted", w=size, align="right", x=0, y=3)
        d.text(row, "message", text, "body", "text/primary")


def message_thread(ctx, parent, hover=None, show_time=True):
    """The messages grouped by author. `hover`: the index of a continuation message under the pointer."""
    d = ctx.d
    previous, group = object(), None
    for index, (who_index, time, text) in enumerate(MESSAGES):
        person = CONTACTS[0] if who_index == 0 else OWN
        first = who_index != previous
        if first:
            group = d.frame(parent, f"Group / {person[0]}", w="fill", layout="v", gap=4)
        message_row(ctx, group, person, time, text, first=first, hover=index == hover, show_time=show_time)
        previous = who_index


def conversation_header(ctx, parent, person, size=32, images=True, title=None):
    d = ctx.d
    row = d.frame(parent, "Conversation header", w="fill", h=56, layout="h", gap=12, pad=[0, 20], cross="center",
                  fill="bg/surface", stroke="border/subtle")
    if title:
        d.text(row, "channel name", title, "body-strong", "text/primary", w="hug")
        return row
    person_avatar(d, row, person, size, images)
    head = d.frame(row, "Name and handle", w="fill", layout="v", gap=4)
    d.text(head, "display name", person[0], "body-strong", "text/primary", w="hug", role="lead")
    d.text(head, "handle", person[1], "caption", "text/muted", w="hug")
    return row


def left_bar(ctx, root):
    d = ctx.d
    bar = d.frame(root, "Left bar", w=72, h="fill", layout="v", gap=12, pad=[16, 16], fill="bg/app", cross="center")
    d.logo(bar, 40)
    for label in ("Network A", "Network B"):
        d.ellipse(bar, f"{label} (placeholder mark)", 40, fill="bg/raised")


def user_panel(ctx, column, images):
    d = ctx.d
    panel = d.frame(column, "User panel", w="fill", h=60, layout="h", gap=12, pad=[0, 12], cross="center", fill="bg/app")
    person_avatar(d, panel, OWN, 32, images)
    who = d.frame(panel, "Name and connection", w="fill", layout="v", gap=4)
    d.text(who, "display name", OWN[0], "small-strong", "text/primary", w="hug", role="lead")
    d.ctext(who, "pf.connected", "caption", "success/text", w="hug")


def messenger(ctx, images=True, popover=None, hover=None):
    """The whole desktop window: left bar, the chat list with the user panel, and a conversation with its header."""
    d, root = ctx.d, ctx.body
    left_bar(ctx, root)
    column = d.frame(root, "Second column", w=260, h="fill", layout="v", gap=0, fill="bg/panel")
    lst = d.frame(column, "Direct messages", w="fill", h="fill", layout="v", gap=4, pad=[16, 8])
    d.ctext(lst, "pf.dm_title", "small-strong", "text/secondary", role="lead")
    for index, person in enumerate(CONTACTS):
        person_row(ctx, lst, person, index, selected=index == 0, images=images)
    user_panel(ctx, column, images)
    main = d.frame(root, "Conversation", w="fill", h="fill", layout="v", gap=0, fill="bg/surface")
    conversation_header(ctx, main, ALICE, 32, images)
    thread = d.frame(main, "Messages", w="fill", h="fill", layout="v", gap=16, pad=[20, 12])
    message_thread(ctx, thread, hover=hover)
    if popover:
        popover(root)


def community(ctx, popover=None):
    """A community window: channels on the left, a channel in the middle, the member list on the right."""
    d, root = ctx.d, ctx.body
    left_bar(ctx, root)
    column = d.frame(root, "Second column", w=260, h="fill", layout="v", gap=0, fill="bg/panel")
    lst = d.frame(column, "Channels", w="fill", h="fill", layout="v", gap=4, pad=[16, 8])
    d.text(lst, "community name", COMMUNITY, "body-strong", "text/primary", role="lead")
    d.ctext(lst, "pf.channels", "small-strong", "text/secondary", role="lead")
    for channel in CHANNELS:
        row = d.tag(d.frame(lst, f"Channel / {channel}", w="fill", h=36, layout="h", pad=[0, 12], cross="center",
                            fill="bg/raised" if channel == "general" else None, radius=8), "row")
        d.text(row, "channel", "# " + channel, "body", "text/primary" if channel == "general" else "text/secondary", w="hug")
    user_panel(ctx, column, True)
    main = d.frame(root, "Channel", w="fill", h="fill", layout="v", gap=0, fill="bg/surface")
    conversation_header(ctx, main, None, title="# general")
    thread = d.frame(main, "Messages", w="fill", h="fill", layout="v", gap=16, pad=[20, 12])
    message_thread(ctx, thread)
    members = d.frame(root, "Member list", w=240, h="fill", layout="v", gap=4, pad=[16, 8], fill="bg/panel")
    d.ctext(members, "pf.members", "small-strong", "text/secondary", role="lead")
    for person in MEMBERS:
        member_row(ctx, members, person, selected=person is ALICE)
    if popover:
        popover(root)


def anchored(ctx, root, x, y, build):
    """A popover: no scrim, placed beside the row that was clicked, with a shadow. Click outside or Esc closes it."""
    layer = ctx.d.frame(root, "Popover (anchored to the clicked row)", w="hug", h="hug", layout="v", absolute=True, x=x, y=y)
    build(layer)


# ---- own profile (settings, My account) ---------------------------------------------------------------------------------
@FLOW.screen("PF-01", "My account", "own profile", kind="settings", active="menu.account",
             summary="Settings, My account: your profile card (banner 600 x 200, avatar 96) with the propagation status (spec 4.7) as a small chip next to the handle, visible only to you. It never takes more room than the card.",
             focus="Edit profile", claims=())
def pf01(ctx):
    ctx.d.ctext(ctx.body, "menu.account", "title", "text/primary")
    profile_card(ctx, ctx.body, OWN, width=600, banner_h=200, size=96, own=True, pad=20, fill="bg/panel")


@FLOW.screen("PFM-01", "My account", "own profile", platform="mobile", kind="mobile",
             summary="The same card on a phone (banner 350 x 117, avatar 80) with the status chip.", focus="Edit profile", claims=())
def pfm01(ctx):
    ctx.d.ctext(ctx.body, "menu.account", "title-mobile", "text/primary")
    profile_card(ctx, ctx.body, OWN, width=350, banner_h=117, size=80, own=True, fill="bg/panel")


# ---- the compact popover (desktop) ----------------------------------------------------------------------------------------
POPOVER = dict(width=348, banner_h=115, size=80, close=True, actions="popover", shadow=True, bio_lines=3)


@FLOW.screen("PF-02", "Profile popover", "from a chat row", kind="window",
             summary="Clicking a chat row, a message author or a member opens a compact popover beside it, not a full-screen popup: banner (346 x 115), the avatar (80) over its lower edge (there is no presence indicator in v1), the display name, the handle with the unverified label, the bio, the networks, a close button and the actions. View full profile opens PF-03.",
             focus="Send a message", claims=("SEC-52",))
def pf02(ctx):
    messenger(ctx, popover=lambda root: anchored(ctx, root, 340, 24, lambda layer: profile_card(ctx, layer, ALICE, **POPOVER)))


@FLOW.screen("PF-02b", "Profile popover", "no pictures", kind="window",
             summary="The popover for a contact with no avatar and no banner: the first letter on a flat tone and a flat banner. Nothing is blank or broken.",
             focus="Send a message", claims=())
def pf02b(ctx):
    messenger(ctx, images=False, popover=lambda root: anchored(
        ctx, root, 340, 24, lambda layer: profile_card(ctx, layer, CONTACTS[3], images=False, **POPOVER)))


@FLOW.screen("PF-02c", "Profile popover", "in a community, from the member list", kind="window",
             summary="In a community the popover also shows the roles in that community as chips. It opens to the left of the member list row that was clicked.",
             focus="Send a message", claims=())
def pf02c(ctx):
    community(ctx, popover=lambda root: anchored(ctx, root, 1280 - 240 - 8 - 348, 24,
                                                 lambda layer: profile_card(ctx, layer, ALICE, roles=True, **POPOVER)))


# ---- the full profile ------------------------------------------------------------------------------------------------------
def full_profile(ctx, layer):
    """View full profile: the same content as the popover, larger, in a modal: a bigger banner and avatar, the whole bio, the
    networks, the roles, the account number and the Message button. No tabs, no activity, no social links."""
    profile_card(ctx, layer, ALICE, width=560, banner_h=186, size=112, close=True, roles=True, account=True,
                 actions="message", pad=24, shadow=True)


@FLOW.screen("PF-03", "Full profile", "same content, larger", kind="window",
             summary="View full profile, opened from the community popover (PF-02c): the same content as the popover, larger. A bigger banner (558 x 186) and avatar (112), the whole bio, the networks, the roles in the community, the account number and the Message button. It has no tabs, no activity and no social links. Esc or the close button returns to the window.",
             focus="Send a message", claims=("SEC-52",))
def pf03(ctx):
    community(ctx)
    d, root = ctx.d, ctx.root
    d.rect(root, "Scrim", 1280, 800, fill="bg/scrim", opacity=0.6, x=0, y=0, absolute=True)
    layer = d.frame(root, "Dialog layer", w=1280, h=800, layout="v", main="center", cross="center", x=0, y=0, absolute=True)
    full_profile(ctx, layer)


@FLOW.screen("PFM-02", "Profile", "full screen, with banner and avatar", platform="mobile", kind="mobile",
             summary="On a phone the profile is one full screen (banner 346 x 115, avatar 80): the same content as the full profile, with the whole bio, the networks, the roles, the account number and the Message button. The close control is the back arrow.",
             focus="Send a message", claims=())
def pfm02(ctx):
    profile_card(ctx, ctx.body, ALICE, width=350, banner_h=115, size=80, roles=True, account=True, actions="message")


@FLOW.screen("PFM-02b", "Profile", "full screen, no pictures", platform="mobile", kind="mobile",
             summary="The phone profile with no pictures.", focus="Send a message", claims=())
def pfm02b(ctx):
    profile_card(ctx, ctx.body, CONTACTS[3], width=350, banner_h=115, size=80, images=False, account=True, actions="message")


# ---- the avatar in a chat list and a conversation --------------------------------------------------------------------------
@FLOW.screen("PF-04", "Messenger", "chat list and conversation header", kind="window",
             summary="The window of spec 6.2: the chat list with avatars at 40 px (and 32 px in the user panel), the name with the handle next to it and under it the last message with the time on the right (the time stays on the second line (user decision)), and a conversation whose header shows the avatar at 32 px. Messages are grouped by author as in Discord: the first message shows the avatar at 40 px, the name with the handle and the time next to the name; a continuation shows neither and keeps the gutter empty (its short time appears there on hover, PF-04b). Two contacts have no avatar and show their first letter.",
             focus="Chat list", claims=("SEC-52",))
def pf04(ctx):
    messenger(ctx)


@FLOW.screen("PF-04b", "Messenger", "hovering a continuation message", kind="window",
             summary="The pointer is over a continuation message: the row is highlighted and its short time (18:01) appears in the left gutter, where the avatar would be. The first message of a group always shows the time next to the name.",
             focus="Message", claims=())
def pf04b(ctx):
    messenger(ctx, hover=1)


@FLOW.screen("PFM-03", "Chats", "chat list", platform="mobile", kind="mobile",
             summary="The chat list on a phone: avatars at 48 px in rows 72 px high; the time stays on the second line (user decision).", focus="Chat list", claims=(), back=False)
def pfm03(ctx):
    d = ctx.d
    ctx.d.ctext(ctx.body, "pf.chats", "title-mobile", "text/primary")
    lst = d.frame(ctx.body, "Chats", w="fill", layout="v", gap=4)
    for index, person in enumerate(CONTACTS):
        person_row(ctx, lst, person, index, size=48, height=72)


def phone_header(d, header):
    person_avatar(d, header, ALICE, 36)
    who = d.frame(header, "Name and handle", w="fill", layout="v", gap=4)
    d.text(who, "display name", ALICE[0], "body-strong", "text/primary", w="hug", role="lead")
    d.text(who, "handle", ALICE[1], "caption", "text/muted", w="hug")


@FLOW.screen("PFM-04", "Conversation", "header with avatar", platform="mobile", kind="mobile",
             summary="A conversation on a phone: the avatar at 36 px in the header and 40 px in the messages. Messages are grouped by author: only the first of a group shows the avatar, the name and the time next to the name; continuations show nothing in the gutter (there is no hover on a phone, and a long press shows the details of a message).", focus="Message", claims=(),
             header_extra=phone_header)
def pfm04(ctx):
    message_thread(ctx, ctx.body)


# ---- a board with every size ------------------------------------------------------------------------------------------------
@FLOW.screen("PF-05", "Image sizes", "every size as drawn", kind="window",
             summary="Every avatar and banner size the design displays, at 1x, with its pixel size (a design board, not a screen).",
             focus="n/a", claims=())
def pf05(ctx):
    d, root = ctx.d, ctx.body
    d.add("node.set", {"id": root, "fills": [ui.COLORS["bg/surface"]]})
    board = d.frame(root, "Board", w="fill", h="fill", layout="h", gap=64, pad=[40, 48], fill="bg/surface")
    left = d.frame(board, "Avatars", w=360, layout="v", gap=16)
    d.text(left, "board title", "Avatar sizes in px (round, 1 to 1)", "heading", "text/primary", role="lead")
    for size, where in ((112, "full profile (desktop)"), (96, "own profile (desktop)"), (80, "popover, phone profile"), (48, "chat list, phone"),
                        (40, "chat list and messages"), (36, "conversation header, phone"), (32, "conversation header, user panel, member list")):
        row = d.frame(left, f"Avatar {size}", w="fill", layout="h", gap=16, cross="center")
        ui.avatar(d, row, size, ALICE[2], "A", "info/bg")
        col = d.frame(row, "Label", w="fill", layout="v", gap=4)
        d.text(col, "size", f"{size} x {size}", "body-strong", "text/primary", w="hug", role="lead")
        d.text(col, "where", where, "caption", "text/muted", w="hug")
    right = d.frame(board, "Banners", w="fill", layout="v", gap=16)
    d.text(right, "board title", "Banner sizes in px (3 to 1)", "heading", "text/primary", role="lead")
    for width, height, where in ((600, 200, "own profile (desktop)"), (346, 115, "popover and phone profile"), (558, 186, "full profile (desktop)")):
        d.text(right, "label", f"{width} x {height}  {where}", "small-strong", "text/secondary", role="lead")
        ui.banner(d, right, width, height)
