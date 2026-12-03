# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Screens of the Nest design file, built only from instances of the main components, tokens and text styles."""

from components import A, E, LOGO
from kit import F, IC, IMG, LINE, SP, T, X
from usercolor import sample

DESK_W, DESK_H = 1440, 900
MAIN_W = DESK_W - 72 - 304
def who(initial, username, img=None):
    """A sample person. The avatar fill and the name colour come from the account (`usercolor.py`)."""
    c = sample(username)
    return dict(initial=initial, color=c["fill"], ink=c["name"], img=img)


ALICE = who("A", "alice#K7Q2-M9XD-3F6T-HW48", A + "av-alice.jpg")
ME = who("S", "sam#4HTD-9P2K-XW6M-R3QA", LOGO)
BRUNO = who("B", "bruno#T4ME-81QX-C6ZP-0WKA")
OTHER_ALICE = who("A", "alice#9ZP4-E6WT-B2NH-J5RC")


def avatar(size, initial="", color=None, img=None, name="Avatar", ink=None):
    return X("Avatar", {"Size": str(size), "Initial": "" if img else initial}, name=name, fill=color, img=img)


def slot(label, color, net, state="default"):
    kind = {"Kind": "public"} if net == "pub" else {"Kind": "private", "Letter": net[0]}
    mark = {"pub": "avatar/2", "C": "avatar/1", "T": "avatar/3"}[net]
    return X("Rail slot", {"Label": label, "State": state}, name=f"Community {label}", fill=color, nested={"Mark": kind}, over={"Mark": {"fill": mark}})


def rail(width=72, communities=True):
    sep = lambda: F("Network break", d=None, w=32, h=2, r=1, fill="border/strong")
    joined = [sep(), slot("PL", "avatar/2", "pub"), slot("Bk", "avatar/4", "pub"), sep(),
              slot("Fa", "avatar/1", "C", "unread"), slot("SL", "avatar/5", "C"), sep(), slot("SC", "avatar/3", "T")] if communities else []
    return F("Left bar", F("Home", X("Rail home"), F("Selected", d=None, w=4, h=32, r=2, fill="text/1", at=(-12, 8)), clip=False), *joined, X("Rail add"),
             d="v", w=width, h="fill", gap=10, pad=(12, 0), cross="center", fill="bg/rail", clip=False)


def row(name, preview, time, who, state="default", danger=False, call=False):
    over = {"Avatar": {k: v for k, v in (("fill", who.get("color")), ("img", who.get("img"))) if v}}
    if danger:
        over["Preview"] = {"fill": "danger"}
    if call:
        over["Preview"] = {"fill": "teal"}
    return X("Chat row", {"Name": name, "Preview": preview, "Time": time, "State": state}, name=f"Row {name}", w="fill",
             nested={"Avatar": {"Initial": "" if who.get("img") else who["initial"]}}, over=over)


def rows(open_alice=True, in_call=False, only_alice=False, preview="See you at six"):
    if only_alice:
        return F("Chats", row("Alice Martin", preview, "17:20", ALICE, "open" if open_alice else "default"), d="v", w="fill")
    return F("Chats",
             row("Alice Martin", "In a call" if in_call else preview, "18:03", ALICE, "open" if open_alice else "default", call=in_call),
             row("Bruno", "Sent the photos", "Yesterday", dict(BRUNO, img=A + "av-bruno.jpg")),
             row("Chen Wei", "Thanks, got it", "Mon", who("C", "chen#M2RT-5HXA-9QKD-7B3F", A + "av-chen.jpg")),
             row("Dana", "Missed call", "28 Nov", who("D", "dana#W8NC-3EJ6-TY1P-QZ5L"), danger=True),
             row("Eli", "Happy birthday!!", "3 Oct", who("E", "eli#B6GF-0VXM-R2HS-8KD9")), d="v", w="fill")


def side(in_call=False, mini=False, chats="all", request=False, status="Connected · 3 networks", open_alice=True, bruno_open=False):
    if chats == "none":
        listing = F("List", T("No chats yet.", "support", "text/3"), d="v", w="fill", pad=(6, 18))
    else:
        listing = F("List", rows(in_call=in_call, only_alice=chats == "alice", open_alice=open_alice,
                                 preview="Hi Alice! It is Sam, from the…" if chats == "alice" else "See you at six"), d="v", w="fill", pad=(0, 8))
    asked = [F("Section", T("Requests", "label", "text/3"), SP(), X("Badge", {"Count": "1"}), w="fill", pad=(8, 18, 6, 18), cross="center"),
             F("List", row("Bruno", "Hi Sam, it is Bruno from the…", "now", BRUNO, "open"), d="v", w="fill", pad=(0, 8))] if request else []
    return F("Side column", F("Top", X("Find", w="fill"), d="v", w="fill", pad=(12, 12, 6, 12)), *asked,
             F("Section", T("Direct messages", "label", "text/3"), SP(), IC("plus", 16, "text/3"), w="fill", pad=(8, 18, 6, 18), cross="center"),
             listing, SP(d="v"),
             F("Call dock", X("Mini call", w="fill", over={"Avatar": {"img": ALICE["img"]}}, nested={"Avatar": {"Initial": ""}}), d="v", w="fill", pad=(0, 8)) if mini else None,
             F("Me", X("User bar", {"Status": status}, w="fill"), d="v", w="fill", pad=8),
             d="v", w=304, h="fill", fill="bg/panel")


def header(chip="ok", panel_open=False):
    mark = {"ok": X("Chip", {"Label": "Verified"}, name="Verified"), "warn": X("Chip", {"Kind": "warn", "Label": "Keys changed", "Glyph": "alert"}, name="Keys changed"), None: None}[chip]
    return F("Chat header", avatar(40, **ALICE),
             F("Who", F("Title", T("Alice Martin", "name"), mark, gap=8, cross="center"),
               T("alice", "support", "text/3", name="Username"), d="v"), SP(),
             X("Icon button", {"Glyph": "phone"}, name="Voice call"), X("Icon button", {"Glyph": "video"}, name="Video call"),
             X("Icon button", {"Glyph": "panel", "State": "hover" if panel_open else "default"}, name="Chat details"),
             w="fill", h=60, pad=(0, 16, 0, 20), gap=12, cross="center")


def message(who, name, time, *content, hovered=False):
    content = [T(c, w="fill") if isinstance(c, str) else c for c in content]
    person = ME if who == "me" else ALICE
    return F(f"Message from {name}", avatar(40, **person),
             F("Body", X("Message head", {"Who": who, "Name": name, "Time": time}, over={"Name": {"fill": person["ink"]}}), *content, d="v", gap=4, w="fill"),
             w="fill", pad=(5, 20), gap=14, fill="bg/hover" if hovered else None)


def day(label):
    return F("Day", X("Day line", {"Label": label}, w="fill"), d="v", w="fill", pad=(10, 20, 6, 20))


def reaction(count, emoji, mine=False):
    return X("Reaction", {"Count": count, "State": "mine" if mine else "default"}, over={"Emoji": {"img": E + f"emoji-{emoji}.png"}})


def stream(short=False, phone=False):
    photo = (250, 166) if phone else (280, 186)
    link = X("Link card", w="fill" if phone else None, over={"Thumb": {"img": A + "photo-pasta.jpg"}})
    first = [day("Yesterday"),
             message("them", "Alice Martin", "20:41", T("Look at the sky from the terrace right now", w="fill"),
                     IMG(A + "photo-sunset.jpg", *photo, r=14, name="Photo"),
                     F("Reactions", reaction("1", "heart-eyes", True), reaction("1", "sunrise"), gap=6))]
    rest = [day("Today"),
            message("me", "Sam Rivera", "17:55", T("Wow. Save me a seat, I am bringing dinner", w="fill"),
                    F("Line", T("This one?"), T("cocina.example/lemon-pasta", color="text/brand"), gap=5), link, hovered=not phone),
            message("them", "Alice Martin", "17:58", X("Quote", {"Who": "Sam", "Text": "This one? cocina.example/lemon-pasta"}, w="fill" if phone else None), T("Yes!! That one"),
                    IMG(A + "stk-love.png", 112 if phone else 128, 112 if phone else 128, name="Sticker", mode="fit"))]
    last = [message("them", "Alice Martin", "18:01", X("Call row", {"Kind": "missed"}), T("See you at six"))]
    kids = (rest[2:] + last) if short else (first + rest + ([] if phone else last))
    return F("Messages", *kids, d="v", w="fill", h="fill", main="max", pad=(0, 0, 8, 0), clip=True)


def composer(phone=False):
    return F("Composer area", X("Composer", w="fill", props={"Emoji button": not phone}), d="v", w="fill", pad=(0, 8, 26, 8) if phone else (0, 16, 16, 16))


def cue(dark=False, at=(16, 14)):
    return X("Chip", {"Kind": "dark" if dark else "ok", "Label": "Private · relayed", "Glyph": "lock"}, name="Private cue", at=at)


def callbtn(kind, glyph, name):
    return X("Call button", {"Kind": kind, "Glyph": glyph}, name=name)


def control(kind, glyph, name, choose=None):
    """A call button. With `choose`, a second part opens the list of devices for it."""
    if not choose:
        return callbtn(kind, glyph, name)
    return F(name, callbtn(kind, glyph, name), F(choose, IC("down", 14, "text/2"), w=28, h=50, pad=(0, 4, 0, 0), main="center", cross="center"), r="radius/pill", fill="bg/raised",
             stroke="border/soft")


def controls(muted=False, deaf=False, camera=False, sharing=None, no_mic=False):
    """The row of call controls. `sharing`: None leaves the button out, else True or False."""
    mic_off = muted or deaf or no_mic
    return F("Controls", control("off" if mic_off else "default", "micoff" if mic_off else "mic", "Unmute" if mic_off else "Mute", "Choose a microphone"),
             control("off" if deaf else "default", "headoff" if deaf else "head", "Undeafen" if deaf else "Deafen", "Choose where you hear the call"),
             control("on" if camera else "default", "video", "Camera on" if camera else "Camera", "Choose a camera"),
             None if sharing is None else control("on" if sharing else "default", "screen", "Sharing" if sharing else "Share screen"), control("end", "hang", "Hang up"), gap=12, cross="center")


def dock(row, y):
    """Call controls floating over a picture, centred."""
    return F("Controls dock", F("Bar", row, pad=(10, 14), r="radius/pill", fill="bg/scrim"), w=MAIN_W, main="center", at=(0, y))


def tile(name="Alice Martin", who=None, talking=False, muted=False, deaf=False):
    return X("Call tile", {"State": "talking" if talking else "idle", "Name": name, "Muted": muted or deaf, "Deafened": deaf}, name=name,
             over={"Avatar": {"img": (who or ALICE)["img"]}}, nested={"Avatar": {"Initial": ""}})


def stage(deaf=False, muted=False, alice=None, line=None, timer=None, dim=False, no_mic=False, camera=False):
    alice = alice or dict(talking=not deaf)
    if deaf:
        line = F("Deafened line", IC("headoff", 16, "call/off-text"), T("Deafened. You hear nothing and Alice cannot hear you.", "support", "call/off-text"), gap=8, cross="center")
    return F("Call stage", cue(), T(timer or ("04:31" if deaf else "04:12"), "support", "text/2", name="Timer", at=(MAIN_W - 60, 16)),
             F("Tiles", tile(**alice), tile("You", ME, muted=muted or no_mic, deaf=deaf), gap=16, opacity=.45 if dim else None), line,
             controls(muted, deaf, camera, False, no_mic), d="v", w="fill", h=330, gap=14 if line else 18, main="center", cross="center", fill="bg/stage")


def desktop(name, main_kids, x, in_call=False, overlay=None, panel=None, communities=True, **side_args):
    if not communities:
        side_args.setdefault("status", "Connected · Home node")
    return F(name, rail(communities=communities), side(in_call=in_call, **side_args), F("Main", *main_kids, d="v", w="fill", h="fill", fill="bg/chat", clip=True), panel,
             *(overlay if isinstance(overlay, list) else [overlay]), w=DESK_W, h=DESK_H, fill="bg/rail", x=x, y=0, clip=True)


def place(screens, gap=120):
    """Put top-level frames in a row."""
    x = 0
    for screen in screens:
        screen["x"], screen["y"] = x, 0
        x += screen["w"] + gap
    return screens


def desktop_screens():
    top = [header(), LINE()]
    video = F("Video stage", IMG(A + "video-alice.jpg", MAIN_W, DESK_H - 61, name="Alice's video", at=(0, 0)), cue(True),
              F("Timer", T("06:40", "support", "text/on-brand"), h=24, pad=(0, 12), cross="center", r="radius/pill", fill="bg/scrim", at=(MAIN_W - 76, 14)),
              F("Name tag", T("Alice Martin", "support/strong"), h=28, pad=(0, 12), cross="center", r="radius/pill", fill="bg/scrim", at=(18, DESK_H - 61 - 54)),
              F("Your picture", avatar(72, **ME), w=210, h=132, r="radius/md", fill="bg/panel", stroke="border/strong", sw=2, main="center", cross="center", at=(MAIN_W - 228, DESK_H - 61 - 154)),
              dock(controls(camera=True, sharing=False), DESK_H - 61 - 92),
              d=None, w="fill", h="fill", fill="bg/stage", clip=True)
    return [desktop("Chat / conversation", top + [stream(), F("Typing", T("Alice is typing", "support", "text/3"), w="fill", h=22, pad=(0, 22), cross="center"), composer()], 0),
            desktop("Call / in a call", top + [stage(), LINE(), stream(short=True), composer()], DESK_W + 120, in_call=True),
            desktop("Call / deafened", top + [stage(deaf=True), LINE(), stream(short=True), composer()], 2 * (DESK_W + 120), in_call=True),
            desktop("Call / video", top + [video], 3 * (DESK_W + 120), in_call=True)]


def phone(name, kids, x, fill="bg/chat"):
    status = F("Status bar", T("9:41", "support/strong"), F("Island", d=None, w=104, h=28, r=14, fill="#000000", at=(143, 10)), SP(),
               T("5G", "support/strong"), w="fill", h=46, pad=(6, 28, 0, 28), cross="center")
    return F(name, status, *kids, F("Home indicator", d=None, w=130, h=5, r=3, fill="text/2", opacity=.6, at=(130, 831)),
             d="v", w=390, h=844, r=40, fill=fill, x=x, y=0, clip=True, stroke="border/strong", sw=2)


def labelled(kind, glyph, label):
    return X("Call button labelled", {"Label": label}, name=label, nested={"Button": {"Kind": kind, "Glyph": glyph, "_comp": "Call button", "_size": (68, 68)}})


def mobile_screens():
    back = lambda: X("Icon button", {"Glyph": "back"}, name="Back", w=44, h=44)
    tabs = F("Tabs", X("Tab item", {"State": "on", "Label": "Chats", "Glyph": "chatb"}), X("Tab item", {"Label": "Requests", "Glyph": "inbox"}),
             X("Tab item", {"Label": "You", "Glyph": "user"}), w="fill", h=78, pad=(6, 12, 22, 12), main="spaceBetween", fill="bg/rail")
    chats = [F("Body", rail(68), F("Column", F("Title", T("Chats", "heading"), SP(), X("Icon button", {"Glyph": "plus"}, name="Add a contact", w=44, h=44), w="fill", pad=(10, 8, 0, 16), cross="center"),
                                  F("Top", X("Find", w="fill", h=44), d="v", w="fill", pad=(8, 12)), F("List", rows(open_alice=False), d="v", w="fill", pad=(0, 6)), SP(d="v"),
                                  F("Connection", F("Dot", d=None, w=7, h=7, r=4, fill="teal"), T("Connected · 3 networks", "label", "teal"), gap=6, cross="center", pad=(0, 16, 10, 16)),
                                  d="v", w="fill", h="fill", fill="bg/panel", r=18), w="fill", h="fill"), tabs]

    def mhead(mark="ok"):
        tag = {"ok": X("Chip", {"Label": "Verified"}, name="Verified"), "warn": X("Chip", {"Kind": "warn", "Label": "Check again", "Glyph": "alert"}, name="Check again")}[mark]
        return F("Chat header", back(), avatar(36, **ALICE), F("Who", T("Alice Martin", "name"), tag, d="v", w="fill"),
                 X("Icon button", {"Glyph": "phone"}, name="Voice call", w=44, h=44), X("Icon button", {"Glyph": "video"}, name="Video call", w=44, h=44),
                 w="fill", h=56, pad=(0, 6, 0, 4), gap=8, cross="center")

    def title_bar(title):
        return F("Title bar", back(), T(title, "name"), w="fill", h=56, pad=(0, 6, 0, 4), gap=8, cross="center")

    top = lambda t="04:31": F("Top", cue(at=None), SP(), T(t, "support", "text/2"), w="fill", cross="center")
    call = [F("Call", top(), SP(d="v"),
              F("Talking ring", avatar(148, **ALICE), pad=4, r="radius/pill", stroke="teal", sw=3, clip=False), T("Alice Martin", "title"),
              F("Deafened line", IC("headoff", 16, "call/off-text"), T("Deafened. You hear nothing and Alice cannot hear you.", "support", "call/off-text", w=260, align="center"), gap=8), SP(d="v"),
              F("Controls", F("Row 1", labelled("off", "micoff", "Muted"), labelled("off", "headoff", "Deafened"), labelled("default", "speaker", "Speaker"), w="fill", main="spaceBetween"),
                F("Row 2", labelled("default", "video", "Camera"), labelled("default", "chatb", "Chat"), labelled("end", "hang", "Hang up"), w="fill", main="spaceBetween"), d="v", w="fill", gap=22, pad=(0, 10)),
              d="v", w="fill", h="fill", gap=12, pad=(16, 20, 44, 20), cross="center")]
    welcome = [F("Welcome", SP(d="v"), IMG(LOGO, 132, 132, name="Logo", mode="fit"), T("Welcome to Pigeon Swarm", "title", w="fill", align="center"),
                 T("Chats and calls only you and your friends can read. No phone number, no email.", "body", "text/2", w="fill", align="center"), SP(d="v"),
                 btn("Create an account", w="fill"), btn("I already have an account", "neutral", w="fill"), btn("Link this device to my account", "ghost", w="fill"),
                 d="v", w="fill", h="fill", gap=12, pad=(40, 24), cross="center")]
    add = [title_bar("Add a contact"), LINE(),
           F("Body", F("Ways", X("Segment", {"State": "on", "Label": "Username"}), X("Segment", {"Label": "Link"}), X("Segment", {"Label": "Code"}), X("Segment", {"Label": "QR"}), gap=4, pad=4,
                       r="radius/pill", fill="bg/field"),
             field("Username", "alice", "focus", "Ask your friend for it. It looks like alice or alice#K7Q2."), T("People we found", "label", "text/3"),
             person("Alice Martin", "alice#K7Q2-M9XD-3F6T-HW48", dict(ALICE, img=None), True), person("alice", "alice#9ZP4-E6WT-B2NH-J5RC", OTHER_ALICE),
             note("Check the letters after the # with your friend.", "Names are not unique.", "warn"), SP(d="v"), btn("See profile", w="fill"),
             d="v", w="fill", h="fill", gap=14, pad=(16, 16, 34, 16))]
    sheet = picker(cell=86, width=390, sheet=True)
    sheet["at"] = (0, 844 - 440)
    stickers = [mhead(), LINE(), stream(phone=True), composer(True), F("Dim", d=None, w=390, h=844, fill="bg/scrim", at=(0, 0)), sheet]
    info = [title_bar("Chat details"), profile_top(ALICE, 390),
            F("Words", F("Name", F("Line", T("Alice Martin", "heading"), X("Chip", {"Label": "Verified"}), gap=8, cross="center"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/3"), d="v"),
              T("Climbing, bad puns, good pasta.", "body", "text/2", w="fill"),
              F("In common", T("In common", "label", "text/3"), F("Networks", chip("Public network", "line", "globe"), chip("Casa Rivera", "line", "lock"), gap=6), d="v", gap=6),
              menu(("shield", "Safety number", "Compared on 12 November", True, False), ("key", "Keys and devices", "2 devices", True, False), ("ban", "Block Alice", None, False, True)),
              d="v", w="fill", gap=14, pad=(0, 16, 34, 16))]
    paused = F("Paused", IC("alert", 22, "danger"),
               F("Words", T("Sending is paused", "body/strong", w="fill"),
                 T("Alice’s keys changed. It may be a new phone, or someone pretending to be her. Compare the number again.", "support", "text/2", w="fill"),
                 btn("Compare number", "primary", True), d="v", w="fill", gap=8), w="fill", gap=12, pad=(14, 16), r="radius/md", fill="danger/bg", stroke="danger/edge")
    hold = [mhead("warn"), LINE(),
            F("Messages", day("Today"), message("them", "Alice Martin", "17:58", "Yes!! That one"), message("me", "Sam Rivera", "18:02", "See you at six"),
              F("System", X("System line", {"Text": "Alice’s keys changed", "Glyph": "alert"}), w="fill", main="center", pad=(6, 0)),
              d="v", w="fill", h="fill", main="max", pad=(0, 0, 8, 0), clip=True), F("Hold", paused, d="v", w="fill", pad=(0, 8, 28, 8))]
    ring = [F("Call", top(""), SP(d="v"), avatar(148, **ALICE), T("Alice Martin", "title"), T("Voice call", "body", "text/2"), SP(d="v"),
              F("Controls", labelled("end", "hang", "Decline"), labelled("go", "phone", "Answer"), w="fill", main="spaceBetween", pad=(0, 28)),
              d="v", w="fill", h="fill", gap=12, pad=(16, 20, 44, 20), cross="center")]
    video = [F("Video", IMG(A + "video-alice.jpg", 390, 798, name="Alice's video", at=(0, 0)), cue(True, at=(14, 8)),
               F("Timer", T("06:40", "support", "text/on-brand"), h=24, pad=(0, 10), cross="center", r="radius/pill", fill="bg/scrim", at=(316, 8)),
               F("Name tag", T("Alice Martin", "support/strong"), h=28, pad=(0, 12), cross="center", r="radius/pill", fill="bg/scrim", at=(14, 798 - 156)),
               F("Your picture", avatar(52, **ME), w=104, h=148, r="radius/md", fill="bg/panel", stroke="border/strong", sw=2, main="center", cross="center", at=(272, 798 - 272)),
               F("Controls", callbtn("default", "mic", "Mute"), callbtn("default", "head", "Deafen"), callbtn("on", "video", "Camera on"), callbtn("default", "flip", "Flip camera"),
                 X("Call button", {"Kind": "end", "Glyph": "hang", "_size": (60, 50)}, name="Hang up"), gap=10, pad=(10, 12), r="radius/pill", fill="bg/scrim", at=(33, 798 - 100)),
               d=None, w="fill", h="fill", fill="bg/stage", clip=True)]
    return place([phone("Phone / welcome", welcome, 0, "bg/rail"), phone("Phone / chats", chats, 0, "bg/rail"), phone("Phone / add a contact", add, 0, "bg/panel"),
                  phone("Phone / conversation", [mhead(), LINE(), stream(phone=True), composer(True)], 0), phone("Phone / stickers", stickers, 0),
                  phone("Phone / chat details", info, 0, "bg/panel"), phone("Phone / keys changed", hold, 0), phone("Phone / incoming call", ring, 0, "bg/stage"),
                  phone("Phone / call deafened", call, 0, "bg/stage"), phone("Phone / video call", video, 0, "bg/stage")])


# ---------------------------------------------------------------- shared pieces of the later screens
def btn(label, kind="primary", small=False, glyph=None, w=None, state=None, name=None):
    props = {"Kind": kind, "Label": label, "Icon": bool(glyph)}
    if state:
        props["State"] = state
    if glyph:
        props["Glyph"] = glyph
    return X("Button small" if small else "Button", props, name=name or label, w=w)


def field(label, value, state="filled", help_text=None, glyph=None, w="fill"):
    props = {"State": state, "Label": label, "Value": value, "Show help": bool(help_text), "Icon": bool(glyph)}
    if help_text:
        props["Help"] = help_text
    if glyph:
        props["Glyph"] = glyph
    return X("Field", props, name=label, w=w)


def note(text, title=None, kind="info", glyph=None, w="fill"):
    props = {"Kind": kind, "Text": text, "Show title": bool(title)}
    if title:
        props["Title"] = title
    if glyph:
        props["Glyph"] = glyph
    return X("Note", props, name="Note", w=w)


def chip(label, kind="ok", glyph=None, name=None, at=None):
    props = {"Kind": kind, "Label": label, "Icon": bool(glyph)}
    if glyph:
        props["Glyph"] = glyph
    return X("Chip", props, name=name or label, at=at)


def menu(*items):
    """items: (glyph, title, subtitle or None, chevron, danger)."""
    kids = []
    for i, (glyph, title, sub, chevron, danger) in enumerate(items):
        if i:
            kids.append(LINE())
        props = {"Kind": "danger" if danger else "default", "Title": title, "Show sub": bool(sub), "Chevron": chevron, "Glyph": glyph}
        if sub:
            props["Sub"] = sub
        kids.append(X("Menu row", props, name=title, w="fill"))
    return F("Menu", *kids, d="v", w="fill", r="radius/md", fill="bg/field", clip=True)


def big_avatar(person, size=84, ring="bg/panel"):
    return X("Avatar", {"Size": str(size), "Initial": "" if person.get("img") else person["initial"]}, name="Avatar", fill=person.get("color"), img=person.get("img"),
             root={"stroke": ring, "strokeWeight": 5, "strokeAlign": "outside"})


def profile_top(person, width, banner=A + "banner-alice.jpg", height=104):
    """Banner with the avatar hanging over its lower edge."""
    art = IMG(banner, width, height, name="Banner", at=(0, 0)) if banner else F("Banner", d=None, w=width, h=height, fill=person["color"], at=(0, 0))
    hang = big_avatar(person)
    hang["at"] = (20, height - 46)
    return F("Profile top", art, hang, d=None, w=width, h=height + 50, clip=False)


def scrim(*kids):
    return F("Scrim", *kids, w=DESK_W, h=DESK_H, fill="bg/scrim", main="center", cross="center", at=(0, 0))


def modal(name, *kids, w=560, foot=None, title=None, pad=True):
    head = F("Modal head", T(title, "heading"), SP(), X("Icon button", {"Glyph": "x"}, name="Close"), w="fill", pad=(20, 16, 6, 24), cross="center") if title else None
    body = F("Modal body", *kids, d="v", w="fill", gap=14, pad=(8, 24, 24, 24) if pad else 0)
    tail = F("Modal foot", *foot, w="fill", gap=10, pad=(14, 24), fill="bg/field", cross="center") if foot else None
    return F(name, head, body, tail, d="v", w=w, r=22, fill="bg/panel", stroke="border/soft", shadow=True, clip=True)


def qr(size=200):
    return F("QR code", IMG(E + "qr-sample.png", size - 24, size - 24, name="Code"), w=size, h=size, pad=12, r="radius/md", fill="paper")


def gate(name, *kids, w=560):
    card = F("Card", *kids, d="v", w=w, gap=18, pad=(36, 40), r="radius/xl", fill="bg/panel", stroke="border/soft")
    return F(name, card, w=DESK_W, h=DESK_H, fill="bg/rail", main="center", cross="center")


def foot(left, right):
    return F("Actions", left, SP(), right, w="fill", cross="center")


SEED = "lmsc pyw7 y0l1 75mm hpn4 bpr1 hgc4 7xnv 3my6 ozo9 lihv x0tc 02d4 a8zv sa09 xk9h".split()


def first_run_screens():
    welcome = gate("First run / welcome",
                   F("Hero", IMG(LOGO, 112, 112, name="Logo", mode="fit"), w="fill", main="center"),
                   T("Welcome to Pigeon Swarm", "title", w="fill", align="center"),
                   T("Chat and call the people you care about. Nobody in the middle can read or listen, not even the nodes that carry your messages.", "body", "text/2", w="fill", align="center"),
                   F("Facts", chip("No email", "info"), chip("No phone number", "info"), chip("No company server", "info"), w="fill", gap=8, main="center"),
                   F("Choices", btn("Create an account", w="fill"), btn("I already have an account", "neutral", w="fill"), d="v", w="fill", gap=10), w=460)
    node = gate("First run / choose a node", T("Step 1 of 4", "support", "text/3"), T("Choose a node", "title"),
                T("A node stores your encrypted messages. Your account does not belong to it, and you can use other nodes later.", "body", "text/2", w="fill"),
                field("Node address", "Paste the address you were given", "empty", "The owner of the node can give you the address or a QR code."),
                F("Found", T("Found on your network", "support/strong", "text/2"),
                  F("Node", IC("server", 20, "teal"), T("Home node on 192.168.1.20", "body/strong"), w="fill", pad=(14, 16), gap=12, cross="center", r="radius/sm", stroke="border/strong"), d="v", w="fill", gap=6),
                foot(btn("Back", "ghost"), btn("Connect")))
    grid = F("Seed", *[F(f"Row {r + 1}", *[X("Seed group", {"Number": str(r * 4 + c + 1), "Group": SEED[r * 4 + c]}, w="fill") for c in range(4)], w="fill", gap=8) for r in range(4)],
             d="v", w="fill", gap=8)
    seed = gate("First run / recovery seed", T("Step 3 of 4", "support", "text/3"), T("Your recovery seed", "title"),
                T("Write all 16 groups on paper, in order, exactly as shown. Letters are lowercase.", "body", "text/2", w="fill"), grid,
                T("0 is the number zero and o is a letter. 1 is the number one and l is a letter.", "support", "text/2", w="fill"),
                foot(btn("Cancel setup", "ghost"), btn("Continue")))
    you = gate("First run / how people see you", F("Head", T("How people see you", "title"), T("You can change all of this later in My account.", "body", "text/2"), d="v", w="fill"),
               field("Display name", "Sam Rivera", "filled", "Anything you like. It does not have to be unique."),
               field("Username", "sam", "focus", "Lowercase letters, numbers, dot and underscore."),
               note("The second part comes from your account and cannot be faked.", "Your full username is sam#4HTD-9P2K-XW6M-R3QA"),
               F("Find me", X("Radio card", {"State": "on", "Title": "People can find me by name", "Text": "Searching for “sam” in a network you are in shows you."}, w="fill"),
                 X("Radio card", {"Title": "Only with my full username, link or QR code", "Text": "You decide who gets it."}, w="fill"), d="v", w="fill", gap=10),
               foot(SP(), btn("Done")))
    return place([welcome, node, seed, you])


def empty_main():
    return F("Empty", F("Box", IMG(LOGO, 132, 132, name="Logo", mode="fit"), T("It is quiet in here", "title"),
                        T("Add someone to start talking. Send them your invite, or look them up by username.", "body", "text/2", w="fill", align="center"),
                        F("Actions", btn("Add a contact", glyph="plus"), btn("Share my invite", "neutral", glyph="link"), gap=10), d="v", w=440, gap=14, cross="center"),
             w="fill", h="fill", main="center", cross="center")


def person(name, username, who, selected=False):
    return X("Person", {"State": "selected" if selected else "default", "Name": name, "Username": username}, name=name, w="fill",
             nested={"Avatar": {"Initial": who["initial"]}}, over={"Avatar": {"fill": who["color"]}})


def contact_screens():
    empty = [empty_main()]
    add = modal("Add a contact", F("Two columns",
                                   F("Search", field("Username, invite link or code", "alice", "focus", glyph="search"),
                                     T("2 people named “alice” in the Public network", "support", "text/2"),
                                     person("Alice Martin", "alice#K7Q2-M9XD-3F6T-HW48", dict(ALICE, img=None), True),
                                     person("alice ✦", "alice#9ZP4-E6WT-B2NH-J5RC", OTHER_ALICE),
                                     note("Anyone can call themselves alice. The letters after the # tell two people apart: ask your friend for theirs, or use their link or QR code. "
                                          "A search by name may also miss people.", "Names are not unique.", "warn"), d="v", w="fill", gap=12),
                                   F("Invite", qr(), T("Your invite", "body/strong"), T("sam#4HTD-9P2K-XW6M-R3QA", "code/small", "text/2"),
                                     F("Share", btn("Copy link", "neutral", True, "link"), btn("Scan", "neutral", True), gap=8), d="v", w=200, gap=10, cross="center"),
                                   w="fill", gap=20), w=760, title="Add a contact")
    who = modal("Who is this", profile_top(ALICE, 560),
                F("Words", F("Name", T("Alice Martin", "heading"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/2"), d="v"),
                  chip("Not verified", "warn", "alert"),
                  T("Designer in Lisbon. Ask me about kerning, bikes or the best custard tart in town.", "body", "text/2", w="fill"),
                  note("Your first message arrives as a request. Alice chooses whether to accept it."), d="v", w="fill", gap=12, pad=(4, 24, 24, 24)),
                w=560, pad=False, foot=[btn("Back", "ghost"), SP(), btn("Send a message")])
    start = F("Start of chat", profile_top(ALICE, 560),
              F("Words", T("Alice Martin", "heading"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/3"),
                F("Private", IC("lock", 15, "teal"), T("Only you and Alice can read or hear what happens here.", "support", "text/2"), gap=8, cross="center"), d="v", w="fill", gap=6, pad=(0, 20, 18, 20)),
              d="v", w=560, r="radius/lg", fill="bg/panel", stroke="border/soft", clip=True)
    first = [header(chip=None), LINE(),
             F("Messages", F("Start", start, w="fill", pad=(0, 20, 14, 20)), day("Tuesday, 3 November"),
               message("me", "Sam Rivera", "17:20", "Hi Alice! It is Sam, from the Tuesday pottery class.",
                       X("Status line", {"Text": "Sent as a request. Alice sees it when she opens the app and can accept or ignore it."})),
               d="v", w="fill", h="fill", main="max", pad=(0, 0, 8, 0), clip=True),
             F("Composer area", X("Composer", {"Placeholder": "You can write again once Alice accepts", "Emoji button": False}, w="fill", opacity=.6), d="v", w="fill", pad=(0, 16, 16, 16))]
    bruno = BRUNO
    request = [F("Request", F("Card", profile_top(bruno, 480, banner=None),
                              F("Words", F("Name", T("Bruno wants to talk to you", "heading"), T("bruno#T8VN-2C5J-QH7E-M4XB", "code/small", "text/2"), d="v"),
                                F("First message", T("Hi Sam, it is Bruno from the climbing gym. Alice gave me your username.", w="fill"), w="fill", pad=(12, 14), r="radius/sm", fill="bg/field"),
                                note("You have not talked before, so the picture and banner stay hidden. If you accept, Bruno can write and call you."),
                                F("Actions", btn("Accept"), btn("Ignore", "neutral"), SP(), btn("Block", "danger"), w="fill", gap=10, cross="center"),
                                d="v", w="fill", gap=12, pad=(4, 24, 24, 24)),
                              d="v", w=480, r="radius/lg", fill="bg/panel", stroke="border/soft", clip=True), w="fill", h="fill", main="center", cross="center")]
    return place([desktop("Contacts / empty home", empty, 0, communities=False, chats="none"),
                  desktop("Contacts / add a contact", [empty_main()], 0, communities=False, chats="none", overlay=scrim(add)),
                  desktop("Contacts / who is this", [empty_main()], 0, communities=False, chats="none", overlay=scrim(who)),
                  desktop("Contacts / first message", first, 0, communities=False, chats="alice"),
                  desktop("Contacts / incoming request", request, 0, communities=False, chats="alice", request=True, open_alice=False)])


def history(nudge=False):
    kids = [day("Thursday, 12 November"),
            message("them", "Alice Martin", "20:41", "Best pasta I had all year. Look at that sky on the way home", IMG(A + "photo-sunset.jpg", 300, 200, r=14, name="Photo")),
            F("System", X("System line", {"Text": "Alice added a new device · 28 November", "Glyph": "device"}), w="fill", main="center", pad=(6, 0)),
            day("Yesterday"), message("me", "Sam Rivera", "09:12", "Dinner tomorrow? I owe you one"), message("them", "Alice Martin", "09:30", "Yes please"),
            day("Today"), message("them", "Alice Martin", "17:52", "Are we still on for six?", "I booked the table by the window."),
            message("me", "Sam Rivera", "17:55", "Yes! I am bringing the lemon pasta recipe"), message("them", "Alice Martin", "18:03", "See you at six"),
            F("Nudge", X("Nudge"), w="fill", pad=(4, 20, 10, 20)) if nudge else None]
    return F("Messages", *kids, d="v", w="fill", h="fill", main="max", pad=(0, 0, 8, 0), clip=True)


def details(verified=False, width=340):
    common = F("In common", T("In common", "label", "text/3"), F("Networks", chip("Public network", "line", "globe"), chip("Casa Rivera", "line", "lock"), gap=6),
               T("Worked out on this device from what you already see as a member. Nothing is asked to any node.", "support", "text/2", w="fill"), d="v", w="fill", gap=6) if verified else None
    return F("Chat details", profile_top(ALICE, width),
             F("Words", F("Name", T("Alice Martin", "heading"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/3"), d="v"),
               chip("Verified by you on 3 Dec") if verified else chip("Not verified yet", "warn", "alert"),
               T("Designer in Lisbon. Ask me about kerning, bikes or the best custard tart in town.", "support", "text/2", w="fill"), common,
               menu(("shield", "Verify Alice", "Compare a number, once", True, False), ("key", "Keys and devices", "2 devices", True, False)),
               menu(("image", "Photos, files and links", None, False, False), ("bell", "Notifications", None, False, False), ("ban", "Block Alice", None, False, True)),
               d="v", w="fill", gap=12, pad=(0, 18, 18, 18)),
             d="v", w=width, h="fill", fill="bg/panel", clip=True)


def kv(label, value, detail, action=None, tag=None, w="fill"):
    return F(label, F("Label", T(label, "support/strong", "text/2"), SP(), tag, w="fill", cross="center"),
             F("Value", T(value, "code/small", w="fill"), F("Action", T(action, "label", "text/2"), h=24, pad=(0, 10), r="radius/pill", fill="bg/raised", cross="center") if action else None,
               w="fill", gap=8, cross="center"),
             T(detail, "label", "text/3", w="fill"), d="v", w=w, gap=4, pad=(12, 14), r="radius/sm", fill="bg/field")


SAFETY = "30517 88204 61973 02458 77410 39562 14086 95723 60139 48275 21794 05368".split()


def security_screens():
    safety = F("Safety number", *[F(f"Row {r + 1}", *[T(SAFETY[r * 4 + c], "code") for c in range(4)], gap=18) for r in range(3)], d="v", gap=10, pad=(16, 18), r="radius/md", fill="bg/field")
    verify = modal("Verify", T("Alice sees the same number on her screen. Compare it in person or on a call you trust, not in this chat. You only do this once.", "body", "text/2", w="fill"),
                   F("Two columns", F("Number", safety, note("Chat details → Verify Sam. Together you can also scan each other’s code.", "Where does Alice find it?"), d="v", w="fill", gap=14),
                     F("Scan", qr(), btn("Scan Alice’s code", "neutral", True), d="v", w=200, gap=10, cross="center"), w="fill", gap=20),
                   w=760, title="Check that this is really Alice", foot=[btn("They do not match", "danger"), SP(), btn("Not now", "ghost"), btn("They match")])
    devices = F("Devices that can read this chat", F("Label", IC("device", 16, "text/2"), T("Devices that can read this chat", "support/strong", "text/2"), gap=8, cross="center"),
                F("Device 1", T("3F6T-HW48-K7Q2-M9XD", "code/small"), T("since 2 Nov", "label", "text/3"), gap=10, cross="center"),
                F("Device 2", T("W5JR-8N2C-QT4E-B7XA", "code/small"), T("since 28 Nov", "label", "text/3"), chip("New", "info"), gap=10, cross="center"),
                T("Alice signed for both. You are told in the chat whenever she adds or removes one.", "label", "text/3", w="fill"), d="v", w="fill", gap=6, pad=(12, 14), r="radius/sm", fill="bg/field")
    keys = modal("Keys and devices", F("Tabs", X("Segment", {"State": "on", "Label": "Alice"}), X("Segment", {"Label": "You"}), gap=4, pad=4, r="radius/pill", fill="bg/field"),
                 T("You never need these to chat. They are here so you, or someone you trust, can check them against what Alice’s own device shows.", "body", "text/2", w="fill"),
                 kv("Account number", "K7Q2 M9XD 3F6T HW48 2B9N C5VJ 7RGA P0ES D4MZ 8KTY 6HQW 1XF3 N", "Never changes. The username ends with its first 16 characters.", "Copy", chip("Verified")),
                 F("Identity keys", kv("Identity key", "05A1 7C3E 9B24 F6D0 …", "Classical", "Show"), kv("Post-quantum identity key", "E82F 40B7 1D95 6AC3 …", "ML-DSA-87", "Show"), w="fill", gap=12),
                 devices, w=760, title="Keys and devices")
    base = lambda **k: [header(**k), LINE()]
    hold = F("Hold", X("Hold bar", {"Text": "This happens when someone restores an account, and also if someone is pretending to be Alice. Sending is paused until you compare the number with her again."},
                       w="fill"), d="v", w="fill", pad=(0, 16, 16, 16))
    return place([desktop("Security / chat details", base(chip=None, panel_open=True) + [history(True), composer()], 0, communities=False, panel=details()),
                  desktop("Security / verify", base(chip=None, panel_open=True) + [history(True), composer()], 0, communities=False, panel=details(), overlay=scrim(verify)),
                  desktop("Security / keys and devices", base(panel_open=True) + [history(), composer()], 0, communities=False, panel=details(True), overlay=scrim(keys)),
                  desktop("Security / keys changed", base(chip="warn") + [history(), hold], 0, communities=False),
                  desktop("Security / three networks", base() + [history(), composer()], 0)])


def composer_with(*above, text):
    box = F("Composer", *above,
            F("Row", X("Icon button", {"Glyph": "plus"}, name="Attach"), T(text, "body", w="fill"), X("Icon button", {"Glyph": "sticker"}, name="Stickers"),
              X("Icon button", {"Glyph": "smile"}, name="Emoji"), F("Send", IC("send", 17, "text/on-brand"), w=36, h=36, r="radius/pill", fill="brand", main="center", cross="center"),
              w="fill", h=52, gap=4, cross="center"), d="v", w="fill", gap=8, pad=(10, 8, 0, 8), r="radius/md", fill="bg/raised")
    return F("Composer area", box, d="v", w="fill", pad=(0, 16, 16, 16))


def thumb(path):
    return F("Photo to send", IMG(path, 96, 96, r=12, name="Photo", at=(0, 0)),
             F("Remove", IC("x", 12, "text/on-brand"), w=22, h=22, r="radius/pill", fill="bg/scrim", main="center", cross="center", at=(69, 5)), d=None, w=96, h=96)


def sticker_grid(names, cell):
    return [F(f"Row {i // 4 + 1}", *[F(n, IMG(A + f"stk-{n}.png", cell - 14, cell - 14, name=f"Sticker {n}", mode="fit"), w=cell, h=cell, main="center", cross="center", r=12,
                                       fill="bg/hover" if n == "hi" and i == 0 and len(names) > 4 else None) for n in names[i:i + 4]], gap=4) for i in range(0, len(names), 4)]


STICKERS = ["hi", "love", "laugh", "ok", "sleepy", "party", "sad", "coffee"]


def emoji_picker(at=None, width=392):
    tab = lambda glyph, on=False: F(glyph, IC(glyph, 18, "teal" if on else "text/3"), w=34, h=34, r=10, fill="bg/raised" if on else None, main="center", cross="center")
    return F("Emoji picker", F("Top", X("Segment", {"State": "on", "Label": "Emoji"}), X("Segment", {"Label": "Stickers"}), SP(), X("Icon button", {"Glyph": "x"}, name="Close"),
                               w="fill", gap=6, pad=(10, 12), cross="center"), LINE(),
             F("Search", X("Find", {"Placeholder": "Search emoji"}, w="fill"), d="v", w="fill", pad=(10, 12, 0, 12)),
             F("Recent", T("Recent", "label", "text/3"), IMG(E + "emoji-recent.png", width - 24, 44, name="Recent emoji", mode="fit"), d="v", w="fill", gap=6, pad=(10, 12, 0, 12)),
             F("All", T("Smileys and people", "label", "text/3"), IMG(E + "emoji-grid.png", width - 24, 220, name="Emoji", mode="fit"), d="v", w="fill", gap=6, pad=(10, 12, 12, 12)),
             F("Groups", tab("clock"), tab("smile", True), tab("user"), tab("globe"), tab("image"), tab("bell"), w="fill", gap=6, pad=(8, 12), cross="center", fill="bg/field"),
             d="v", w=width, r="radius/lg", fill="bg/panel", stroke="border/strong", shadow=True, clip=True, at=at)


def picker(cell=90, width=392, at=None, sheet=False):
    return F("Sticker picker",
             F("Grabber", d=None, w=40, h=4, r=2, fill="border/strong") if sheet else None,
             F("Top", X("Segment", {"Label": "Emoji"}), X("Segment", {"State": "on", "Label": "Stickers"}), SP(), None if sheet else X("Icon button", {"Glyph": "x"}, name="Close"),
               w="fill", gap=6, pad=(10, 12), cross="center"), None if sheet else LINE(),
             F("Recent", T("Recent", "label", "text/3"), *sticker_grid(["love", "laugh", "ok"], cell), d="v", w="fill", gap=4, pad=(12, 12, 4, 12)),
             F("Pack", T("Pigeon", "label", "text/3"), *sticker_grid(STICKERS, cell), d="v", w="fill", gap=4, pad=(8, 12, 12, 12)),
             None if sheet else F("Packs", F("Recent tab", IC("clock", 18, "teal"), w=34, h=34, main="center", cross="center"),
                                  F("Pigeon tab", IMG(A + "stk-hi.png", 26, 26, name="Pack", mode="fit"), w=34, h=34, r=10, fill="bg/raised", main="center", cross="center"), SP(),
                                  IC("plus", 14, "text/2"), T("Add a pack", "support/strong", "text/2"), w="fill", gap=6, pad=(8, 12), cross="center", fill="bg/field"),
             d="v", w=width, r=24 if sheet else "radius/lg", fill="bg/panel", stroke=None if sheet else "border/strong", shadow=not sheet, clip=True, at=at,
             cross="center" if sheet else "min", pad=(8, 0, 30, 0) if sheet else 0)


def chat_screens():
    top = [header(), LINE()]
    tray = F("Tray", thumb(A + "photo-sunset.jpg"), thumb(A + "photo-pasta.jpg"),
             F("Add more", IC("plus", 20, "text/3"), w=96, h=96, r=12, stroke="border/strong", sw=2, main="center", cross="center"), gap=10, pad=(0, 6))
    preview = F("Preview", X("Link card", w="fill", over={"Thumb": {"img": A + "photo-pasta.jpg"}}),
                F("Why", IC("lock", 13, "teal"), T("Your device made this preview. Alice’s app never opens the link.", "label", "text/3"), SP(), T("Turn previews off", "label", "text/brand"),
                  w="fill", gap=8, pad=(0, 8), cross="center"), d="v", w="fill", gap=8)
    viewer = F("Photo viewer", F("Bar", avatar(40, **ALICE), F("Who", T("Alice Martin", "body/strong"), T("Yesterday at 20:41", "label", "text/3"), d="v"), SP(),
                                 btn("Save", "neutral", True, "save"), btn("Forward", "neutral", True, "forward"), X("Icon button", {"Glyph": "x"}, name="Close"),
                                 w="fill", h=64, gap=12, pad=(0, 20), cross="center"),
               F("Stage", X("Call button", {"Kind": "default", "Glyph": "left", "_size": (44, 44)}, name="Previous"), IMG(A + "photo-sunset.jpg", 1140, 760, r=10, name="Photo"),
                 X("Call button", {"Kind": "default", "Glyph": "chev", "_size": (44, 44)}, name="Next"), w="fill", h="fill", gap=40, main="center", cross="center", pad=(0, 0, 40, 0)),
               d="v", w=DESK_W, h=DESK_H, fill="bg/viewer", at=(0, 0))
    typing = F("Typing", T("Alice is typing", "support", "text/3"), w="fill", h=22, pad=(0, 22), cross="center")
    return place([desktop("Chat / conversation", top + [stream(), typing, composer()], 0),
                  desktop("Chat / attach photos", top + [stream(), composer_with(tray, text="Dinner is ready")], 0),
                  desktop("Chat / link preview", top + [stream(), composer_with(preview, text="This one? cocina.example/lemon-pasta")], 0),
                  desktop("Chat / photo viewer", top + [stream(), composer()], 0, overlay=viewer),
                  desktop("Chat / stickers", top + [stream(), composer()], 0, overlay=picker(at=(DESK_W - 16 - 392, DESK_H - 78 - 470))),
                  desktop("Chat / emoji", top + [stream(), composer()], 0, overlay=emoji_picker(at=(DESK_W - 16 - 392, DESK_H - 78 - 470)))])


def calling_stage():
    return F("Call stage", cue(), F("Tiles", X("Call tile", {"Name": "Alice Martin"}, name="Alice", over={"Avatar": {"img": ALICE["img"]}}, nested={"Avatar": {"Initial": ""}})),
             T("Calling Alice…", "support", "text/2"),
             controls(), d="v", w="fill", h=330, gap=18, main="center", cross="center", fill="bg/stage")


def call_screens():
    top = [header(), LINE()]
    toast = F("Incoming call", F("Who", avatar(52, **ALICE), F("Words", T("Alice Martin", "name"), F("Kind", IC("phone", 13, "text/2"), T("Voice call · private", "support", "text/2"), gap=6, cross="center"), d="v"),
                                 gap=12, cross="center"),
              F("Actions", btn("Decline", "end", glyph="hang", w="fill"), btn("Answer", "go", glyph="phone", w="fill"), w="fill", gap=10),
              d="v", w=350, gap=14, pad=16, r="radius/lg", fill="bg/panel", stroke="border/strong", shadow=True, at=(DESK_W - 368, 18))
    bruno_main = [F("Chat header", avatar(40, **dict(BRUNO, img=A + "av-bruno.jpg")), F("Who", T("Bruno", "name"), T("bruno", "support", "text/3"), d="v"), SP(),
                    X("Icon button", {"Glyph": "phone"}), X("Icon button", {"Glyph": "video"}), X("Icon button", {"Glyph": "panel"}), w="fill", h=60, pad=(0, 16, 0, 20), gap=12, cross="center"), LINE(),
                  F("Messages", day("Yesterday"),
                    F("Message from Bruno", avatar(40, **dict(BRUNO, img=A + "av-bruno.jpg")),
                      F("Body", X("Message head", {"Name": "Bruno", "Time": "19:12"}, over={"Name": {"fill": BRUNO["ink"]}}), T("Sent the photos from Saturday"), T("The one on the overhang is the best"), d="v", gap=4, w="fill"), w="fill", pad=(5, 20), gap=14),
                    message("me", "Sam Rivera", "19:30", "Ha, I look terrified"), d="v", w="fill", h="fill", main="max", pad=(0, 0, 8, 0), clip=True),
                  F("Composer area", X("Composer", {"Placeholder": "Message Bruno"}, w="fill"), d="v", w="fill", pad=(0, 16, 16, 16))]
    stage_h = DESK_H - 61
    window = F("Shared window", F("Title bar", *[F("Dot", d=None, w=10, h=10, r=5, fill="#b9b5a8") for _ in range(3)], T("Lemon pasta — Notes", "label", "#23221f"), w="fill", h=34, gap=6, pad=(0, 12),
                                  cross="center", fill="#dedbd1"),
               F("Document", T("Lemon pasta for six", "heading", "#23221f"), T("600 g spaghetti, 3 lemons, 120 g butter, black pepper, parsley. Save a cup of pasta water.", "support", "#23221f", w=520),
                 *[F("Line", d=None, w=w, h=10, r=5, fill="#d9d5c8") for w in (560, 440, 500, 320)], d="v", w="fill", gap=10, pad=(26, 40)),
               d="v", w=MAIN_W - 120, h=stage_h - 156, r=12, fill="#f3f1ea", clip=True, at=(60, 60))
    share = F("Share stage", window,
              F("Sharing bar", IC("screen", 16, "text/on-brand"), T("You are sharing “Lemon pasta — Notes”", "support/strong", "text/on-brand"),
                F("Stop", T("Stop sharing", "label", "text/on-brand"), h=30, pad=(0, 12), r="radius/pill", fill="#00000047", cross="center"), h=42, gap=12, pad=(0, 6, 0, 14), cross="center",
                r="radius/pill", fill="call/end", at=(MAIN_W // 2 - 205, 12)),
              IMG(A + "video-alice.jpg", 210, 132, r=14, name="Alice's video", at=(18, stage_h - 154), stroke="border/strong", sw=2),
              dock(controls(sharing=True), stage_h - 92),
              d=None, w="fill", h="fill", fill="bg/stage", clip=True)
    video = desktop_screens()[3]["kids"][2]["kids"][2]
    return place([desktop("Call / calling", top + [calling_stage(), LINE(), stream(short=True), composer()], 0, in_call=True),
                  desktop("Call / incoming", bruno_main, 0, open_alice=False, overlay=toast),
                  desktop("Call / in a call", top + [stage(), LINE(), stream(short=True), composer()], 0, in_call=True),
                  desktop("Call / deafened", top + [stage(deaf=True), LINE(), stream(short=True), composer()], 0, in_call=True),
                  desktop("Call / video", top + [video], 0, in_call=True),
                  desktop("Call / sharing your screen", top + [share], 0, in_call=True),
                  desktop("Call / kept small", bruno_main, 0, in_call=True, open_alice=False, mini=True)])


def netcard(mark, color, name, chips, detail, username, node, communities):
    icon = F("Mark", IC("globe", 22, "text/on-brand") if mark == "globe" else T(mark, "body/strong", "text/on-brand"), w=48, h=48, r="radius/md", fill=color, main="center", cross="center")
    fact = lambda k, v: F(k, T(k, "support", "text/3"), T(v, "support/strong", "text/2"), gap=5)
    return F(name, F("Top", icon, F("Words", F("Title", T(name, "name"), *chips, gap=8, cross="center"), T(detail, "support", "text/2", w="fill"), d="v", w="fill", gap=4),
                     btn("Manage", "neutral", True), w="fill", gap=14, cross="center"), LINE(),
             F("Facts", fact("Username", username), fact("Node", node), fact("Communities", communities), gap=18, pad=(0, 0, 0, 62)),
             d="v", w="fill", gap=10, pad=(16, 18), r="radius/md", fill="bg/panel", stroke="border/soft")


def settings_screens():
    nav = F("Settings menu", F("Label", T("User settings", "label", "text/3"), pad=(0, 12, 8, 12)),
            *[X("Settings item", {"Label": label, "State": "on" if label == "My networks" else "default"}, w="fill") for label in ("My account", "Devices", "Security and recovery", "My networks", "Voice and video")],
            SP(d="v"), X("Settings item", {"Label": "‹ Back to chats"}, w="fill"), d="v", w=280, h="fill", gap=2, pad=(28, 12), fill="bg/panel")
    private = lambda: chip("Private", "line", "lock")
    body = F("My networks", F("Title", T("My networks", "title"), SP(), btn("Join a network", glyph="plus"), w="fill", cross="center"),
             T("You are the same person in every network. Your chats stay in one list; a network decides which nodes carry them and which communities you can join.", "body", "text/2", w="fill"),
             note("Taller Barro gets your new picture when one of your devices reaches it.", "Profile updated in 2 of 3 networks.", "warn", "clock"),
             netcard("globe", "avatar/2", "Public network", [chip("Connected")], "Open to everyone.", "sam · findable by name", "Home node", "1"),
             netcard("CR", "avatar/1", "Casa Rivera", [private(), chip("Connected")], "Members only. Joined 14 October.", "sam · full username only", "Home node", "2"),
             netcard("TB", "avatar/3", "Taller Barro", [private(), chip("Not reachable from this node", "warn")],
                     "Your Home node is not part of this network. Connect through one of its nodes to catch up.", "not published", "none", "1"),
             d="v", w=860, gap=16, pad=(32, 40))
    return place([F("Settings / my networks", nav, F("Content", body, w="fill", h="fill", fill="bg/chat"), w=DESK_W, h=DESK_H, fill="bg/chat", clip=True)])
