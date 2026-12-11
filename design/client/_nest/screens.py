# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Screens of the Nest design file, built only from instances of the main components, tokens and text styles."""

from components import A, LOGO, STK, todo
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


def rail(width=72, communities=True, add=True):
    sep = lambda: F("Network break", d=None, w=32, h=2, r=1, fill="border/strong")
    joined = [sep(), slot("PL", "avatar/2", "pub"), slot("Bk", "avatar/4", "pub"), sep(),
              slot("Fa", "avatar/1", "C", "unread"), slot("SL", "avatar/5", "C"), sep(), slot("SC", "avatar/3", "T")] if communities else []
    return F("Left bar", F("Home", X("Rail home"), F("Selected", d=None, w=4, h=32, r=2, fill="text/1", at=(-12, 8)), clip=False), *joined, X("Rail add") if add else None,
             d="v", w=width, h="fill", gap=10, pad=(12, 0), cross="center", fill="bg/rail", clip=False)


def row(name, preview, time, who, state="default", danger=False, call=False):
    over = {"Avatar": {k: v for k, v in (("fill", who.get("color")), ("img", who.get("img"))) if v}}
    if danger:
        over["Preview"] = {"fill": "danger"}
    if call:
        over["Preview"] = {"fill": "teal"}
    return X("Chat row", {"Name": name, "Preview": preview, "Time": time, "State": state}, name=f"Row {name}", w="fill",
             nested={"Avatar": {"Initial": "" if who.get("img") else who["initial"]}}, over=over)


def rows(open_alice=True, in_call=False, only_alice=False, preview="See you at six", held=False):
    if only_alice:
        return F("Chats", row("Alice Martin", preview, "17:20", HELD_ALICE if held else ALICE, "open" if open_alice else "default"), d="v", w="fill")
    return F("Chats",
             row("Alice Martin", "In a call" if in_call else preview, "18:03", ALICE, "open" if open_alice else "default", call=in_call),
             row("Bruno", "Sent the photos", "Yesterday", dict(BRUNO, img=A + "av-bruno.jpg")),
             row("Chen Wei", "Thanks, got it", "Mon", who("C", "chen#M2RT-5HXA-9QKD-7B3F", A + "av-chen.jpg")),
             row("Dana", "Missed call", "28 Nov", who("D", "dana#W8NC-3EJ6-TY1P-QZ5L"), danger=True),
             row("Eli", "Happy birthday!!", "3 Oct", who("E", "eli#B6GF-0VXM-R2HS-8KD9")), d="v", w="fill")


def side(in_call=False, mini=False, chats="all", request=False, status="Connected · 3 networks", open_alice=True, bruno_open=False, plain=False, settings_open=False):
    if chats == "none":
        listing = F("List", T("No chats yet.", "support", "text/3"), d="v", w="fill", pad=(6, 18))
    else:
        make_rows = mac_rows if plain else rows
        listing = F("List", make_rows(in_call=in_call, only_alice=chats in ("alice", "held"), open_alice=open_alice, held=chats == "held",
                                      preview="Hi Alice! It is Sam, from the…" if chats in ("alice", "held") else "See you at six"), d="v", w="fill", pad=(0, 8))
    asked = [F("Section", T("Requests", "label", "text/3"), SP(), None if plain else X("Badge", {"Count": "1"}), w="fill", pad=(8, 18, 6, 18), cross="center"),
             F("List", row("Bruno", "Hi Sam, it is Bruno from the…", "now", BRUNO, "open"), d="v", w="fill", pad=(0, 8))] if request else []
    return F("Side column", F("Top", X("Find", w="fill"), d="v", w="fill", pad=(12, 12, 6, 12)), *asked,
             F("Section", T("Direct messages", "label", "text/3"), SP(), X("Icon button", {"Glyph": "plus"}, name="New message"), w="fill", pad=(0, 10, 0, 18), cross="center"),
             listing, SP(d="v"),
             F("Call dock", X("Mini call", w="fill", over={"Avatar": {"img": ALICE["img"]}}, nested={"Avatar": {"Initial": ""}}), d="v", w="fill", pad=(0, 8)) if mini else None,
             F("Me", X("User bar", {"Status": status}, w="fill", nested={"Settings": {"State": "hover"}} if settings_open else None), d="v", w="fill", pad=8),
             d="v", w=304, h="fill", fill="bg/panel")


def header(chip="ok", panel_open=False, person=None):
    mark = {"ok": X("Chip", {"Label": "Verified"}, name="Verified"), "warn": X("Chip", {"Kind": "warn", "Label": "Keys changed", "Glyph": "alert"}, name="Keys changed"),
            "unverified": X("Chip", {"Kind": "warn", "Label": "Not verified", "Glyph": "alert"}, name="Not verified"), None: None}[chip]
    return F("Chat header", avatar(40, **(person or ALICE)),
             F("Who", F("Title", T("Alice Martin", "name"), mark, gap=8, cross="center"),
               T("alice", "support", "text/3", name="Username"), d="v"), SP(),
             X("Icon button", {"Glyph": "phone"}, name="Voice call"), X("Icon button", {"Glyph": "video"}, name="Video call"),
             X("Icon button", {"Glyph": "panel", "State": "hover" if panel_open else "default"}, name="Chat details"),
             w="fill", h=60, pad=(0, 16, 0, 20), gap=12, cross="center")


def message(who, name, time, *content, hovered=False, person=None):
    content = [T(c, w="fill") if isinstance(c, str) else c for c in content]
    person = person or (ME if who == "me" else ALICE)
    return F(f"Message from {name}", avatar(40, **person),
             F("Body", X("Message head", {"Who": who, "Name": name, "Time": time}, over={"Name": {"fill": person["ink"]}}), *content, d="v", gap=4, w="fill"),
             w="fill", pad=(5, 20), gap=14, fill="bg/hover" if hovered else None)


def day(label):
    return F("Day", X("Day line", {"Label": label}, w="fill"), d="v", w="fill", pad=(10, 20, 6, 20))


def reaction(count, emoji, mine=False):
    return X("Reaction", {"Count": count, "State": "mine" if mine else "default"}, over={"Emoji": {"img": A + f"emoji-{emoji}.png"}})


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
                    IMG(STK + "love.png", 112 if phone else 128, 112 if phone else 128, name="Sticker", mode="fit"))]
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
             F("Tiles", tile(**alice), tile("You", ME, muted=muted or no_mic, deaf=deaf), gap=16, opacity=.6 if dim else None), line,
             controls(muted, deaf, camera, False, no_mic), d="v", w="fill", h=330, gap=14 if line else 18, main="center", cross="center", fill="bg/stage")


def desktop(name, main_kids, x, in_call=False, overlay=None, panel=None, communities=True, mac=False, **side_args):
    """`mac`: the first macOS release, with no communities and no add-network button, and text-only chat rows."""
    if mac:
        communities = False
        side_args.setdefault("plain", True)
    if not communities:
        side_args.setdefault("status", "Connected · Home node")
    return F(name, rail(communities=communities, add=not mac), side(in_call=in_call, **side_args), F("Main", *main_kids, d="v", w="fill", h="fill", fill="bg/chat", clip=True), panel,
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
             found("Alice Martin", "alice#K7Q2-M9XD-3F6T-HW48", dict(ALICE, img=None), FINGERPRINTS["alice#K7Q2-M9XD-3F6T-HW48"]),
             found("alice", "alice#9ZP4-E6WT-B2NH-J5RC", OTHER_ALICE, FINGERPRINTS["alice#9ZP4-E6WT-B2NH-J5RC"]),
             note("Check the letters after the # with your friend.", "Names are not unique.", "warn"), SP(d="v"), btn("See profile", w="fill"),
             d="v", w="fill", h="fill", gap=14, pad=(16, 16, 34, 16))]
    sheet = picker(cell=86, width=390, sheet=True)
    sheet["at"] = (0, 844 - 440)
    stickers = [mhead(), LINE(), stream(phone=True), composer(True), F("Dim", d=None, w=390, h=844, fill="bg/scrim", at=(0, 0)), sheet]
    info = [title_bar("Chat details"), profile_top(ALICE, 390),
            F("Words", F("Name", F("Line", T("Alice Martin", "heading"), X("Chip", {"Label": "Verified"}), gap=8, cross="center"), T("alice#K7Q2-M9XD-3F6T-HW48", "code/small", "text/3"), d="v"),
              T("Climbing, bad puns, good pasta.", "body", "text/2", w="fill"),
              F("In common", T("In common", "label", "text/3"), F("Networks", chip("Public network", "line", "globe"), chip("Casa Rivera", "line", "lock"), gap=6), d="v", gap=6),
              menu(("shield", "Safety number", "Compared on 12 November", True, False), ("key", "Keys and devices", "2 devices", True, False), ("ban", "Block Alice", None, False, True, "contact-block")),
              d="v", w="fill", gap=14, pad=(0, 16, 34, 16))]
    paused = F("Paused", IC("alert", 22, "danger"),
               F("Words", T(keys_lost("Alice")[0], "body/strong", w="fill"),
                 T(keys_lost("Alice")[1]["paused"], "support", "text/2", w="fill"),
                 btn("Compare number", "primary", True), d="v", w="fill", gap=8), w="fill", gap=12, pad=(14, 16), r="radius/md", fill="danger/bg", stroke="danger/edge")
    hold = [mhead("warn"), LINE(),
            F("Messages", day("Today"), message("them", "Alice Martin", "17:58", "Yes!! That one"), message("me", "Sam Rivera", "18:02", "See you at six"),
              F("System", X("System line", {"Text": "Alice’s key may be broken", "Glyph": "alert"}), w="fill", main="center", pad=(6, 0)),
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


def field(label, value, state="filled", help_text=None, glyph=None, w="fill", reveal=None):
    """`reveal`: "Show" or "Hide" puts that control at the end of a secret field."""
    props = {"State": state, "Label": label, "Value": value, "Show help": bool(help_text), "Icon": bool(glyph), "Reveal": bool(reveal)}
    if reveal:
        props["Reveal label"] = reveal
    if help_text:
        props["Help"] = help_text
    if glyph:
        props["Glyph"] = glyph
    return X("Field", props, name=label, w=w)


def note(text, title=None, kind="info", glyph=None, w="fill"):
    props = {"Kind": kind, "Text": text, "Show title": bool(title), "Glyph": glyph or ("info" if kind == "info" else "alert")}
    if title:
        props["Title"] = title
    return X("Note", props, name="Note", w=w)


def chip(label, kind="ok", glyph=None, name=None, at=None):
    props = {"Kind": kind, "Label": label, "Icon": bool(glyph)}
    if glyph:
        props["Glyph"] = glyph
    return X("Chip", props, name=name or label, at=at)


def menu(*items):
    """items: (glyph, title, subtitle or None, chevron, danger[, todo key]). A todo key puts the marker beside the row."""
    kids = []
    for i, (glyph, title, sub, chevron, danger, *key) in enumerate(items):
        if i:
            kids.append(LINE())
        props = {"Kind": "danger" if danger else "default", "Title": title, "Show sub": bool(sub), "Chevron": chevron and not key, "Glyph": glyph}
        if sub:
            props["Sub"] = sub
        row = X("Menu row", props, name=title, w="fill")
        kids.append(F(f"{title} row", row, todo(key[0]), w="fill", cross="center", pad=(0, 12, 0, 0)) if key else row)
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
    return F("QR code", IMG(A + "qr-sample.png", size - 24, size - 24, name="Code"), w=size, h=size, pad=12, r="radius/md", fill="paper")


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
               note(HANDLE_NOTE, "Your full username is sam#4HTD-9P2K-XW6M-R3QA"),
               F("Find me", X("Radio card", {"State": "on", "Title": "People can find me by name", "Text": "Searching for “sam” in a network you are in shows you."}, w="fill"),
                 X("Radio card", {"Title": "Only with my full username, link or QR code", "Text": "You decide who gets it."}, w="fill"), d="v", w="fill", gap=10),
               foot(SP(), btn("Done")))
    return place([welcome, node, seed, you])


def empty_main(extra=None):
    return F("Empty", F("Box", IMG(LOGO, 132, 132, name="Logo", mode="fit"), T("It is quiet in here", "title"),
                        T("Add someone to start talking. Send them your invite, or look them up by username.", "body", "text/2", w="fill", align="center"),
                        F("Actions", btn("Add a contact", glyph="plus"), btn("Share my invite", "neutral", glyph="link"), gap=10), extra, d="v", w=440, gap=14, cross="center"),
             w="fill", h="fill", main="center", cross="center")


def person(name, username, who, selected=False):
    return X("Person", {"State": "selected" if selected else "default", "Name": name, "Username": username}, name=name, w="fill",
             nested={"Avatar": {"Initial": who["initial"]}}, over={"Avatar": {"fill": who["color"]}})


FINGERPRINTS = {"alice#K7Q2-M9XD-3F6T-HW48": "05A1 7C3E 9B24 F6D0", "alice#9ZP4-E6WT-B2NH-J5RC": "9C42 1E7A B803 D5F1"}
HANDLE_NOTE = "The second part comes from your account, so nobody else can have this exact full username. The safety number shows who someone is."


def keys_lost(name, pronoun="her"):
    """The title and the two sentences of a changed key. The mark appears only when there is proof that the contact's
    old key signed conflicting keys, so the key may have been stolen or broken; linking another device or restoring an account never causes it."""
    return (f"{name}’s key may have been stolen or broken",
            {"paused": f"Sending is paused. Talk to {pronoun} outside Pigeon Swarm, for example on a call you trust, before you trust this chat.",
             "warning": f"You can still write, but do not trust this chat until you have talked to {pronoun} outside Pigeon Swarm."})


def found(name, handle, person_, fingerprint):
    """One result of a search by name: never selected, labelled not verified, with the fingerprint of the account."""
    return F(name, avatar(40, **person_), F("Words", T(name, "body/strong"), T(handle, "code/small", "text/2"), T(f"Fingerprint {fingerprint}", "code/small", "text/3"), d="v", w="fill", gap=1),
             chip("Not verified", "warn", "alert"), w="fill", gap=12, pad=(10, 12), cross="center", r="radius/sm", stroke="border/soft")


def contact_screens():
    empty = [empty_main()]
    add = modal("Add a contact", F("Two columns",
                                   F("Search", field("Username, invite link or code", "alice", "focus", glyph="search"),
                                     T("2 people named “alice” in the Public network", "support", "text/2"),
                                     found("Alice Martin", "alice#K7Q2-M9XD-3F6T-HW48", dict(ALICE, img=None), FINGERPRINTS["alice#K7Q2-M9XD-3F6T-HW48"]),
                                     found("alice", "alice#9ZP4-E6WT-B2NH-J5RC", OTHER_ALICE, FINGERPRINTS["alice#9ZP4-E6WT-B2NH-J5RC"]),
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
    first = [header(chip="unverified", person=HELD_ALICE), LINE(),
             F("Messages", F("Start", intro_card(True), w="fill", pad=(0, 20, 14, 20)), day("Tuesday, 3 November"),
               message("me", "Sam Rivera", "17:20", "Hi Alice! It is Sam, from the Tuesday pottery class.", delivery("sent")),
               d="v", w="fill", h="fill", main="max", pad=(0, 0, 8, 0), clip=True),
             held_note(),
             F("Composer area", X("Composer", {"Emoji button": False}, w="fill"), d="v", w="fill", pad=(0, 16, 16, 16))]
    bruno = BRUNO
    request = [F("Request", F("Card", profile_top(bruno, 480, banner=None),
                              F("Words", F("Name", T("Bruno wants to talk to you", "heading"), T("bruno#T8VN-2C5J-QH7E-M4XB", "code/small", "text/2"), d="v"),
                                F("First message", T("Hi Sam, it is Bruno from the climbing gym. Alice gave me your username.", w="fill"), w="fill", pad=(12, 14), r="radius/sm", fill="bg/field"),
                                note("You have not talked before, so the picture and banner stay hidden. If you accept, Bruno can write and call you. You cannot undo this."),
                                F("Actions", btn("Accept"), btn("Ignore", "neutral"), SP(), F("Block", btn("Block", "danger"), todo("contact-block"), gap=8, cross="center"), w="fill", gap=10, cross="center"),
                                d="v", w="fill", gap=12, pad=(4, 24, 24, 24)),
                              d="v", w=480, r="radius/lg", fill="bg/panel", stroke="border/soft", clip=True), w="fill", h="fill", main="center", cross="center")]
    first_release = mac_contact_frames()
    return rows_of([desktop("Contacts / empty home", empty, 0, communities=False, chats="none"),
                  desktop("Contacts / add a contact", [empty_main()], 0, communities=False, chats="none", overlay=scrim(add)),
                  desktop("Contacts / who is this", [empty_main()], 0, communities=False, chats="none", overlay=scrim(who)),
                  desktop("Contacts / first message", first, 0, communities=False, chats="held"),
                  desktop("Contacts / incoming request", request, 0, communities=False, chats="alice", request=True, open_alice=False)], *first_release)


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
               menu(("image", "Photos, files and links", None, False, False), ("bell", "Notifications", None, False, False), ("ban", "Block Alice", None, False, True, "contact-block")),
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
                 F("Identity keys", kv("Key that identifies Alice", "05A1 7C3E 9B24 F6D0 …", "Checks Alice’s signatures today", "Show"), kv("Quantum-safe key that identifies Alice", "E82F 40B7 1D95 6AC3 …", "Checks them against future computers", "Show"), w="fill", gap=12),
                 devices, w=760, title="Keys and devices")
    base = lambda **k: [header(**k), LINE()]
    hold = F("Hold", X("Hold bar", {"Title": keys_lost("Alice")[0], "Text": keys_lost("Alice")[1]["paused"]}, w="fill"), d="v", w="fill", pad=(0, 16, 16, 16))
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
    return [F(f"Row {i // 4 + 1}", *[F(n, IMG(STK + f"{n}.png", cell - 14, cell - 14, name=f"Sticker {n}", mode="fit"), w=cell, h=cell, main="center", cross="center", r=12,
                                       fill="bg/hover" if n == "hi" and i == 0 and len(names) > 4 else None) for n in names[i:i + 4]], gap=4) for i in range(0, len(names), 4)]


STICKERS = ["hi", "love", "laugh", "ok", "sleepy", "party", "sad", "coffee"]


def emoji_picker(at=None, width=392):
    tab = lambda glyph, on=False: F(glyph, IC(glyph, 18, "teal" if on else "text/3"), w=34, h=34, r=10, fill="bg/raised" if on else None, main="center", cross="center")
    return F("Emoji picker", F("Top", X("Segment", {"State": "on", "Label": "Emoji"}), X("Segment", {"Label": "Stickers"}), SP(), X("Icon button", {"Glyph": "x"}, name="Close"),
                               w="fill", gap=6, pad=(10, 12), cross="center"), LINE(),
             F("Search", X("Find", {"Placeholder": "Search emoji"}, w="fill"), d="v", w="fill", pad=(10, 12, 0, 12)),
             F("Recent", T("Recent", "label", "text/3"), IMG(A + "emoji-recent.png", width - 24, 44, name="Recent emoji", mode="fit"), d="v", w="fill", gap=6, pad=(10, 12, 0, 12)),
             F("All", T("Smileys and people", "label", "text/3"), IMG(A + "emoji-grid.png", width - 24, 220, name="Emoji", mode="fit"), d="v", w="fill", gap=6, pad=(10, 12, 12, 12)),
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
                                  F("Pigeon tab", IMG(STK + "hi.png", 26, 26, name="Pack", mode="fit"), w=34, h=34, r=10, fill="bg/raised", main="center", cross="center"), SP(),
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
    return rows_of([desktop("Chat / conversation", top + [stream(), typing, composer()], 0),
                  desktop("Chat / attach photos", top + [stream(), composer_with(tray, text="Dinner is ready")], 0),
                  desktop("Chat / link preview", top + [stream(), composer_with(preview, text="This one? cocina.example/lemon-pasta")], 0),
                  desktop("Chat / photo viewer", top + [stream(), composer()], 0, overlay=viewer),
                  desktop("Chat / stickers", top + [stream(), composer()], 0, overlay=picker(at=(DESK_W - 16 - 392, DESK_H - 78 - 470))),
                  desktop("Chat / emoji", top + [stream(), composer()], 0, overlay=emoji_picker(at=(DESK_W - 16 - 392, DESK_H - 78 - 470)))], mac_chat_frames())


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
            *[X("Settings item", {"Label": label, "State": "on" if label == "My networks" else "default"}, w="fill") for label in ("My account", "Devices", "Security and recovery", "My networks")],
            SP(d="v"), X("Settings item", {"Label": "‹ Back to chats"}, w="fill"), d="v", w=280, h="fill", gap=2, pad=(28, 12), fill="bg/panel")
    private = lambda: chip("Private", "line", "lock")
    body = F("My networks", F("Title", T("My networks", "title"), SP(), btn("Join a network", glyph="plus"), todo("join-network"), w="fill", gap=10, cross="center"),
             T("You are the same person in every network. Your chats stay in one list; a network decides which nodes carry them and which communities you can join.", "body", "text/2", w="fill"),
             note("Taller Barro gets your new picture when one of your devices reaches it.", "Profile updated in 2 of 3 networks.", "warn", "clock"),
             netcard("globe", "avatar/2", "Public network", [chip("Connected")], "Open to everyone.", "sam · findable by name", "Home node", "1"),
             netcard("CR", "avatar/1", "Casa Rivera", [private(), chip("Connected")], "Members only. Joined 14 October.", "sam · full username only", "Home node", "2"),
             netcard("TB", "avatar/3", "Taller Barro", [private(), chip("Not reachable from this node", "warn")],
                     "Your Home node is not part of this network. Connect through one of its nodes to catch up.", "not published", "none", "1"),
             d="v", w=860, gap=16, pad=(32, 40))
    return place([F("Settings / my networks", nav, F("Content", body, w="fill", h="fill", fill="bg/chat"), w=DESK_W, h=DESK_H, fill="bg/chat", clip=True)])


# ---------------------------------------------------------------- the first macOS release
# Text-only chat, no communities, no calls. A control that a later release builds carries the not-built-yet marker;
# a control nothing builds is not drawn. The frames above keep the full look for later releases.
CHEN = who("C", "chen#M2RT-5HXA-9QKD-7B3F", A + "av-chen.jpg")
DANA = who("D", "dana#W8NC-3EJ6-TY1P-QZ5L")
BRUNO_PIC = dict(BRUNO, img=A + "av-bruno.jpg")
BRUNO_ID = "bruno#T8VN-2C5J-QH7E-M4XB"
ALICE_ID = "alice#K7Q2-M9XD-3F6T-HW48"
HELD_ALICE = dict(ALICE, img=None)  # a contact held by username: the profile is not fetched, so no picture or banner
SAMPLE_CARD = "AgFLN1EyTTlYRDNGNlRIVzQ4AQAyL2lwNC8xOTIuMTY4LjEuMjAvdGNwLzQwMDEvcDJwL…"


def rows_of(*lines, gap=120, pitch=1100):
    """Lay frames out in lines, so a page grows downwards, not into one very long row."""
    out = []
    for n, line in enumerate(lines):
        x = 0
        for screen in line:
            screen["x"], screen["y"] = x, n * pitch
            x += screen["w"] + gap
            out.append(screen)
    return out


def mac_rows(open_alice=True, in_call=False, only_alice=False, preview="See you at six", held=False):
    """The conversation list with text previews only: no photo, call or sticker line. `held`: a contact held by username has no picture."""
    if only_alice:
        return F("Chats", row("Alice Martin", preview, "17:20", HELD_ALICE if held else ALICE, "open" if open_alice else "default"), d="v", w="fill")
    return F("Chats", row("Alice Martin", preview, "18:03", ALICE, "open" if open_alice else "default"),
             row("Bruno", "Thanks, see you there", "Yesterday", BRUNO_PIC), row("Chen Wei", "Got it, thank you", "Mon", CHEN),
             row("Dana", "Talk soon", "28 Nov", DANA), row("Eli", "Happy birthday!", "3 Oct", who("E", "eli#B6GF-0VXM-R2HS-8KD9")), d="v", w="fill")


def mac_header(chip_kind="ok", panel_open=False, person=None):
    mark = {"ok": X("Chip", {"Label": "Verified"}, name="Verified"),
            "warn": X("Chip", {"Kind": "warn", "Label": "Keys changed", "Glyph": "alert"}, name="Keys changed"),
            "unverified": X("Chip", {"Kind": "warn", "Label": "Not verified", "Glyph": "alert"}, name="Not verified"), None: None}[chip_kind]
    return F("Chat header", avatar(40, **(person or ALICE)), F("Who", F("Title", T("Alice Martin", "name"), mark, gap=8, cross="center"), T("alice", "support", "text/3", name="Username"), d="v"), SP(),
             X("Icon button", {"Glyph": "panel", "State": "hover" if panel_open else "default"}, name="Chat details"), w="fill", h=60, pad=(0, 16, 0, 20), gap=12, cross="center")


def dana_header():
    return F("Chat header", avatar(40, **DANA), F("Who", F("Title", T("Dana", "name"), chip("Cannot be read", "warn", "alert"), gap=8, cross="center"),
                                                  T("This device cannot read what it stored for Dana", "support", "text/2", name="Username"), d="v"), SP(),
             X("Icon button", {"Glyph": "panel"}, name="Chat details"), w="fill", h=60, pad=(0, 16, 0, 20), gap=12, cross="center")


def mac_composer(placeholder="Message Alice", typed=None, off=False):
    """Text and a send button. Nothing to attach, no stickers, no emoji."""
    box = F("Composer", T(typed or placeholder, "body", "text/1" if typed else "text/2" if off else "text/3", w="fill"),
            F("Send", IC("send", 17, "text/3" if off else "text/on-brand"), w=36, h=36, r="radius/pill", fill="bg/field" if off else "brand", main="center", cross="center"),
            w="fill", h=52, pad=(0, 8, 0, 16), gap=4, cross="center", r="radius/md", fill="bg/raised")
    return F("Composer area", box, d="v", w="fill", pad=(0, 16, 16, 16))


def delivery(kind, why=None):
    """What the sender sees under one of their own messages: queued, sent, delivered or not delivered. `why` is the second line of a failure."""
    if kind == "failed":
        line = T("Not delivered. Alice may not have it.", "label", "danger")
        words = F("Words", line, T(why, "label", "text/3"), d="v", gap=2) if why else line
        return F("Delivery: not delivered", IC("alert", 14, "danger"), words, btn("Try again", "neutral", True, "retry"), gap=8, cross="center")
    words, glyph, color = {"queued": ("Waiting to send. It goes out as soon as a node is reachable.", "clock", "text/3"), "sending": ("Sending…", "clock", "text/3"),
                           "sent": ("Sent", "check", "text/3"), "delivered": ("Delivered", "check", "teal")}[kind]
    return F(f"Delivery: {kind}", IC(glyph, 13, color), T(words, "label", color), gap=6, cross="center")


def mac_messages(*kids, top=False):
    return F("Messages", *kids, d="v", w="fill", h="fill", main="min" if top else "max", pad=(0, 0, 8, 0), clip=True)


def mac_history(shown="delivered"):
    return mac_messages(day("Thursday, 12 November"), message("them", "Alice Martin", "20:41", "Best pasta I had all year."),
                        F("System", X("System line", {"Text": "Alice added a new device · 28 November", "Glyph": "device"}), w="fill", main="center", pad=(6, 0)),
                        day("Yesterday"), message("me", "Sam Rivera", "09:12", "Dinner tomorrow? I owe you one"), message("them", "Alice Martin", "09:30", "Yes please"),
                        day("Today"), message("them", "Alice Martin", "17:52", "Are we still on for six?", "I booked the table by the window."),
                        message("me", "Sam Rivera", "17:55", "Yes! The recipe is at cocina.example/lemon-pasta", delivery(shown)),
                        message("them", "Alice Martin", "18:03", "See you at six"))


def older_history():
    older = [day("Monday, 9 November"), message("them", "Alice Martin", "19:02", "Did you get my keys back from the pottery class?"),
             message("me", "Sam Rivera", "19:10", "Yes, they are on the shelf by the door"), message("them", "Alice Martin", "19:11", "Perfect, thank you"),
             day("Tuesday, 10 November"), message("me", "Sam Rivera", "08:20", "Good morning. Coffee on Thursday?"), message("them", "Alice Martin", "08:41", "Yes, ten o’clock"),
             day("Thursday, 12 November"), message("them", "Alice Martin", "20:41", "Best pasta I had all year."),
             F("System", X("System line", {"Text": "Alice added a new device · 28 November", "Glyph": "device"}), w="fill", main="center", pad=(6, 0)),
             day("Yesterday"), message("me", "Sam Rivera", "09:12", "Dinner tomorrow? I owe you one"), message("them", "Alice Martin", "09:30", "Yes please")]
    loading = F("Loading older", IC("clock", 14, "text/3"), T("Loading older messages…", "support", "text/3"), w="fill", main="center", gap=8, pad=(14, 0, 4, 0), cross="center")
    return mac_messages(loading, *older, top=True)


def delivery_history():
    return mac_messages(day("Today"), message("them", "Alice Martin", "17:40", "Are we still on for six?"),
                        message("me", "Sam Rivera", "17:50", "Yes, six is good", delivery("delivered")),
                        message("me", "Sam Rivera", "17:52", "I can bring the dessert", delivery("sent")),
                        message("me", "Sam Rivera", "17:55", "Is the table by the window free?", delivery("queued")),
                        message("me", "Sam Rivera", "17:56", "See you there", delivery("failed")))


def intro_card(held=False):
    return F("Start of chat", profile_top(HELD_ALICE, 560, banner=None) if held else profile_top(ALICE, 560),
             F("Words", T("Alice Martin", "heading"), T(ALICE_ID, "code/small", "text/3"),
               F("Private", IC("lock", 15, "teal"), T("Only you and the owner of this username can read what happens here." if held else "Only you and Alice can read what happens here.", "support", "text/2"), gap=8, cross="center"), d="v", w="fill", gap=6, pad=(0, 20, 18, 20)),
             d="v", w=560, r="radius/lg", fill="bg/panel", stroke="border/soft", clip=True)


def mac_menu(*items):
    """items: (glyph, title, subtitle or None, chevron, danger[, todo key]). A todo key puts the marker beside the row."""
    kids = []
    for i, (glyph, title, sub, chevron, danger, *key) in enumerate(items):
        if i:
            kids.append(LINE())
        props = {"Kind": "danger" if danger else "default", "Title": title, "Show sub": bool(sub), "Chevron": chevron and not key, "Glyph": glyph}
        if sub:
            props["Sub"] = sub
        menu_row = X("Menu row", props, name=title, w="fill")
        kids.append(F(f"{title} row", menu_row, todo(key[0]), w="fill", cross="center", pad=(0, 12, 0, 0)) if key else menu_row)
    return F("Menu", *kids, d="v", w="fill", r="radius/md", fill="bg/field", clip=True)


def mac_details(state="unverified", width=340):
    """The panel of one contact. `state`: unverified, verified, changed (a verified contact, sending paused) or
    changed-unverified (an unverified contact, a warning only)."""
    verdict = {"unverified": chip("Not verified yet", "warn", "alert"), "held": chip("Not verified yet", "warn", "alert"), "verified": chip("Verified by you on 3 Dec"), "changed": chip("Keys changed", "warn", "alert"),
               "changed-unverified": chip("Keys changed", "warn", "alert")}[state]
    check = {"unverified": ("shield", "Verify Alice", "Compare a number, once"), "held": ("shield", "Verify Alice", "Compare a number, once"), "verified": ("shield", "Safety number", "Compared on 3 December"),
             "changed": ("shield", "Compare the number again", None), "changed-unverified": ("shield", "Verify Alice", "Compare a number, once")}[state]
    title, said = keys_lost("Alice")
    alert = (note(said["paused"] + " Then compare the number again.", title, "danger", "alert") if state == "changed"
             else note(said["warning"], title, "warn", "alert") if state == "changed-unverified" else None)
    return F("Chat details", profile_top(HELD_ALICE, width, banner=None) if state == "held" else profile_top(ALICE, width),
             F("Words", F("Name", T("Alice Martin", "heading"), T(ALICE_ID, "code/small", "text/3"), d="v"), verdict, alert,
               (F("Profile", T("Profile", "support/strong", "text/2"), todo("held-profile"), gap=8, cross="center") if state == "held"
                else T("Designer in Lisbon. Ask me about kerning, bikes or the best custard tart in town.", "support", "text/2", w="fill")),
               (mac_menu((*check, True, False), ("user", "Confirm Alice", None, True, False, "held-confirm"), ("key", "Keys and devices", None, True, False)) if state == "held"
                else mac_menu((*check, True, False), ("key", "Keys and devices", "2 devices", True, False))),
               mac_menu(("user", "Rename Alice", "Only you see the new name", True, False), ("ban", "Block Alice", "Stops her writing to you", True, True, "contact-block"),
                        ("x", "Delete Alice", "Removes her from your contacts", True, True)),
               d="v", w="fill", gap=12, pad=(0, 18, 18, 18)),
             d="v", w=width, h="fill", fill="bg/panel", clip=True)


def contact_row(name, username, person_, status=None, selected=False):
    """One contact: a single link to its details. Anything else beside it is a sibling, never inside the link."""
    return F(name, avatar(40, **person_), F("Words", T(name, "body/strong"), T(username, "code/small" if "#" in username else "support", "text/2" if selected else "text/3"), d="v", w="fill"), status,
             IC("chev", 16, "text/3"), w="fill", gap=12, pad=(12, 16), cross="center", r="radius/md", fill="bg/active" if selected else "bg/panel", stroke="border/soft")


def contact_list_main(alice="Verified", selected=None, dana_unreadable=True):
    """The people the user knows, with how far each one is checked."""
    alice_chip = {"Verified": chip("Verified"), "Not verified": chip("Not verified", "warn", "alert"), "Keys changed": chip("Keys changed", "warn", "alert")}[alice]
    dana = (F("Dana row", contact_row("Dana", "Cannot be read on this device", DANA, chip("Cannot be read", "warn", "alert"), selected == "Dana"), todo("contact-unreadable"),
              w="fill", gap=10, cross="center") if dana_unreadable
            else contact_row("Dana", "dana#W8NC-3EJ6-TY1P-QZ5L", DANA, chip("Not verified", "warn", "alert")))
    section = lambda label, *kids: F(label, T(label, "label", "text/3"), *kids, d="v", w="fill", gap=8)
    return F("People", F("Head", T("People", "title"), SP(), btn("Add a contact", glyph="plus"), w="fill", cross="center"),
             section("Requests", contact_row("Bruno", BRUNO_ID, BRUNO_PIC, chip("New request", "info"))),
             section("Contacts", contact_row("Alice Martin", ALICE_ID, ALICE, alice_chip, selected=selected == "Alice"),
                     contact_row("Bruno Costa", "bruno#T4ME-81QX-C6ZP-0WKA", BRUNO_PIC, chip("Not verified", "warn", "alert")),
                     contact_row("Chen Wei", "chen#M2RT-5HXA-9QKD-7B3F", CHEN, chip("Verified")), dana),
             d="v", w="fill", h="fill", gap=22, pad=(28, 32), fill="bg/chat")


def safety_block():
    return F("Safety number", *[F(f"Row {r + 1}", *[T(SAFETY[r * 4 + c], "code") for c in range(4)], gap=18) for r in range(3)], d="v", gap=10, pad=(16, 18), r="radius/md", fill="bg/field")


def compare_modal(error=False):
    typed = "30517 88204 61973 02458 77410 39562 14086 9" if not error else "30517 88204 61973 02458 77410 39562 14086 95723 60139 48275 21794 05386"
    return modal("Compare numbers", T("Alice sees a number on her screen. Ask her to read it to you or show it on a call you trust, not in this chat. Type it here. You only do this once.",
                                       "body", "text/2", w="fill"),
                 F("Two columns", F("Number", T("Your screen", "label", "text/3"), safety_block(), d="v", gap=8),
                   F("Where", note("Chat details → Verify Sam. Both of you see the same number.", "Where does Alice find it?"), d="v", w="fill"), w="fill", gap=20),
                 field("Number on Alice’s screen", typed, "error" if error else "focus",
                       "That is not the number for you and Alice. Nothing changed. Check each group with Alice and type it again." if error else "Twelve groups of five digits. Type them as Alice shows them."),
                 w=760, title="Check that this is really Alice", foot=[btn("Not now", "ghost"), SP(), btn("Compare")])


def who_with_number():
    return modal("Who is this", profile_top(ALICE, 560),
                 F("Words", F("Name", T("Alice Martin", "heading"), T(ALICE_ID, "code/small", "text/2"), d="v"), chip("Not verified", "warn", "alert"),
                   T("Designer in Lisbon. Ask me about kerning, bikes or the best custard tart in town.", "body", "text/2", w="fill"),
                   F("Number", T("Your safety number with Alice", "label", "text/3"), safety_block(), d="v", gap=8),
                   note("Alice sees the same number. Compare it with her on a call you trust before you rely on this chat."), d="v", w="fill", gap=12, pad=(4, 24, 24, 24)),
                 w=560, pad=False, foot=[btn("Back", "ghost"), SP(), btn("Type Alice’s number", "neutral"), btn("Send a message")])


def add_modal(mode="username", refusal=None):
    """Add a contact by username or by pasting a contact card, and share the user's own card."""
    tabs = F("Ways", X("Segment", {"State": "on" if mode == "username" else "off", "Label": "Username"}), X("Segment", {"State": "on" if mode == "card" else "off", "Label": "Contact card"}),
             gap=4, pad=4, r="radius/pill", fill="bg/field")
    if mode == "username":
        left = [field("Username or invite link", "alice", "focus", glyph="search"), T("2 people named “alice” in the Public network. This search looks only in that network.", "support", "text/2", w="fill"),
                found("Alice Martin", ALICE_ID, dict(ALICE, img=None), FINGERPRINTS[ALICE_ID]), found("alice", "alice#9ZP4-E6WT-B2NH-J5RC", OTHER_ALICE, FINGERPRINTS["alice#9ZP4-E6WT-B2NH-J5RC"]),
                note("Anyone can call themselves alice. The letters after the # tell two people apart: ask your friend for theirs, or use their link. A search by name may also miss people.",
                     "Names are not unique.", "warn", "alert")]
    elif refusal:
        left = [field("Contact card", SAMPLE_CARD[:40], "error", refusal), T("Paste the whole card, with nothing before or after it.", "support", "text/2")]
    else:
        left = [field("Contact card", SAMPLE_CARD, "focus", "Paste the card your friend sent you."), T("This card is for", "support", "text/2"),
                found("Alice Martin", ALICE_ID, dict(ALICE, img=None), FINGERPRINTS[ALICE_ID]), note("The card gives Alice’s account number. Check the letters after the # with her.", None, "info"),
                F("Add", SP(), btn("Add Alice"), w="fill")]
    invite = F("Invite", qr(), T("Your contact card", "body/strong"), T("sam#4HTD-9P2K-XW6M-R3QA", "code/small", "text/2"),
               btn("Copy card text", "neutral", True, "link"), F("Scan", btn("Scan a code", "neutral", True), todo("contact-qr-scan"), gap=8, cross="center"), d="v", w=240, gap=10, cross="center")
    return modal("Add a contact", F("Two columns", F("Search", tabs, *left, d="v", w="fill", gap=12), invite, w="fill", gap=20), w=780, title="Add a contact")


def not_found_modal():
    return modal("Add a contact", F("Two columns",
                                    F("Search", F("Ways", X("Segment", {"State": "on", "Label": "Username"}), X("Segment", {"Label": "Contact card"}), gap=4, pad=4, r="radius/pill", fill="bg/field"),
                                      field("Username or invite link", "alicia", "error", "No one has this username. Check the spelling, or ask for their link.", glyph="search"),
                                      d="v", w="fill", gap=12),
                                    F("Invite", qr(), T("Your contact card", "body/strong"), T("sam#4HTD-9P2K-XW6M-R3QA", "code/small", "text/2"),
                                      btn("Copy card text", "neutral", True, "link"), F("Scan", btn("Scan a code", "neutral", True), todo("contact-qr-scan"), gap=8, cross="center"), d="v", w=240, gap=10, cross="center"),
                                    w="fill", gap=20), w=780, title="Add a contact")


def request_main(changed=False):
    """A first message from someone new, or from a held contact whose key changed. Block is drawn with the not-built
    marker: the node cannot yet take back a permission to write, so accepting cannot be undone."""
    block = F("Block", btn("Block", "danger"), todo("contact-block"), gap=8, cross="center")
    not_now = btn("Not now", "link")
    title, said = keys_lost("Bruno", "him")
    alert = (note("Talk to him outside Pigeon Swarm, for example on a call you trust, before you trust this request. Compare the number with him before you accept.", title, "danger", "alert") if changed
             else note("You have not talked before, so the picture and banner stay hidden. If you accept, Bruno can write to you. You cannot undo this."))
    actions = [F("Actions", btn("Accept", state="disabled"), btn("Compare number", "neutral"), w="fill", gap=10, cross="center"),
               F("Other", not_now, SP(), block, w="fill", gap=10, cross="center")] if changed else [F("Actions", btn("Accept"), not_now, SP(), block, w="fill", gap=10, cross="center")]
    return F("Request", F("Card", profile_top(BRUNO, 480, banner=None),
                          F("Words", F("Name", T("Bruno wants to talk to you" if not changed else "Bruno wants to talk to you again", "heading"), T(BRUNO_ID, "code/small", "text/2"), d="v"),
                            F("First message", T("Hi Sam, it is Bruno from the climbing gym. Alice gave me your username.", w="fill"), w="fill", pad=(12, 14), r="radius/sm", fill="bg/field"),
                            alert, T("You can accept once the numbers match.", "support", "text/2", w="fill") if changed else None,
                            *actions,
                            T("Not now keeps this request here and tells Bruno nothing.", "support", "text/3", w="fill"),
                            d="v", w="fill", gap=12, pad=(4, 24, 24, 24)),
                          d="v", w=480, r="radius/lg", fill="bg/panel", stroke="border/soft", clip=True), w="fill", h="fill", main="center", cross="center")


def publish_modal(state="ask"):
    """Publish the user's own username in a network. `state`: ask, done or soon (a rename refused). The user chooses
    per network; publishing by name is never preselected."""
    if state == "done":
        return modal("Username published", F("Done", IC("check", 22, "teal"), F("Words", T("Your username is published", "body/strong"),
                                                                                  T("People who search for “sam” in the Public network can find you.", "body", "text/2", w="fill"),
                                                                                  d="v", w="fill", gap=2), w="fill", gap=12, cross="center", pad=(14, 16), r="radius/md", fill="teal/bg"),
                     chip("Public network", "line", "globe"), w=560, title="Publish my username", foot=[SP(), btn("Done")])
    name = field("Username", "sam" if state == "ask" else "samuel", "filled" if state == "ask" else "error",
                 "Lowercase letters, numbers, dot and underscore." if state == "ask" else "You can change your username once in 24 hours. Try again after 18:20 tomorrow.")
    return modal("Publish my username", T("People add you by this name. It is public in the network shown below. You choose this for each network.", "body", "text/2", w="fill"),
                 F("Where", T("Network", "label", "text/3"), chip("Public network", "line", "globe"), d="v", gap=6), name,
                 F("Find me", X("Radio card", {"Title": "Do not publish a username here", "Text": "Nobody finds you here by username. People can still add you with a link or QR code."}, w="fill"),
                   X("Radio card", {"State": "on", "Title": "Only with my full username, link or QR code", "Text": "You decide who gets it."}, w="fill"),
                   X("Radio card", {"Title": "People can find me by name", "Text": "Searching for “sam” in the Public network shows you. Anyone can search it."}, w="fill"), d="v", w="fill", gap=10),
                 note(HANDLE_NOTE, "Your full username is sam#4HTD-9P2K-XW6M-R3QA"),
                 w=560, title="Publish my username", foot=[btn("Not now", "link"), SP(), btn("Save")])


def user_menu():
    """What the settings button in the user panel opens."""
    head = F("Who", X("Avatar", {"Size": "36", "Initial": ""}, name="Avatar", img=LOGO), F("Words", T("Sam Rivera", "body/strong"), T("sam#4HTD-9P2K-XW6M-R3QA", "code/small", "text/3"), d="v"),
             w="fill", gap=12, pad=(14, 16), cross="center")
    return F("User menu", head, LINE(), F("Pages", mac_menu(("user", "My account", None, True, False), ("device", "Devices", None, True, False),
                                                           ("shield", "Security and recovery", None, True, False), ("server", "Node", None, True, False)), d="v", w="fill", pad=8),
             d="v", w=288, r="radius/lg", fill="bg/panel", stroke="border/strong", shadow=True, clip=True, at=(80, 560))


def refusal_sheet(name, title, intro, rows):
    """Every typed refusal of one command, each with its own words."""
    items = [F(code, T(code, "code/small", "text/3", w=230), note(text, head, kind, "alert", w="fill"), w="fill", gap=16) for code, head, text, kind in rows]
    return F(name, T(title, "title"), T(intro, "body", "text/2", w="fill"),
             T("The grey name on the left is the name of the refusal in the code. It is a note for developers and is never shown to people.", "support", "text/3", w="fill"),
             *items, d="v", w=1100, gap=14, pad=40, fill="bg/rail")


def add_refusals():
    return refusal_sheet("Contacts / refusals, add a contact", "When a contact card is refused", "Nothing is added. Each text says what to do next.", [
        ("TooLarge", "That is too long to be a contact card.", "Copy only the card, with nothing before or after it, and try again.", "danger"),
        ("Truncated", "The card is cut short.", "Part of it is missing. Ask for the card again and copy all of it.", "danger"),
        ("UnknownVersion", "This card is from a version this app does not know.", "Ask your friend to update Pigeon Swarm and send a new card.", "danger"),
        ("InvalidCount", "The card does not say where to reach this person.", "Ask for a new card.", "danger"),
        ("InvalidAddressLength, InvalidAddress, DuplicateNode", "This card cannot be used.", "It may have been damaged or changed on the way. Ask for a new card. If it happens again, something is wrong with your friend’s app.", "danger"),
        ("TrailingBytes", "There is extra text after the card.", "Remove what comes after it and try again.", "danger")])


def find_refusals():
    return refusal_sheet("Contacts / refusals, find a person", "When a search or a found entry is refused", "Nobody is added. Each text says what to do next.", [
        ("NotFound", "No one has this username.", "Check the spelling, or ask for their link.", "warn"),
        ("Stale", "This entry is out of date.", "Search again. The person may have changed their username.", "warn"),
        ("RecordMismatch", "This result could not be trusted.", "Nobody was added. Ask for the person’s link instead.", "danger"),
        ("Transport", "Could not reach the node.", "Check your connection and try again.", "warn")])


def compare_refusals():
    return refusal_sheet("Contacts / refusals, compare numbers", "When a comparison is refused", "Nothing about the contact changes. Each text says what to do next.", [
        ("NumberMismatch", "That is not the number for you and Alice.", "Check each group with Alice and type it again. If it still does not match, do not trust this chat.", "danger"),
        ("NotAContact", "Alice is not in your contacts.", "Add her first, then compare numbers.", "warn"),
        ("ReconfirmRequired", "Alice’s key may have been stolen or broken.", "Talk to her outside Pigeon Swarm, then use “Compare the number again” in her details. A normal check cannot clear this.", "danger"),
        ("NotChanged", "There is nothing to confirm.", "Alice’s key has not changed since you last checked.", "warn"),
        ("Retry", "This contact changed while you were checking.", "Open it again and try once more.", "warn")])


def accept_refusals():
    return refusal_sheet("Contacts / refusals, accept a request", "When accepting a request is refused", "Nobody is accepted. Each text says what to do next.", [
        ("PeerRecord", "We could not check Bruno’s keys.", "What came with the request does not verify. Ask Bruno to send a new request.", "danger"),
        ("PeerEquivocation", "Bruno’s keys do not add up.", "The node showed two different versions of them. Do not trust this request until you have compared numbers with Bruno another way.", "danger"),
        ("ServedListOfAnotherAccount", "The node answered for another account.", "Try again later.", "warn"),
        ("ProfileAccountUnknown", "The node does not know this account.", "Ask Bruno to check that his node is online, then try again.", "warn"),
        ("Transport", "Could not reach the node.", "Check your connection and try again.", "warn"),
        ("Store", "Could not save the contact.", "Free some space or restart the app, then try again.", "danger")])


def publish_refusals():
    return refusal_sheet("Contacts / refusals, publish my username", "When publishing a username is refused", "Each text says what is kept and what to do next.", [
        ("ReservedName", "That username is not available.", "Choose another one.", "warn"),
        ("RenameTooSoon", "You can change your username once in 24 hours.", "Try again after the time shown.", "warn"),
        ("NodeRefused", "The node did not take all of it.", "Try again. Your username may be only partly published until it works.", "warn"),
        ("RenameIncomplete", "Your username change stopped halfway.", "The old name is withdrawn and the new one was not taken. Choose a name again, or publish the old one again.", "danger"),
        ("Transport", "Could not reach the node.", "Your change is kept and goes out again. Check your connection and try again.", "warn"),
        ("VersionExhausted", "This network cannot take another change to your username.", "Your username stays as it is.", "warn")])


def mac_contact_frames():
    """The contact screens of the first macOS release, in lines of five."""
    shell = lambda name, main, **kw: desktop(name, main, 0, mac=True, **kw)
    empty = [empty_main()]
    not_published = [empty_main(F("Publish", note("Nobody can look you up by username until you publish it. People can still add you with your contact card.", "Your username is not published", "warn", "alert"),
                                  btn("Publish my username", "neutral", True, "globe"), d="v", w="fill", gap=10))]
    people = lambda **kw: [contact_list_main(**kw)]
    entry = [shell("Contacts / user menu", empty, chats="none", overlay=user_menu(), settings_open=True),
             shell("Contacts / username not published", not_published, chats="none"),
             shell("Contacts / publish my username", not_published, chats="none", overlay=scrim(publish_modal())),
             shell("Contacts / username published", empty, chats="none", overlay=scrim(publish_modal("done"))),
             shell("Contacts / username change refused", not_published, chats="none", overlay=scrim(publish_modal("soon")))]
    adding = [shell("Contacts / add by username", empty, chats="none", overlay=scrim(add_modal())),
              shell("Contacts / add by pasting a card", empty, chats="none", overlay=scrim(add_modal("card"))),
              shell("Contacts / card refused", empty, chats="none", overlay=scrim(add_modal("card", "The card is cut short. Part of it is missing. Ask for the card again and copy all of it."))),
              shell("Contacts / username not found", empty, chats="none", overlay=scrim(not_found_modal())),
              shell("Contacts / who is this, with the number", empty, chats="none", overlay=scrim(who_with_number()))]
    managing = [shell("Contacts / compare numbers", people(alice="Not verified"), open_alice=False, panel=mac_details(), overlay=scrim(compare_modal())),
                shell("Contacts / numbers do not match", people(alice="Not verified"), open_alice=False, panel=mac_details(), overlay=scrim(compare_modal(True))),
                shell("Contacts / contact list", people(), open_alice=False),
                shell("Contacts / contact details", people(alice="Not verified", selected="Alice"), open_alice=False, panel=mac_details()),
                shell("Contacts / contact verified", people(selected="Alice"), open_alice=False, panel=mac_details("verified"))]
    more = [shell("Contacts / contact keys changed", people(alice="Keys changed", selected="Alice"), open_alice=False, panel=mac_details("changed")),
            shell("Contacts / contact keys changed, not verified", people(alice="Keys changed", selected="Alice"), open_alice=False, panel=mac_details("changed-unverified")),
            shell("Contacts / rename a contact", people(selected="Alice"), open_alice=False, panel=mac_details("verified"),
                  overlay=scrim(modal("Rename", field("Name only you see", "Alice Martin", "focus", "Only you see this. Alice’s own name stays the same for everyone else."), w=520, title="Rename Alice",
                                      foot=[btn("Cancel", "ghost"), SP(), btn("Save")]))),
            shell("Contacts / delete a contact", people(selected="Alice"), open_alice=False, panel=mac_details("verified"),
                  overlay=scrim(modal("Delete", T("This removes Alice from your contacts on this device. You will have to add her again to write to her.", "body", "text/2", w="fill"),
                                      note("Deleting does not stop Alice from writing to you.", "She can still write to you", "warn"), w=520,
                                      title="Delete Alice?", foot=[btn("Cancel", "neutral", state="focus"), SP(), btn("Delete contact", "danger")])))]
    unreadable = [
            shell("Contacts / unreadable contact", people(selected="Dana"), open_alice=False,
                  panel=F("Contact details", F("Words", avatar(72, **DANA), T("Dana", "heading"), T("This device cannot read what it stored for Dana.", "body", "text/2", w="fill"),
                                               note("Pigeon Swarm cannot tell whether you verified Dana, so it treats her as not verified and refuses to send to her. This is on purpose.",
                                                    "Sending to Dana is refused", "danger"),
                                               todo("contact-unreadable", "panel", w=308, detail="Resetting an unreadable contact comes later. Dana will need to be verified again."),
                                               d="v", w="fill", gap=12, pad=(24, 16)), d="v", w=340, h="fill", fill="bg/panel", clip=True)),
            shell("Contacts / message request", [request_main()], chats="alice", request=True, open_alice=False),
            shell("Contacts / request, keys changed", [request_main(True)], chats="alice", request=True, open_alice=False)]
    last = [add_refusals(), find_refusals(), compare_refusals(), accept_refusals(), publish_refusals()]
    return [entry, adding, managing, more, unreadable, last]


def held_note():
    """The standing note of a contact held by username (`HELD_NOTE`): shown until a message from the contact is in the history."""
    return F("Held note", note("Your messages go to Alice as a request. They can accept or ignore it. You are not told if they ignore it.",
                               "Alice has not written back yet", "info"), d="v", w="fill", pad=(0, 16, 8, 16))


def mac_chat_frames():
    shell = lambda name, kids, **kw: desktop(name, kids, 0, mac=True, **kw)
    top = lambda chip_kind="ok", **kw: [mac_header(chip_kind, **kw), LINE()]
    held = lambda *kids: mac_messages(day("Today"), *kids)
    htop = lambda **kw: [mac_header("unverified", person=HELD_ALICE, **kw), LINE()]
    mine = lambda text, shown: message("me", "Sam Rivera", "17:20", text, delivery(shown))
    return [shell("Chat / conversation, text only", top() + [mac_history(), mac_composer()], chats="all"),
            shell("Chat / held contact, nothing sent yet", htop() + [mac_messages(F("Start", intro_card(True), w="fill", pad=(0, 20, 14, 20)),
                                                                                              T("Say hello. Alice gets your first message as a request.", "support", "text/3", w="fill", align="center")),
                                                                               held_note(), mac_composer()], chats="held"),
            shell("Chat / held contact, delivery states", htop() + [held(mine("Hi Alice! It is Sam, from the Tuesday pottery class.", "sent"),
                                                                                     mine("I got your username from Bruno.", "queued"),
                                                                                     mine("Are you free on Thursday?", "sending")), held_note(), mac_composer()], chats="held"),
            shell("Chat / held contact, not delivered", htop() + [held(message("me", "Sam Rivera", "17:20", "Hi Alice! It is Sam, from the Tuesday pottery class.", delivery("failed", "It waited too long."))), held_note(), mac_composer()], chats="held"),
            shell("Chat / held contact, send refused", htop() + [held(mine("Hi Alice! It is Sam, from the Tuesday pottery class.", "sent")), held_note(),
                                                                          F("Refusal", note("Your node refused the message. Try again later.", "Not sent.", "warn", "alert"), d="v", w="fill", pad=(0, 16, 8, 16)),
                                                                          mac_composer(typed="Are you free on Thursday?")], chats="held"),
            shell("Chat / held contact, records did not check", htop() + [held(), held_note(), F("Refusal", note("Nothing was sent.", "This contact’s records did not check out.", "danger", "alert"),
                                                                                                    d="v", w="fill", pad=(0, 16, 8, 16)), mac_composer(typed="Hi Alice!")], chats="held"),
            shell("Chat / held contact, answered", htop() + [held(mine("Hi Alice! It is Sam, from the Tuesday pottery class.", "sent"),
                                                                                message("them", "Alice Martin", "17:31", "Sam! Of course, hello.", person=HELD_ALICE)), mac_composer()], chats="held"),
            shell("Chat / held contact, details", htop(panel_open=True) + [held(mine("Hi Alice! It is Sam, from the Tuesday pottery class.", "sent")), held_note(), mac_composer()],
                  chats="held", panel=mac_details("held")),
            shell("Chat / older messages loading", top() + [older_history(), mac_composer()], chats="all"),
            shell("Chat / delivery states", top() + [delivery_history(), mac_composer()], chats="all"),
            shell("Chat / empty conversation", top(chip_kind=None) + [mac_messages(F("Start", intro_card(), w="fill", pad=(0, 20, 14, 20)), T("Alice accepted your request. Say hello.", "support", "text/3", w="fill", align="center")),
                                                                      mac_composer()], chats="alice"),
            shell("Chat / chat details", top(panel_open=True) + [mac_history(), mac_composer()], chats="all", panel=mac_details("verified")),
            shell("Chat / keys changed", top("warn") + [mac_history(), F("Hold", X("Hold bar", {"Title": keys_lost("Alice")[0], "Text": keys_lost("Alice")[1]["paused"]}, w="fill"),
                                                                       d="v", w="fill", pad=(0, 16, 16, 16))], chats="all"),
            shell("Chat / keys changed, not verified", top("warn") + [mac_history(),
                                                                       F("Warning", note(keys_lost("Alice")[1]["warning"], keys_lost("Alice")[0], "warn", "alert"), d="v", w="fill", pad=(0, 16, 8, 16)),
                                                                       mac_composer()], chats="all"),
            shell("Chat / unreadable contact, sending refused", [dana_header(), LINE(), mac_messages(
                F("Refusal", note("Pigeon Swarm cannot tell whether you verified Dana, so it treats her as not verified and refuses to send to her. This is on purpose.",
                                  "Sending to Dana is refused", "danger"), d="v", w="fill", pad=(0, 16, 8, 16))),
                                                                  mac_composer("Sending to Dana is refused", off=True)], chats="all", open_alice=False)]
