# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Calls: devices, noise reduction and the states around a call.

Each of the microphone, hearing and camera buttons has two parts: the button turns the thing on or off, the
small arrow beside it opens the list of devices for it. Changing device never ends or pauses the call.
Noise reduction runs on the device, before the sound is encrypted; nothing is sent anywhere to clean it.
"""

from components import LOGO
from flows import back_bar, body, card, phone_page, shell
from kit import F, IC, IMG, LINE, SP, T, X
from screens import (ALICE, DESK_H, DESK_W, MAIN_W, ME, avatar, btn, call_screens, composer, cue, desktop, header, labelled, modal, note, phone, place, scrim, stage,
                     stream)

MICS = [("Built-in microphone", "System default", False), ("USB headset", None, True), ("Webcam microphone", None, False)]
OUTS = [("Built-in speakers", "System default", False), ("USB headset", None, True), ("Screen (HDMI)", None, False)]
CAMS = [("Built-in camera", "System default", True), ("USB camera", None, False)]
MENU_Y = 61 + 296
MENU_X = 72 + 304 + MAIN_W // 2 - 200


def devices(rows):
    return [X("Device row", {"State": "on" if on else "off", "Name": name, "Show sub": bool(sub), **({"Sub": sub} if sub else {})}, name=name, w="fill") for name, sub, on in rows]


def switch_row(title, text, on=True):
    return F(title, F("Words", T(title, "body/strong", w="fill"), T(text, "support", "text/3", w="fill"), d="v", w="fill", gap=2), X("Switch", {"State": "on" if on else "off"}, name="Switch"),
             w="fill", gap=12, pad=(8, 12), cross="center")


def meter(level=9, bars=22):
    return F("Level", *[F("Bar", d=None, w=8, h=14, r=2, fill="teal" if i < level else "bg/raised") for i in range(bars)], gap=3, pad=(0, 12))


def slider(share=.7, width=296):
    return F("Volume", F("Track", F("Done", d=None, w=int(width * share), h=4, r=2, fill="brand", at=(0, 6)), F("Knob", d=None, w=16, h=16, r=8, fill="text/on-brand", at=(int(width * share) - 8, 0)),
                         d=None, w=width, h=16), pad=(0, 12))


def label(text):
    return F("Label", T(text, "label", "text/3"), pad=(6, 12, 0, 12))


def link(text, glyph="sliders"):
    return F(text, IC(glyph, 16, "text/2"), T(text, "support/strong", "text/2"), w="fill", gap=10, pad=(10, 12), cross="center", fill="bg/field")


def popover(name, *kids, x, w=344):
    return F(name, *kids, d="v", w=w, gap=4, pad=(8, 0, 0, 0), r="radius/lg", fill="bg/panel", stroke="border/strong", shadow=True, clip=True, at=(x, MENU_Y))


def mic_menu():
    return popover("Microphone menu", label("Microphone"), F("Devices", *devices(MICS), d="v", w="fill", pad=(0, 6)), label("You sound like this"), meter(), LINE(),
                   switch_row("Noise reduction", "Takes out keyboards, fans and street noise. It runs on this device."), link("Voice and video settings"), x=MENU_X)


def out_menu():
    return popover("Hearing menu", label("Hear the call on"), F("Devices", *devices(OUTS), d="v", w="fill", pad=(0, 6)), label("Volume of the call"), slider(), F("Gap", d=None, w=10, h=4),
                   link("Play a test sound", "speaker"), x=MENU_X + 90)


def cam_menu():
    preview = F("Preview", avatar(52, **ME), T("Only you see this until you turn the camera on", "label", "text/2", at=(12, 106)), w=320, h=132, r="radius/md", fill="bg/stage",
                main="center", cross="center")
    return popover("Camera menu", label("Camera"), F("Look", preview, pad=(4, 12)), F("Devices", *devices(CAMS), d="v", w="fill", pad=(0, 6)), LINE(),
                   switch_row("Mirror my picture", "Only changes what you see.", True), link("Voice and video settings"), x=MENU_X + 180)


def toast(glyph, text, *actions, colour="text/2", fill="bg/panel"):
    return F("Notice", IC(glyph, 16, colour), T(text, "support", "text/1"), *actions, h=44, pad=(0, 8, 0, 14), gap=10, cross="center", r="radius/pill", fill=fill, stroke="border/strong")


def ended_stage():
    return F("Call stage", avatar(72, **ALICE), T("Call ended", "heading"), T("12 minutes 40 seconds", "support", "text/2"),
             F("Actions", btn("Call again", "neutral", glyph="phone"), btn("Close", "ghost"), gap=10), d="v", w="fill", h=330, gap=10, main="center", cross="center", fill="bg/stage")


def more_screens():
    top = [header(), LINE()]
    rest = [LINE(), stream(short=True), composer()]
    call = lambda name, overlay=None, **kw: desktop(name, top + [stage(**kw)] + rest, 0, in_call=True, overlay=overlay)
    small = lambda label_, kind="neutral": btn(label_, kind, True)
    share = modal("Share dialog", body("Your system asks which screen or window to share. Alice sees only what you pick there, and a red bar stays on top for as long as you share."),
                  note("Close anything you do not want Alice to see: notifications and other windows show up if you share a whole screen."),
                  title="Share your screen with Alice?", foot=[SP(), btn("Cancel", "neutral"), btn("Choose what to share")])
    voice = shell("Settings / voice and video", "Voice and video", T("Voice and video", "title", w="fill"),
                  body("Pick what calls use. You can change any of this during a call from the arrow beside each button."),
                  F("Sound", card("Microphone", F("Devices", *devices(MICS), d="v", w="fill"), T("Say something to see the level move.", "support", "text/3"), meter(13, 30),
                                  switch_row("Noise reduction", "Takes out keyboards, fans and street noise. It runs on this device.")),
                    card("Speakers and headphones", F("Devices", *devices(OUTS), d="v", w="fill"), T("Volume of calls", "support", "text/3"), slider(.7, 380),
                         F("Do", btn("Play a test sound", "neutral", True, "speaker"))), w="fill", gap=16),
                  card("Camera", F("Row", F("Preview", avatar(52, **ME), w=220, h=132, r="radius/md", fill="bg/stage", main="center", cross="center"),
                                   F("Devices", *devices(CAMS), switch_row("Mirror my picture", "Only changes what you see."), d="v", w="fill"), w="fill", gap=16)),
                  card("When a device is plugged in", switch_row("Ask before switching", "A headset you plug in during a call is offered, never taken without asking.")), width=1020)
    return [call("Call / muted", muted=True),
            call("Call / talking while muted", muted=True, line=toast("micoff", "You are muted. Alice cannot hear you.", small("Unmute", "primary"), colour="call/off-text")),
            call("Call / microphone menu", mic_menu()), call("Call / hearing menu", out_menu()), call("Call / camera menu", cam_menu()),
            call("Call / headset plugged in", line=toast("head", "USB headset connected. Use it for this call?", small("Use it", "primary"), small("Not now"))),
            call("Call / device unplugged", line=toast("alert", "USB headset was unplugged. Now using the built-in microphone and speakers.", small("Change"), colour="orange")),
            call("Call / no microphone", no_mic=True, line=toast("micoff", "No microphone found. Alice cannot hear you.", small("Choose a microphone", "primary"), colour="call/off-text")),
            call("Call / Alice muted", alice=dict(muted=True)),
            call("Call / reconnecting", dim=True, alice=dict(), line=toast("retry", "Reconnecting… The call is still private.", small("Hang up"), colour="orange")),
            desktop("Call / ended", top + [ended_stage()] + rest, 0),
            call("Call / before sharing your screen", scrim(share)), voice]


def all_screens():
    return place(call_screens() + more_screens())


def phone_screens():
    row = lambda glyph, name, sub, on=False: F(name, IC(glyph, 20, "text/brand" if on else "text/2"), F("Words", T(name, "body/strong" if on else "body", w="fill"), T(sub, "time", "text/3", w="fill") if sub else None,
                                                                                                    d="v", w="fill"), IC("check", 18, "text/brand") if on else None,
                                               w="fill", gap=14, pad=(12, 20), cross="center", fill="bg/active" if on else None)
    behind = F("Call", F("Top", cue(at=None), SP(), T("04:12", "support", "text/2"), w="fill", cross="center"), SP(d="v"), avatar(148, **ALICE), T("Alice Martin", "title"), SP(d="v"),
               d="v", w="fill", h="fill", gap=12, pad=(16, 20, 44, 20), cross="center")
    sheet = F("Audio sheet", F("Grabber", d=None, w=40, h=4, r=2, fill="border/strong"), F("Title", T("Sound", "heading"), w="fill", pad=(4, 20)),
              row("speaker", "Speaker", None), row("phone", "Phone", "Hold it to your ear"), row("head", "Sam's earbuds", "Bluetooth", True), LINE(),
              F("Noise", F("Words", T("Noise reduction", "body/strong", w="fill"), T("Takes out street and wind noise. It runs on this phone.", "support", "text/3", w="fill"), d="v", w="fill", gap=2),
                X("Switch", {"State": "on"}, name="Switch"), w="fill", gap=12, pad=(12, 20), cross="center"),
              d="v", w=390, r=24, fill="bg/panel", cross="center", pad=(8, 0, 34, 0), at=(0, 844 - 410), clip=True)
    sound = [behind, F("Dim", d=None, w=390, h=844, fill="bg/scrim", at=(0, 0)), sheet]
    voice = [back_bar("Voice and video"), phone_page(
        F("Microphone", T("Microphone", "body/strong"), T("Say something to see the level move.", "support", "text/3"), meter(11, 26),
          F("Noise", F("Words", T("Noise reduction", "body", w="fill"), T("It runs on this phone.", "support", "text/3", w="fill"), d="v", w="fill"), X("Switch", {"State": "on"}, name="Switch"),
            w="fill", gap=12, cross="center"), d="v", w="fill", gap=10, pad=(14, 16), r="radius/md", fill="bg/panel", stroke="border/soft"),
        F("Sound", T("Calls start on", "body/strong"), *devices([("Phone", "Hold it to your ear", True), ("Speaker", None, False)]),
          T("Earbuds and headsets are used when they are connected.", "support", "text/3", w="fill"), d="v", w="fill", gap=6, pad=(14, 16), r="radius/md", fill="bg/panel", stroke="border/soft"),
        F("Camera", T("Video calls start with", "body/strong"), *devices([("Front camera", None, True), ("Back camera", None, False)]), d="v", w="fill", gap=6, pad=(14, 16), r="radius/md",
          fill="bg/panel", stroke="border/soft"))]
    muted = [F("Call", F("Top", cue(at=None), SP(), T("04:12", "support", "text/2"), w="fill", cross="center"), SP(d="v"), avatar(148, **ALICE), T("Alice Martin", "title"),
               F("Muted line", IC("micoff", 16, "call/off-text"), T("You are muted. Alice cannot hear you.", "support", "call/off-text"), gap=8, cross="center"), SP(d="v"),
               F("Controls", F("Row 1", labelled("off", "micoff", "Muted"), labelled("default", "head", "Deafen"), labelled("default", "speaker", "Earbuds"), w="fill", main="spaceBetween"),
                 F("Row 2", labelled("default", "video", "Camera"), labelled("default", "chatb", "Chat"), labelled("end", "hang", "Hang up"), w="fill", main="spaceBetween"), d="v", w="fill", gap=22, pad=(0, 10)),
               d="v", w="fill", h="fill", gap=12, pad=(16, 20, 44, 20), cross="center")]
    return [phone("Phone / call, muted", muted, 0, "bg/stage"), phone("Phone / call, sound", sound, 0, "bg/stage"), phone("Phone / voice and video", voice, 0, "bg/rail")]
