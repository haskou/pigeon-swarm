# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Builds design/client/nest/nest.figcraft and its review PNGs.

Run: python3 -B design/client/_nest/build.py
Needs `figcraft-cli` on PATH (0.19 or newer). It runs from design/, confined to that folder, with the built-in
fonts only, and never uses a sharing or collaboration command (design/README.md, "Tooling and privacy").
"""

import json
import os
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import calls  # noqa: E402
import components  # noqa: E402
import contact_devices  # noqa: E402
import delete_waiting  # noqa: E402
import flows  # noqa: E402
import history  # noqa: E402
import new_messages  # noqa: E402
import msgreq  # noqa: E402
import node_account  # noqa: E402
import not_official  # noqa: E402
import notices  # noqa: E402
import nodes_pages  # noqa: E402
import password_pages  # noqa: E402
import paused  # noqa: E402
import real_cause  # noqa: E402
import restore_pages  # noqa: E402
import security_pages  # noqa: E402
import username_pages  # noqa: E402
import states  # noqa: E402
import usercolor  # noqa: E402
import screens  # noqa: E402
from kit import Doc, F, T  # noqa: E402
from tokens import COLORS, CONTRAST, RADIUS, SPACE, TEXT, check_contrast, flat_hex, ratio  # noqa: E402

PAGES = [("First run", lambda: flows.ids(flows.first_run())), ("Unlock and restore", lambda: flows.ids(flows.unlock_screens())), ("Link a device", lambda: flows.ids(flows.link_screens())),
         ("First run states", lambda: flows.ids(states.first_run_states())), ("Unlock states", lambda: flows.ids(states.unlock_states())), ("Link states", lambda: flows.ids(states.link_states())),
         ("Contacts", lambda: screens.below(screens.contact_screens(), *real_cause.add_frames())), ("Chat", lambda: screens.below(screens.below(screens.below(screens.chat_screens(), *delete_waiting.frames()), *paused.frames()), *real_cause.chat_frames())), ("Message requests", msgreq.all_screens), ("Full history", history.all_screens), ("Device notices", notices.all_screens), ("Contact devices", contact_devices.all_screens), ("New messages", new_messages.all_screens), ("Not official", not_official.all_screens), ("Security", screens.security_screens), ("Security and recovery", security_pages.all_screens), ("Change password", password_pages.all_screens), ("Account and username", username_pages.all_screens), ("Nodes", nodes_pages.all_screens), ("A node without the account", node_account.all_screens), ("A node without the account, large text", lambda: screens.rows_of(node_account.large_text())), ("Restore in a new folder", restore_pages.all_screens), ("Calls", lambda: screens.not_built_calls(calls.all_screens())),
         ("Settings", lambda: flows.ids(flows.settings_screens())), ("Phone", lambda: screens.not_built_calls(screens.place(screens.mobile_screens() + calls.phone_screens()))),
         ("Phone flows", lambda: flows.ids(flows.phone_screens())), ("Settings states", lambda: flows.ids(states.settings_states())), ("Profile", lambda: flows.ids(states.profile_screens())),
         ("Phone states", lambda: flows.ids(states.phone_states()))]
DESIGN = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT = "client/nest"
CLI = shutil.which("figcraft-cli")


def cli(*args):
    result = subprocess.run([CLI, *args, "--no-system-fonts"], cwd=DESIGN, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        failed = [line for line in result.stdout.splitlines() if '"ok":false' in line]
        raise SystemExit(f"figcraft-cli {args[0]} failed:\n{''.join(failed)[:1500]}\n{result.stderr[-1500:]}")
    return result.stdout


def tokens_page(d):
    groups = {}
    for name in COLORS:
        groups.setdefault(name.split("/")[0], []).append(name)
    boards = []
    for group, names in groups.items():
        boards.append(F(f"Colour / {group}", T(group, "label", "text/3"),
                        F("Swatches", *[F(n, F("Swatch", d=None, w=148, h=56, r="radius/sm", fill=n, stroke="border/strong"), T(n, "support/strong"),
                                          T(flat_hex(n) if isinstance(COLORS[n][0], str) and len(COLORS[n][0]) == 7 else f"{COLORS[n][0] if isinstance(COLORS[n][0], str) else '%s at %d%%' % (COLORS[n][0][1], COLORS[n][0][2] * 100)}", "code/small", "text/3"),
                                          T(COLORS[n][1], "time", "text/2", w=148), d="v", gap=3, w=172, pad=12, r="radius/md", fill="bg/panel") for n in names], gap=12, wrap=True, w=1500),
                        d="v", gap=10))
    d.emit(F("Colour", T("Colour", "title"), T("Dark theme only. Flat colours. Every layer takes its colour from one of these variables.", "body", "text/2"), *boards,
             d="v", gap=22, pad=40, x=0, y=0, fill="bg/rail", w=1580))
    d.emit(F("Type", T("Type", "title"), T("Inter and Liberation Mono. Size / line height. Every text layer uses one of these styles.", "body", "text/2"),
             *[F(n, T(n, "support", "text/2", w=150), T(f"{f} {st} {sz:g} / {lh}", "code/small", "text/3", w=260), T("Save me a seat, I am bringing dinner" if "code" not in n else "04821 55310 77264", n),
                 gap=16, cross="center") for n, (f, st, sz, lh) in TEXT.items()], d="v", gap=14, pad=40, x=1680, y=0, fill="bg/rail", w=1100))
    d.emit(F("Spacing and corners", T("Spacing and corners", "title"),
             F("Spacing", *[F(n, F("Box", d=None, w=v, h=v, r=3, fill="brand"), T(f"{n} · {v}", "code/small", "text/3"), d="v", gap=8) for n, v in SPACE.items()], gap=22, cross="max"),
             F("Corners", *[F(n, F("Box", d=None, w=96, h=60, r=n, fill="bg/raised", stroke="border/strong"), T(f"{n} · {v}", "code/small", "text/3"), d="v", gap=8) for n, v in RADIUS.items()], gap=22),
             d="v", gap=26, pad=40, x=1680, y=760, fill="bg/rail", w=1100))
    rows = []
    for what, fg, bg, under, minimum in CONTRAST:
        rows.append(F(what, F("Sample", F("On", T("Aa 12:45", "support/strong", fg), pad=(3, 10), r=6, fill=bg), pad=0, r=6, fill=under, w=110),
                      T(what, "support", w=250), T(f"{fg} on {bg}" + (f" over {under}" if under else ""), "code/small", "text/3", w=360),
                      T(f"{ratio(fg, bg, under):.2f}", "code/small", w=60), T(f"needs {minimum}", "support", "text/3", w=80), T("pass", "support/strong", "teal"),
                      gap=14, cross="center"))
    d.emit(F("Contrast", T("Contrast", "title"), T(f"WCAG 2.1 AA: 4.5 for text, 3 for shapes that carry meaning. {len(rows)} pairs; the build stops when one fails.", "body", "text/2"),
             *rows, d="v", gap=8, pad=40, x=2880, y=0, fill="bg/rail", w=1040))


PEOPLE = ["alice#K7Q2-M9XD-3F6T-HW48", "alice#9ZP4-E6WT-B2NH-J5RC", "sam#4HTD-9P2K-XW6M-R3QA", "bruno#T4ME-81QX-C6ZP-0WKA", "chen#M2RT-5HXA-9QKD-7B3F",
          "dana#W8NC-3EJ6-TY1P-QZ5L", "dani#F2KQ-7TXA-0MRC-5W8H", "dani#P9ZD-4LNE-6VJB-1YS3", "eli#B6GF-0VXM-R2HS-8KD9", "farah#J3ZQ-6NPT-1WXC-M4A8", "goran#Y7DL-2RKB-5HEV-9SF0", "hana#C1XU-8MQG-4TJZ-P6W3",
          "ines#K9BA-0FYR-7LND-2VH5", "joao#Q5WS-3TCE-6ZMX-1GP8"]


def people_page(d, worst):
    cell = lambda hue, tone: F(f"{hue}", d=None, w=22, h=30, fill=usercolor.colour(hue, tone)["fill"])
    names = lambda hue, tone: F(f"{hue}", d=None, w=22, h=12, fill=usercolor.colour(hue, tone)["name"])
    bands = [F(f"Tone {tone + 1}", T(f"Tone {tone + 1}", "label", "text/3"), F("Avatar fills", *[cell(h, tone) for h in range(0, 360, 6)], r=8, clip=True),
               F("Name colours", *[names(h, tone) for h in range(0, 360, 6)], r=4, clip=True), d="v", gap=6) for tone in range(len(usercolor.TONES))]
    def person(username):
        c = usercolor.sample(username)
        name = username.split("#")[0].capitalize()
        return F(username, screens.X("Avatar", {"Size": "40", "Initial": name[0]}, name="Avatar", fill=c["fill"]),
                 F("Words", T(name, "name", c["name"]), T(username, "code/small", "text/3"), T(f"avatar {c['fill']} · name {c['name']}", "time", "text/3"), d="v", gap=2),
                 w=330, gap=12, pad=(12, 14), cross="center", r="radius/md", fill="bg/chat")
    rules = ["Each device works the colour out from the account identifier: bytes 0 and 1 give one of 360 hues, byte 2 one of 3 tones. Nothing is stored or sent.",
             "1080 colours. Lightness and colour strength are fixed per tone (OKLCH), so no hue is brighter or duller than another.",
             "The darker shade fills an avatar that has no picture. The lighter shade writes the person's name in a chat. A picture hides the fill, not the name colour.",
             "Everybody sees the same colour for the same person, their own included, so it can be said out loud: the green Dani. Nothing is shifted per device.",
             "It is decoration, never proof of who someone is. Two people can share a colour or have close ones (about one pair in six has hues within 30 degrees), and anyone can make accounts until one has a colour they want.",
             "Networks and communities keep their own colours (avatar/1 to avatar/5 and what their owners pick later)."]
    d.emit(F("People colours", T("A colour for every person", "title"), T("The rule and its check are in design/client/_nest/usercolor.py.", "body", "text/2"),
             F("Rules", *[F(f"Rule {i + 1}", F("Dot", d=None, w=6, h=6, r=3, fill="text/brand"), T(r, "body", "text/2", w=1000), gap=12, cross="center") for i, r in enumerate(rules)], d="v", gap=8),
             *bands, T("Every sixth hue is shown. Lowest contrast over all 1080: " + ", ".join(f"{k} {v}" for k, v in worst.items()) + " (minimum 4.5).", "support", "text/2"),
             T("Sample people", "label", "text/3"), F("People", *[person(u) for u in PEOPLE], gap=12, wrap=True, w=1380),
             d="v", gap=18, pad=40, x=0, y=0, fill="bg/rail", w=1460))
    mark = lambda letter, net: F(net, F("Mark", T(letter, "label", "text/on-brand"), w=28, h=28, r="radius/pill", fill=usercolor.sample(net)["fill"], main="center", cross="center"),
                                 T(net.split("#")[0], "body/strong"), gap=10, cross="center", pad=(10, 14), r="radius/md", fill="bg/chat")
    d.emit(F("Network marks", T("A colour for every private network", "title"),
             T("The small mark on a community says which network it lives in: a globe for the public network, the first letter for a private one. "
               "Its colour comes from the network's identifier with the same rule as a person's colour, so two networks with the same letter still differ. "
               "Pointing at a mark names the network.", "body", "text/2", w=1000),
             F("Marks", mark("C", "Casa Rivera#net-1"), mark("C", "Club de lectura#net-2"), mark("C", "Coro Barrio#net-3"), mark("T", "Taller Barro#net-4"), gap=12),
             d="v", gap=18, pad=40, x=1560, y=0, fill="bg/rail", w=1100))


def main():
    worst = usercolor.check()
    pairs = check_contrast()
    d = Doc()
    d.define_tokens()
    d.page("Tokens", first=True)
    tokens_page(d)
    d.page("Icons")
    d.define_icons(40, 40)
    d.page("Components")
    components.define(d)
    d.page("People colours")
    people_page(d, worst)
    for page, make in PAGES:
        d.page(page)
        for screen in make():
            d.emit(screen)
    d.add("page.select", {"index": 0})
    # An earlier build may have drawn other frames: start the review PNGs from an empty folder.
    shutil.rmtree(os.path.join(DESIGN, OUT, "renders"), ignore_errors=True)
    os.makedirs(os.path.join(DESIGN, OUT, "renders"), exist_ok=True)
    d.save(os.path.join(DESIGN, OUT, "nest.script.json"))
    cli("run", f"{OUT}/nest.script.json", "--out", f"{OUT}/nest.figcraft", "--automation-write-root", DESIGN,
        "--automation-read-root", os.path.abspath(os.path.join(DESIGN, "..", "docs", "assets")))
    for page in ["Tokens", "People colours", "Icons", "Components"] + [p for p, _ in PAGES]:
        cli("render", f"{OUT}/nest.figcraft", "-o", f"{OUT}/renders/_page-{page.lower().replace(' ', '-')}.png", "--page", page)
    for page, _ in PAGES:
        cli("export", f"{OUT}/nest.figcraft", "-o", f"{OUT}/renders", "--page", page, "--scale", "2" if page.startswith("Phone") or page.endswith("large text") else "1")
    # The one render kept in the repository: the picture the project README shows.
    os.makedirs(os.path.join(DESIGN, OUT, "preview"), exist_ok=True)
    shutil.copyfile(os.path.join(DESIGN, OUT, "renders", "Chat _ conversation.png"), os.path.join(DESIGN, OUT, "preview", "chat.png"))
    print(f"ok: {len(d.steps)} steps, {pairs} contrast pairs, {len(d.comps)} components, {len(d.icons)} icons")
    print(cli("info", f"{OUT}/nest.figcraft").splitlines()[0])


def spanish(folder):
    """The two Spanish dialogs of the full-history screens and the Spanish device notices, contact device lines, new messages, the deleted waiting message, the paused messages, the messages and adds that say their real cause, and pages "Security and recovery", "Change password", "Nodes", a node without the account, the restore in a new folder the own username and the chip "Not official", drawn into `folder` (script, file and PNGs). They are not kept in the
    Nest file: Spanish lives only in `msgreq_copy.py`."""
    folder = os.path.abspath(folder)
    os.makedirs(folder, exist_ok=True)
    d = Doc()
    d.define_tokens()
    d.page("Tokens", first=True)
    d.page("Icons")
    d.define_icons(40, 40)
    d.page("Components")
    components.define(d)
    for page, make in (("Spanish", history.spanish_screens), ("Spanish device notices", notices.spanish_screens), ("Spanish contact devices", contact_devices.spanish_screens), ("Spanish new messages", new_messages.spanish_screens), ("Spanish waiting message", delete_waiting.spanish_screens), ("Spanish paused messages", paused.spanish_screens), ("Spanish real cause", real_cause.spanish_screens),
                       ("Spanish security", security_pages.spanish_screens), ("Spanish password", password_pages.spanish_screens), ("Spanish nodes", nodes_pages.spanish_screens), ("Spanish node without the account", node_account.spanish_screens), ("Spanish restore", restore_pages.spanish_screens), ("Spanish username", username_pages.spanish_screens), ("Spanish not official", not_official.spanish_screens)):
        d.page(page)
        for screen in make():
            d.emit(screen)
    d.add("page.select", {"index": 0})
    d.save(os.path.join(folder, "spanish.script.json"))
    cli("run", os.path.join(folder, "spanish.script.json"), "--out", os.path.join(folder, "spanish.figcraft"), "--automation-write-root", folder,
        "--automation-read-root", os.path.join(DESIGN, "client", "nest", "assets"), "--automation-read-root", os.path.abspath(os.path.join(DESIGN, "..", "docs", "assets")))
    for page in ("Spanish", "Spanish device notices", "Spanish contact devices", "Spanish new messages", "Spanish waiting message", "Spanish paused messages", "Spanish real cause", "Spanish security", "Spanish password", "Spanish nodes", "Spanish node without the account", "Spanish restore", "Spanish username", "Spanish not official"):
        cli("export", os.path.join(folder, "spanish.figcraft"), "-o", folder, "--page", page, "--scale", "1")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--spanish":
        spanish(sys.argv[2])
    else:
        main()
