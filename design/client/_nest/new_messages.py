# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""New messages: the count in the list of chats, the line in a chat, and the way back to the newest message; and a message that is too
long to draw at once. `NEW_MESSAGES` and `LONG_MESSAGE` (in `msgreq_copy.py`, English and Spanish) are the one source of the texts;
the English tables in README.md are printed from them
(`python3 -B design/client/_nest/new_messages.py`). "New" means: received by this device and not shown on it yet."""

from kit import F, IC, LINE, T, X
from msgreq_copy import LONG_MESSAGE, NEW_MESSAGES
from screens import ALICE, BRUNO_PIC, CHEN, DANA, DESK_H, DESK_W, MAIN_W, btn, day, empty_main, mac_composer, mac_header, message, rail, rows_of, side, who

ENGLISH, SPANISH = 0, 1
TODAY = ("Today", "Hoy")
YESTERDAY = ("Yesterday", "Ayer")
TEXTS = {**NEW_MESSAGES, **LONG_MESSAGE}
STREAM_H = DESK_H - 61 - 68   # the chat between its header and the message box
ELI = who("E", "eli#B6GF-0VXM-R2HS-8KD9")


def t(key, lang, count=None):
    """The text of one message in one language; `count` picks the form for one or for every other number."""
    text = TEXTS[key][lang]
    if isinstance(text, tuple):
        text = text[0 if count == 1 else 1]
    return text.replace("{ $count }", str(count))


def chat_row(name, preview, time, person, new=0, open=False):
    """A row of the list. The number is exact up to 99; above it the badge says "99+". No number: no badge, and no text says why."""
    over = {"Avatar": {k: v for k, v in (("fill", person.get("color")), ("img", person.get("img"))) if v}}
    nested = {"Avatar": {"Initial": "" if person.get("img") else person["initial"]}}
    if new:
        nested["Unread"] = {"Count": str(new) if new <= 99 else t("shell-chats-new-cap", ENGLISH)}
    row = X("Chat row", {"Name": name, "Preview": preview, "Time": time, "State": "unread" if new else "open" if open else "default"}, name=f"Row {name}", w="fill", nested=nested, over=over)
    return F("Open row", row, w="fill", r="radius/sm", fill="bg/active") if new and open else row


def shell(name, main, alice=0, open_alice=True):
    column = side(plain=True, status="Connected")
    chats = F("Chats", chat_row("Alice Martin", "See you at six", "18:03", ALICE, alice, open_alice), chat_row("Bruno", "Thanks, see you there", "17:40", BRUNO_PIC, 3),
              chat_row("Chen Wei", "Got it, thank you", "16:12", CHEN, 240), chat_row("Dana", "Talk soon", "28 Nov", DANA), chat_row("Eli", "Happy birthday!", "3 Oct", ELI, 1), d="v", w="fill")
    column["kids"] = [F("List", chats, d="v", w="fill", pad=(0, 8)) if kid and kid.get("name") == "List" else kid for kid in column["kids"]]
    return F(name, rail(communities=False, add=False), column, F("Main", *main, d="v", w="fill", h="fill", fill="bg/chat", clip=True), w=DESK_W, h=DESK_H, fill="bg/rail", clip=True)


def new_line(lang, count, loaded=True):
    """The line across the chat above the first new message. The words are plain text, not a control. `loaded`: False while the first new
    message is older than the page; then the line is above the first message drawn and says how many are new."""
    words = t("shell-chat-new-line" if loaded else "shell-chats-new-count", lang, count)
    rule = lambda: F("Rule", d=None, w="fill", h=1, fill="orange")
    return F("New messages line", rule(), F("Label", T(words, "badge", "text/on-orange"), h=20, pad=(0, 8), r="radius/pill", fill="orange", cross="center"), rule(), w="fill", pad=(8, 20), gap=10, cross="center")


def way_back(lang, count=0, focus=False):
    """The button over the end of the chat, only while the end is out of view. `count`: the messages that came in that time."""
    words = t("shell-chats-new-count", lang, count) if count else t("shell-chat-newest", lang)
    fill, ink = ("orange", "text/on-orange") if count else ("bg/raised", "text/1")
    button = F(words, T(words, "support/strong", ink), IC("down", 16, ink), h=40, pad=(0, 16), gap=8, main="center", cross="center", r="radius/pill", fill=fill, stroke=None if count else "border/strong")
    if focus:
        button = F("Focus ring", button, pad=2, r="radius/pill", stroke="border/focus", sw=2, sa="outside", clip=False)
    return F("Way back", button, w=MAIN_W, main="center", at=(0, STREAM_H - 60), clip=False)


def stream(*kids, back=None, top=False):
    return F("Messages", *kids, back, d="v", w="fill", h="fill", main="min" if top else "max", pad=(0, 0, 8, 0), clip=True)


def alice(time, *text):
    return message("them", "Alice Martin", time, *text)


def me(time, *text):
    return message("me", "Sam Rivera", time, *text)


def older(lang, back, first=None):
    """The person reads older messages, so the end of the chat is below the picture. `first`: the line above the first message of the page."""
    if first:
        return stream(F("Older", btn("Show older messages", "neutral", True), w="fill", main="center", pad=(12, 0, 4, 0)), day(YESTERDAY[lang]), first,
                      *[alice(at, text) for at, text in (("14:02", "I found the photos of the trip"), ("14:03", "There are a lot of them"), ("14:05", "The one at the lake is the best"),
                                                         ("14:09", "Bruno sleeps in every single one"), ("14:12", "I will print two for you"), ("14:20", "And one for your mother"),
                                                         ("14:31", "Do you still have the big frame?"), ("14:40", "The shop closes at eight"), ("14:41", "So I go there now"), ("15:02", "Got them"), ("15:03", "They look great"))],
                      back=back, top=True)
    return stream(alice("20:41", "Best pasta I had all year."), me("20:43", "I will ask for the recipe"), day(YESTERDAY[lang]), me("09:12", "Dinner tomorrow? I owe you one"), alice("09:30", "Yes please"),
                  me("09:31", "Six or seven?"), alice("09:40", "Six is better for me"), me("09:41", "Six it is"), alice("12:15", "Shall I bring something?"), me("12:20", "Only yourself"),
                  alice("12:21", "Then I bring the dessert"), me("12:30", "Deal"), alice("12:31", "Chocolate or lemon?"), back=back, top=True)


def cut(lang, focus=False):
    """Under a message that is not drawn whole: a box of the app, with the icon and the button that no text of a person can draw."""
    more = btn(t("shell-chat-cut-more", lang), "neutral", True)
    if focus:
        more = F("Focus ring", more, pad=2, r="radius/pill", stroke="border/focus", sw=2, sa="outside", clip=False)
    return F("Message is cut", IC("info", 16, "text/2"), T(t("shell-chat-cut-text", lang), "support", "text/2", w="fill"), more, w=560, pad=(8, 10, 8, 14), gap=10, cross="center", r="radius/md", fill="bg/panel",
             stroke="border/soft", clip=False)


def frames(lang=ENGLISH):
    top = [mac_header(), LINE()]
    end = [day(TODAY[lang]), alice("17:52", "Are we still on for six?", "I booked the table by the window."), me("17:55", "Yes! I am leaving now")]
    fresh = [alice("18:01", "The door code is the same as last time"), alice("18:02", "Ring twice if nobody opens"), alice("18:03", "See you at six")]
    listed = [shell("NW-01 New messages / the list of chats", [*top, stream(*end, alice("18:03", "See you at six")), mac_composer()]),
              shell("NW-01b New messages / the same list, the chat not opened yet", [empty_main()], alice=3, open_alice=False)]
    opened = [shell("NW-02 New messages / a chat opens at its end, with the line", [*top, stream(day(YESTERDAY[lang]), me("09:12", "Dinner tomorrow? I owe you one"), alice("09:30", "Yes please"), *end, new_line(lang, 3), *fresh), mac_composer()]),
              shell("NW-02b New messages / one new message", [*top, stream(*end, new_line(lang, 1), fresh[2]), mac_composer()]),
              shell("NW-02c New messages / more new messages than the page holds", [*top, older(lang, way_back(lang), new_line(lang, 80, loaded=False)), mac_composer()])]
    reading = [shell("NW-03 New messages / reading older ones, nothing came", [*top, older(lang, way_back(lang)), mac_composer()]),
               shell("NW-04 New messages / reading older ones, two came", [*top, older(lang, way_back(lang, 2)), mac_composer()], alice=2),
               shell("NW-04b New messages / the button, keyboard focus", [*top, older(lang, way_back(lang, 1, focus=True)), mac_composer()], alice=1)]
    recipe = ["The whole recipe, as promised:", " ", "400 g of spaghetti", "3 lemons, the big ones", "120 g of butter", " ", " ", "Grate the lemons first", "Put the water on, with a lot of salt"]
    rest = [" ", "Melt the butter slowly", "Keep a cup of the water", " ", "Mix all of it in the hot pan", "Add the lemon at the very end"]
    long = [shell("NW-05 A long message / cut", [*top, stream(day(TODAY[lang]), me("17:55", "Can you send me the recipe?"), alice("18:03", *recipe, cut(lang))), mac_composer()]),
            shell("NW-05b A long message / after one press", [*top, stream(day(TODAY[lang]), me("17:55", "Can you send me the recipe?"), alice("18:03", *recipe, *rest, cut(lang, focus=True))), mac_composer()])]
    return listed, opened, reading, long


def all_screens():
    return rows_of(*frames())


def spanish_screens():
    """The same frames in Spanish, to check that the longer words fit. Not kept in the Nest file."""
    out = rows_of(*frames(SPANISH))
    for frame in out:
        frame["name"] += ", Spanish"
    return out


if __name__ == "__main__":
    for table in (NEW_MESSAGES, LONG_MESSAGE):
        print("| Message | English |\n| --- | --- |")
        for key, (text, _spanish) in table.items():
            print(f"| `{key}` | {' / '.join(text) if isinstance(text, tuple) else text} |")
