# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""A full history on the desktop: the notice when a send or an accept is refused, deleting the history of one chat
and choosing how many messages each chat keeps. `HIST` (in `msgreq_copy.py`, English and Spanish) is the one source
of every string drawn here; the English table in README.md is printed from it (`python3 -B design/client/_nest/history.py`)."""

from flows import body, card, radio, shell as settings_shell
from kit import F, IC, LINE, SP, T, X
from msgreq import REQUESTS, detail, page, request_row
from msgreq_copy import HIST, MESSAGE_STATES
from new_messages import TODAY, YESTERDAY, alice, me, stream
from screens import (ALICE, DESK_W, rows_of, BRUNO_PIC, CHEN, DANA, avatar, btn, day, desktop, empty_main, field, intro_card, mac_composer, mac_details, mac_header, mac_history, mac_menu,
                     mac_messages, modal, note, scrim, state_row, who, with_first_rows)

ENGLISH, SPANISH = 0, 1
MIN_ROWS, MAX_ROWS = "100", "100,000"   # RetentionSetting: MIN_RETENTION_ROWS and MAX_RETENTION_ROWS of pigeon-core
MIN_ROWS_ES, MAX_ROWS_ES = "100", "100.000"
TYPED = "Are you free on Thursday?"
SAMPLE_KEEP = ("1,000", "1.000")   # a sample of what the user typed; the sdk takes any whole number from 100 to 100,000
SAMPLE_PERCENT = "97"


def t(key, lang=ENGLISH, **kw):
    """The text of one constant in one language, with its numbers filled in."""
    return HIST[key][lang].format(**kw)


def bounds(lang):
    return dict(min=(MIN_ROWS, MIN_ROWS_ES)[lang], max=(MAX_ROWS, MAX_ROWS_ES)[lang])


def full_notice(title, text, *actions):
    """The warn notice of a full history: the Note look, and the two ways out as buttons under the words."""
    return F("Full history notice", IC("alert", 17, "orange"),
             F("Words", T(title, "support/strong", w="fill"), T(text, "support", "text/2", w="fill"), F("Actions", *actions, gap=8, wrap=True), d="v", w="fill", gap=8),
             w="fill", pad=(12, 14), gap=10, r="radius/sm", fill="orange/bg")


def above_composer(kid):
    return F("Refusal", kid, d="v", w="fill", pad=(0, 16, 8, 16))


def delete_this(lang=ENGLISH):
    return btn(t("HIST_ACTION_DELETE_THIS", lang), "neutral", True)


def delete_any(lang=ENGLISH):
    return btn(t("HIST_ACTION_DELETE_ANY", lang), "neutral", True)


def keep_fewer(lang=ENGLISH):
    return btn(t("HIST_ACTION_KEEP", lang), "neutral", True)


def details_with_history():
    """The chat details panel with the new row, in a group of its own between the checks and the contact actions."""
    panel = mac_details("verified")
    words = panel["kids"][1]
    words["kids"].insert(len(words["kids"]) - 1, mac_menu(("chatb", t("HIST_MENU_TITLE"), t("HIST_MENU_SUB"), True, True)))
    return panel


def chat(name, *above, typed=None, panel=None, overlay=None, empty=False, header_open=False, lang=ENGLISH):
    """A chat of the Mac client with what sits between the messages and the composer."""
    main = mac_messages(F("Start", intro_card(), w="fill", pad=(0, 20, 14, 20)), T(t("HIST_EMPTY"), "support", "text/3", w="fill", align="center")) if empty else mac_history(lang)
    kids = [mac_header(panel_open=header_open), LINE(), main, *above, mac_composer(typed=typed)]
    return desktop(name, kids, 0, mac=True, chats="all", panel=panel, overlay=overlay)


def dialog(name, title, *kids, confirm, danger_note=None, lang=ENGLISH, w=520):
    foot = [btn(t("HIST_CANCEL", lang), "neutral", state="focus"), SP(), btn(confirm, "danger")]
    return modal(name, *kids, danger_note, w=w, title=title, foot=foot)


def person_line(person, name):
    """Who the history belongs to: the avatar and the name the user gave, so the wrong chat is easy to see."""
    return F("Chat", avatar(32, **person), T(name, "body/strong", w="fill", lines=1), w="fill", gap=12, pad=(10, 14), cross="center", r="radius/sm", fill="bg/field")


def delete_dialog(lang=ENGLISH, failed=None):
    problem = None
    if failed:
        problem = note(t("HIST_DELETE_DAMAGED_TEXT" if failed == "damaged" else "HIST_DELETE_FAILED_TEXT", lang), t("HIST_DELETE_FAILED_TITLE", lang), "danger", "alert")
    return dialog("Delete history", t("HIST_DELETE_TITLE", lang), body(t("HIST_DELETE_BODY", lang)), person_line(ALICE, "Alice Martin"),
                  body(t("HIST_DELETE_NOTE", lang), "text/3", "support"), danger_note=problem, confirm=t("HIST_DELETE_CONFIRM", lang), lang=lang)


def pick_row(name, person, selected=False):
    return F(name, avatar(36, **person), T(name, "body/strong", w="fill", lines=1), IC("chev", 16, "text/3"), w="fill", gap=12, pad=(10, 14), cross="center", r="radius/md",
             fill="bg/active" if selected else "bg/field")


def pick_dialog():
    rows = F("Chats", pick_row("Alice Martin", ALICE, True), pick_row("Bruno", BRUNO_PIC), pick_row("Chen Wei", CHEN), pick_row("Dana", DANA),
             pick_row("Eli", who("E", "eli#B6GF-0VXM-R2HS-8KD9")), d="v", w="fill", gap=6)
    return modal("Choose a chat", body(t("HIST_PICK_BODY")), rows, w=520, title=t("HIST_PICK_TITLE"), foot=[btn(t("HIST_CANCEL"), "neutral", state="focus")])


def space_block():
    share = int(SAMPLE_PERCENT) / 100
    bar = F("Bar", F("Used", d=None, w=int(560 * share), h=8, r=4, fill="orange", at=(0, 0)), d=None, w="fill", h=8, r=4, fill="bg/raised", clip=True)
    return F("Space", F("Head", T(t("HIST_SPACE_TITLE"), "support/strong", "text/2", w="fill"), T(t("HIST_SPACE_USED", percent=SAMPLE_PERCENT), "support/strong", name="Used"), w="fill", cross="center"),
             bar, T(t("HIST_SPACE_TEXT"), "support", "text/3", w="fill"), d="v", w="fill", gap=8)


def history_card(keep=False, value=None, error=False, saved=None, failed=False, lang=ENGLISH):
    """Settings / Privacy: the second card. `keep`: the second choice is on and its field shows. `error`: the typed number is out of range."""
    sample = value or SAMPLE_KEEP[lang]
    shown = [space_block(), LINE(),
             radio(t("HIST_KEEP_ALL_TITLE"), t("HIST_KEEP_ALL_TEXT"), not keep),
             radio(t("HIST_KEEP_NEWEST_TITLE"), t("HIST_KEEP_NEWEST_TEXT"), keep)]
    if keep:
        shown.append(field(t("HIST_KEEP_FIELD"), sample, "error" if error else "focus", t("HIST_KEEP_RANGE", **bounds(lang)) if error else t("HIST_KEEP_HELP", **bounds(lang))))
        shown.append(T(t("HIST_KEEP_FREE_NOTE"), "support", "text/3", w="fill"))
    shown.append(F("Actions", btn(t("HIST_KEEP_SAVE"), state="disabled" if error or not keep else None), w="fill"))
    news = []
    if saved:
        news.append(note(saved, glyph="check"))
    if failed:
        news.append(note(t("HIST_KEEP_FAILED_TEXT"), t("HIST_KEEP_FAILED_TITLE"), "danger", "alert"))
    return card(t("HIST_CARD"), body(t("HIST_INTRO")), *news, *shown)


PAGE_H = 1120


def tall_scrim(*kids):
    """The scrim of a settings page taller than the window frame."""
    return F("Scrim", *kids, w=DESK_W, h=PAGE_H, fill="bg/scrim", main="center", cross="center", at=(0, 0))


def privacy(name, *, overlay=None, **kw):
    """The Privacy page: the refusal card of the message requests, then the history card."""
    from msgreq import switch_card
    from msgreq_copy import COPY
    return settings_shell(name, "Privacy", T(COPY["REQ_SETTING_PAGE"][0], "title", w="fill"), body(COPY["REQ_SETTING_INTRO"][0]), switch_card(False), history_card(**kw),
                          overlay=overlay, height=PAGE_H)


def keep_dialog(lang=ENGLISH):
    count = SAMPLE_KEEP[lang]
    return dialog("Keep fewer", t("HIST_KEEP_TITLE", lang, count=count), body(t("HIST_KEEP_BODY", lang)), body(t("HIST_KEEP_NOTE", lang), "text/3", "support"),
                  confirm=t("HIST_KEEP_CONFIRM", lang), lang=lang)


def requests_refused():
    shell = lambda name, main, **kw: desktop(name, main, 0, mac=True, chats="all", open_alice=False, req_open=True, **kw)
    refused = full_notice(t("HIST_ACCEPT_TITLE"), t("HIST_ACCEPT_TEXT"), delete_any(), keep_fewer())
    rows = [request_row(r, i == 0) for i, r in enumerate(REQUESTS)]
    return shell("Requests / accept refused, history full", [page(refused, *rows)], requests=3, panel=detail(REQUESTS[0]))


def received(lang=ENGLISH):
    """A received message that was shown once and not stored, because the history is full. The app keeps no time for it, so none is drawn."""
    not_saved = MESSAGE_STATES["shell-chat-not-saved"][lang]
    lines = lambda: stream(day(YESTERDAY[lang]), me("09:12", "Dinner tomorrow? I owe you one"), alice("09:30", "Yes please"), day(TODAY[lang]), alice("17:52", "Are we still on for six?"),
                           me("17:55", "Yes! I am leaving now"), alice("18:03", "See you at six"), alice(" ", "Ring twice, the bell is weak", T(not_saved, "support", "text/3")))
    shown = lambda name, title, first: desktop(name, [mac_header(), LINE(), lines(), above_composer(full_notice(t(title, lang), t("HIST_RECEIVED_TEXT", lang), first, keep_fewer(lang))), mac_composer()], 0,
                                               mac=True, chats="all")
    closed = desktop("History / received message not saved, chat not open", [empty_main()], 0, mac=True, chats="all", open_alice=False)
    return [shown("History / received message not saved, chat full", "HIST_SEND_CHAT_TITLE", delete_this(lang)),
            shown("History / received message not saved, history of the device full", "HIST_SEND_DEVICE_TITLE", delete_any(lang)),
            with_first_rows(closed, state_row("Alice Martin", ALICE, not_saved, "alert", "orange"), state_row("Bruno", BRUNO_PIC, not_saved, "alert", "orange", new=3))]


def screens():
    sending = lambda name, notice: chat(name, above_composer(notice), typed=TYPED)
    chat_full = sending("History / send refused, chat full", full_notice(t("HIST_SEND_CHAT_TITLE"), t("HIST_SEND_CHAT_TEXT"), delete_this(), keep_fewer()))
    device_full = sending("History / send refused, history of the device full", full_notice(t("HIST_SEND_DEVICE_TITLE"), t("HIST_SEND_DEVICE_TEXT"), delete_any(), keep_fewer()))
    base = lambda name, over=None: chat(name, typed=None, panel=details_with_history(), overlay=over, header_open=True)
    details = base("History / chat details, delete history")
    confirm = base("History / delete history", scrim(delete_dialog()))
    failed = base("History / delete history, not deleted", scrim(delete_dialog(failed="failed")))
    damaged = base("History / delete history, not readable", scrim(delete_dialog(failed="damaged")))
    deleted = chat("History / history deleted", above_composer(note(t("HIST_DELETED"), glyph="check")), typed=TYPED, empty=True)
    picker = chat("History / choose a chat", above_composer(full_notice(t("HIST_SEND_DEVICE_TITLE"), t("HIST_SEND_DEVICE_TEXT"), delete_any(), keep_fewer())),
                  typed=TYPED, overlay=scrim(pick_dialog()))
    page_default = privacy("Settings / privacy, message history")
    page_keep = privacy("Settings / privacy, message history, keep the newest", keep=True)
    page_error = privacy("Settings / privacy, message history, number out of range", keep=True, value="50", error=True)
    page_confirm = privacy("Settings / privacy, keep fewer messages", keep=True, overlay=tall_scrim(keep_dialog()))
    page_saved = privacy("Settings / privacy, message history saved", keep=True, saved=t("HIST_KEEP_SAVED", count=SAMPLE_KEEP[ENGLISH]))
    page_all = privacy("Settings / privacy, message history, keep everything saved", saved=t("HIST_KEEP_ALL_SAVED"))
    page_failed = privacy("Settings / privacy, message history not saved", keep=True, failed=True)
    return [chat_full, device_full, requests_refused(), picker, details, confirm, failed, damaged, deleted,
            page_default, page_keep, page_error, page_confirm, page_saved, page_all, page_failed]


def spanish_screens():
    """The two dialogs and the received message in Spanish. They are not on the page `Full history`: Spanish lives only in `msgreq_copy.py` (the
    language check of `just flows`), so `build.py --spanish <folder>` draws them into a folder of its own."""
    base = chat("History / delete history, Spanish", typed=None, panel=details_with_history(), overlay=scrim(delete_dialog(SPANISH)), header_open=True, lang=SPANISH)
    keep = privacy("Settings / privacy, keep fewer messages, Spanish", keep=True, overlay=tall_scrim(keep_dialog(SPANISH)))
    kept = received(SPANISH)
    for frame in kept:
        frame["name"] += ", Spanish"
    return rows_of([base, keep], kept, pitch=1500)


def all_screens():
    frames = screens()
    return rows_of(frames[:4], frames[4:9], frames[9:13], frames[13:], received(), pitch=1500)


if __name__ == "__main__":
    print("| Constant | English |\n| --- | --- |")
    for key, (text, _spanish) in HIST.items():
        print(f"| `{key}` | {text} |")
