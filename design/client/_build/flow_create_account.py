# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: create an account (spec 6.3, F01, F02; ADR 0001 2.5; ADR 0002; ADR 0008).

Welcome, choose a node, protect this device, recovery seed (shown once),
confirm one random group of 4, success. A wrong group discards the seed and
starts again with a new one. The mobile frames cover the same path; on mobile
the password is mandatory (user decision U2, 2026-10-23).
"""

import sample
import ui
from flowkit import Flow, t2_banner, t1_notice

FLOW = Flow(
    "create-account", "Create an account",
    "From the welcome screen to a ready account: pick a node, protect the device, write down the "
    "recovery seed (shown once), retype one random group of 4, done. A wrong group discards the seed "
    "and restarts with a new one. System back and Esc on the seed screens (CA-16 to CA-24, CAM-04 to CAM-07) "
    "open the Cancel setup dialog; nothing leaves these screens by accident.")

STEPS = 4  # node, protect, seed, check
STATUS_FOCUS = "Status text (focus moves there programmatically, not tabbable)"


# ---- shared pieces --------------------------------------------------------------------------------
def tier_line(ctx, kind="hardware", key="common.tier_hardware"):
    row = ctx.frame("Protection level", gap=8, layout="h", cross="center")
    ui.badge_chip(ctx.d, row, kind, ctx.d.cp(key))


def password_fields(ctx, pw=None, repeat=None, pw_state="default", repeat_state="default",
                    pw_error=None, repeat_error=None, helper=True, reveal=False, highlight=None, error_fmt=None):
    ctx.field("protect.password_label", kind="password", value=pw, state=pw_state,
              trailing=("common.hide" if reveal else "common.show",),
              trailing_name=("a11y.show_password",),
              helper=("protect.password_help",) if helper and not pw_error else None,
              error=(pw_error, error_fmt or {}) if pw_error else None, reveal=reveal, highlight_from=highlight)
    ctx.field("protect.repeat_label", kind="password", value=repeat, state=repeat_state,
              trailing=("common.show",), trailing_name=("a11y.show_repeat",),
              error=(repeat_error,) if repeat_error else None)


def back(ctx):
    return {"key": "common.back", "kind": "ghost", "left": True}


# ---- welcome and "I already have an account" --------------------------------------------------------
def value_points(ctx, parent, body_style="small"):
    """Three short value points (plain statements, each true under the spec)."""
    d = ctx.d
    for n in (1, 2, 3):
        row = d.frame(parent, f"Point {n}", w="fill", layout="h", gap=12, cross="min")
        ui.icon(d, row, "check", 22)
        col = d.frame(row, "Text", w="fill", layout="v", gap=4)
        d.ctext(col, f"welcome.point{n}_title", "body-strong", "text/primary", role="lead")
        d.ctext(col, f"welcome.point{n}_body", body_style, "text/secondary")


@FLOW.screen("CA-01", "Welcome", "default", summary="First screen. A larger brand mark, three value points, then create an account or add an existing one. Two columns on desktop, one column on mobile (CAM-01).",
             focus="Create a new account", w=960, pad=48, gap=32)
def ca01(ctx):
    d = ctx.d
    columns = ctx.frame("Columns", gap=48, layout="h")
    left = d.frame(columns, "Brand and actions", w=400, layout="v", gap=20)
    d.logo(left, 96)
    d.ctext(left, "welcome.title", "display", "text/primary")
    d.ctext(left, "welcome.body", "body", "text/secondary")
    stack = d.frame(left, "Choices", w="fill", layout="v", gap=12)
    ui.button(d, stack, d.cp("welcome.create"), "primary", "default", "lg", "fill")
    ui.button(d, stack, d.cp("welcome.have"), "secondary", "default", "lg", "fill")
    panel = d.frame(columns, "Value points", w="fill", layout="v", gap=20, pad=28, fill="bg/panel", stroke="border/subtle", radius=12)
    d.ctext(panel, "welcome.points_title", "small-strong", "text/muted")
    value_points(ctx, panel, "small")


@FLOW.screen("CA-02", "I already have an account", "choose how", summary="Link with QR (recommended) or restore with the seed.",
             focus="Link with another device", w=560)
def ca02(ctx):
    ctx.title("have.title")
    ctx.text("have.body")
    ctx.card("have.link_title", "have.link_body", "default", radio=False)
    ctx.card("have.restore_title", "have.restore_body", "default", radio=False)
    ctx.buttons([{"key": "common.back", "kind": "ghost", "left": True}])


# ---- choose a node ----------------------------------------------------------------------------------------
def node_screen(ctx, filled=False, loading=False, refused=False, unreachable=False):
    ctx.step(1, STEPS)
    ctx.title("node.title")
    ctx.text("node.body")
    if refused:
        ctx.notice("warning", "node.refused_title", "node.refused_body")
    if unreachable:
        ctx.notice("danger", "node.unreachable_title", "node.unreachable_body")
    ctx.field("node.address_label", kind="text", value="node.example.org:4001" if filled else None,
              placeholder=("node.address_placeholder",) if not filled else None,
              state="error" if unreachable else "default", helper=("node.address_help",), trailing=None)
    if not filled:
        ctx.text("node.found_title", "small-strong", "text/primary")
        ui.choice_card(ctx.d, ctx.body, ctx.d.cp("node.found_item", name="Home node", address="192.168.1.20"),
                       None, "default", radio=False)
    cta = {"key": "node.checking" if loading else "node.connect", "kind": "primary",
           "state": "loading" if loading else ("disabled" if not filled else "default")}
    if refused:
        cta = {"key": "node.refused_cta", "kind": "primary"}
    ctx.buttons([back(ctx), cta])


@FLOW.screen("CA-03", "Choose a node", "empty", summary="Address field and nodes found on the local network (mDNS, spec 4.3.1).",
             focus="Node address field", claims=("SEC-30",))
def ca03(ctx):
    node_screen(ctx)


@FLOW.screen("CA-04", "Choose a node", "checking", summary="The address is being checked; the button shows progress.",
             focus="Stays on the address field; the status is announced", claims=("SEC-30",))
def ca04(ctx):
    node_screen(ctx, filled=True, loading=True)


@FLOW.screen("CA-05", "Choose a node", "refused (F02)", summary="The node does not allow new identities: create it on another node.",
             focus="Choose another node", claims=("SEC-30",))
def ca05(ctx):
    node_screen(ctx, filled=True, refused=True)


@FLOW.screen("CA-06", "Choose a node", "unreachable", summary="Actionable error when the node cannot be reached (spec 6.4).",
             focus="Node address field", claims=("SEC-30",))
def ca06(ctx):
    node_screen(ctx, filled=True, unreachable=True)


# ---- protect this device ------------------------------------------------------------------------------------
def protect_header(ctx):
    ctx.step(2, STEPS)
    ctx.title("protect.title")


@FLOW.screen("CA-07", "Protect this device", "hardware, presence available", summary="T0 on a desktop whose platform offers user presence: a password (recommended) or the presence prompt, never nothing.",
             focus="Password field", claims=("SEC-11", "SEC-12", "SEC-13"))
def ca07(ctx):
    protect_header(ctx)
    tier_line(ctx, "hardware", "common.tier_hardware")
    ctx.text("protect.t0_body")
    ctx.card("protect.option_password_title", "protect.option_password_body", "selected")
    ctx.card("protect.option_nopw_title", "protect.option_nopw_body", "default", method=ctx.method)
    password_fields(ctx)
    ctx.buttons([back(ctx), {"key": "protect.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("CA-07b", "Protect this device", "hardware, no presence available", summary="T0 where the platform has no presence prompt (and always on mobile and web): the no-password option is not offered.",
             focus="Password field", claims=("SEC-11", "SEC-12", "SEC-13"))
def ca07b(ctx):
    protect_header(ctx)
    tier_line(ctx, "hardware", "common.tier_hardware")
    ctx.text("protect.t0_body")
    password_fields(ctx)
    ctx.buttons([back(ctx), {"key": "protect.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("CA-08", "Protect this device", "no password, presence", summary="The user picked the presence prompt: the risks are stated first and the safe action (Use a password instead) is the primary one.",
             focus="Use a password instead", claims=("SEC-12", "SEC-13"))
def ca08(ctx):
    protect_header(ctx)
    tier_line(ctx, "hardware-nopw", "common.tier_hardware_nopw")
    ctx.card("protect.option_password_title", "protect.option_password_body", "default")
    ctx.card("protect.option_nopw_title", "protect.option_nopw_body", "selected", method=ctx.method)
    ctx.notice("warning", "protect.nopw_warning_title", "protect.nopw_warning_body")
    ctx.buttons([back(ctx), {"key": "protect.nopw_confirm", "kind": "secondary", "fmt": {"method": ctx.method}},
                 {"key": "protect.use_password_instead", "kind": "primary"}], stack=True)


@FLOW.screen("CA-09", "Protect this device", "system login (T1)", summary="No hardware: system login only, password required, T1 notice.",
             focus="Password field", claims=("SEC-11", "SEC-13", "SEC-14"))
def ca09(ctx):
    protect_header(ctx)
    tier_line(ctx, "system", "common.tier_system")
    t1_notice(ctx)
    password_fields(ctx)
    ctx.buttons([back(ctx), {"key": "protect.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("CA-10", "Protect this device", "password only (T2)", summary="No key store at all: persistent banner, password required.",
             focus="Password field", claims=("SEC-11", "SEC-13", "SEC-14"), banner=t2_banner)
def ca10(ctx):
    protect_header(ctx)
    tier_line(ctx, "password", "common.tier_password")
    password_fields(ctx)
    ctx.buttons([back(ctx), {"key": "protect.continue", "kind": "primary", "state": "disabled"}])


def unavailable(ctx, second=False):
    protect_header(ctx)
    if second:
        ctx.notice("warning", "protect.unavailable2_title", "protect.unavailable2_body")
        ctx.buttons([{"key": "protect.lower2_cta", "kind": "secondary"}, {"key": "common.retry", "kind": "primary"}], stack=True)
    else:
        ctx.notice("warning", "protect.unavailable_title", "protect.unavailable_body")
        ctx.buttons([{"key": "protect.lower_cta", "kind": "secondary"}, {"key": "common.retry", "kind": "primary"}], stack=True)


@FLOW.screen("CA-11", "Protect this device", "key store unavailable", summary="First run, temporary failure (ADR 0008 2.3 rule 3): retry first; a lower tier only by explicit choice. Long labels stack.",
             focus="Retry", claims=("SEC-13", "SEC-16"))
def ca11(ctx):
    unavailable(ctx)


@FLOW.screen("CA-11b", "Protect this device", "no key store available", summary="The system login store is also unavailable: the only lower choice left is a password alone.",
             focus="Retry", claims=("SEC-13", "SEC-16"))
def ca11b(ctx):
    unavailable(ctx, second=True)


@FLOW.screen("CA-12", "Protect this device", "lower protection, system login, confirm", summary="Explicit choice of T1 shows the ADR 0008 text and says programs running as you can read the key. Cancel has the focus.",
             focus="Cancel", claims=("SEC-13", "SEC-14", "SEC-31"))
def ca12(ctx):
    unavailable(ctx)
    ctx.dialog("protect.lower_confirm_title", "protect.lower_confirm_body",
               [{"key": "common.cancel", "kind": "secondary", "state": "focus"},
                {"key": "protect.lower_confirm_cta", "kind": "primary"}])


@FLOW.screen("CA-12b", "Protect this device", "lower protection, password only, confirm", summary="Explicit choice of T2 shows the ADR 0008 T2 text. Cancel has the focus.",
             focus="Cancel", claims=("SEC-13", "SEC-14", "SEC-31"))
def ca12b(ctx):
    unavailable(ctx, second=True)
    ctx.dialog("protect.lower2_confirm_title", "protect.lower2_confirm_body",
               [{"key": "common.cancel", "kind": "secondary", "state": "focus"},
                {"key": "protect.lower2_confirm_cta", "kind": "primary"}])


@FLOW.screen("CA-13", "Protect this device", "password too short", summary="Inline error, no number (the minimum length is an open question).",
             focus="Password field", claims=("SEC-11",))
def ca13(ctx):
    protect_header(ctx)
    tier_line(ctx, "hardware", "common.tier_hardware")
    password_fields(ctx, pw="pigeon", pw_state="error-focus", pw_error="protect.short_error")
    ctx.buttons([back(ctx), {"key": "protect.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("CA-14", "Protect this device", "space warning and mismatch", summary="A leading or trailing space is flagged, never trimmed (ADR 0002 2.2); repeat does not match.",
             focus="Repeat password", claims=("SEC-11",))
def ca14(ctx):
    protect_header(ctx)
    tier_line(ctx, "hardware", "common.tier_hardware")
    password_fields(ctx, pw="correct horse battery ", repeat="correct horse battery", repeat_state="error",
                    repeat_error="protect.mismatch_error", helper=False)
    ctx.notice("info", "protect.space_notice_title", "protect.space_notice_body")
    ctx.buttons([back(ctx), {"key": "protect.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("CA-15", "Protect this device", "unsupported character", summary="Shown with the password revealed; the message names the position (Character 17) for screen readers; the crypto error carries none (ADR 0002 section 5).",
             focus="Password field", claims=("SEC-11",))
def ca15(ctx):
    protect_header(ctx)
    tier_line(ctx, "hardware", "common.tier_hardware")
    password_fields(ctx, pw="blue sky morning walk", pw_state="error", pw_error="protect.char_error",
                    error_fmt={"index": 17}, reveal=True, highlight=16)
    ctx.buttons([back(ctx), {"key": "protect.continue", "kind": "primary", "state": "disabled"}])


# ---- recovery seed -----------------------------------------------------------------------------------------
def seed_header(ctx):
    ctx.step(3, STEPS)
    ctx.title("seed.title")


def gate(ctx, notice=None, screen_reader=False):
    seed_header(ctx)
    if notice:
        ctx.notice("warning", f"seed.gate_{notice}_title", f"seed.gate_{notice}_body")
    ctx.text("seed.before_body")
    steps = ctx.frame("Before you start", gap=8)
    for key in ("seed.before_1", "seed.before_2", "seed.before_3"):
        row = ctx.d.frame(steps, "Point", w="fill", layout="h", gap=12, cross="min")
        ui.icon(ctx.d, row, "info", 20)
        ctx.d.ctext(row, key, "body" if not ctx.mobile else "small", "text/primary")
    if screen_reader:
        ctx.notice("info", "seed.gate_sr_title", "seed.gate_sr_body")
    ctx.buttons([{"key": "seed.cancel_setup", "kind": "ghost", "left": True},
                 {"key": "seed.show", "kind": "primary"}])


GATE_CLAIMS = ("SEC-01", "SEC-02", "SEC-07", "SEC-35", "SEC-36")


@FLOW.screen("CA-16", "Recovery seed", "hidden", summary="Gate before the one-time display: nothing secret is on screen until the user acts. Esc or system back opens the cancel dialog (CA-19).",
             focus="Show my seed", claims=GATE_CLAIMS)
def ca16(ctx):
    gate(ctx)


@FLOW.screen("CA-16b", "Recovery seed", "hidden, after a mismatch", summary="The gate after a wrong group: says this will be a new seed and the old notes are void.",
             focus="Show my seed", claims=GATE_CLAIMS + ("SEC-05",))
def ca16b(ctx):
    gate(ctx, notice="new")


@FLOW.screen("CA-16c", "Recovery seed", "hidden, after an interruption", summary="The gate after the app was closed, crashed or (mobile only) went to the background while a seed was shown.",
             focus="Show my seed", claims=GATE_CLAIMS)
def ca16c(ctx):
    gate(ctx, notice="interrupted")


@FLOW.screen("CA-16d", "Recovery seed", "hidden, screen reader on", summary="Shown only when a screen reader is active: tells the user the characters will be spoken aloud.",
             focus="Show my seed", claims=GATE_CLAIMS)
def ca16d(ctx):
    gate(ctx, screen_reader=True)


def seed_shown(ctx, groups, checked=False, new_notice=False, hide_seed=False):
    seed_header(ctx)
    if new_notice:
        ctx.notice("warning", "seed.new_notice_title", "seed.new_notice_body")
    ctx.text("seed.shown_body")
    if hide_seed:
        # While the cancel dialog is open the seed nodes are display:none (CL-R d); the space stays.
        ctx.d.frame(ctx.body, "Seed groups (display none while the dialog is open)", w="fill", h=280, layout=None)
    else:
        ui.seed_grid(ctx.d, ctx.body, groups, 4, mobile=ctx.mobile)
    ctx.text("seed.shown_zero", "small" if not ctx.mobile else "caption")
    ctx.notice("warning", "seed.shown_warning_title", "seed.shown_warning_body")
    ctx.checkbox("seed.written_check", "checked" if checked else "unchecked",
                 parent=ctx.actions_parent if ctx.mobile else None)
    ctx.buttons([{"key": "seed.cancel_setup", "kind": "ghost", "left": True},
                 {"key": "seed.continue", "kind": "primary", "state": "default" if checked else "disabled"}])


SEED_CLAIMS = ("SEC-02", "SEC-03", "SEC-32", "SEC-35", "SEC-36")


@FLOW.screen("CA-17", "Recovery seed", "shown", summary="16 numbered groups of 4, shown once. No copy button, not selectable, no hide and show again. Esc or system back opens CA-19.",
             focus="Heading, then the checkbox", claims=SEED_CLAIMS, w=720, gap=16, pad=32)
def ca17(ctx):
    seed_shown(ctx, sample.SEED_GROUPS)


@FLOW.screen("CA-18", "Recovery seed", "shown, written down", summary="The user ticked the checkbox; Continue is now enabled.",
             focus="Continue", claims=SEED_CLAIMS, w=720, gap=16, pad=32)
def ca18(ctx):
    seed_shown(ctx, sample.SEED_GROUPS, checked=True)


@FLOW.screen("CA-19", "Recovery seed", "cancel setup, confirm", summary="Leaving discards the seed; the safe choice (Keep going) has the focus. Opened by Cancel setup, Esc and system back on CA-16 to CA-24. The backdrop is fully opaque and the seed nodes are display:none while it is open (CL-R d).",
             focus="Keep going", claims=("SEC-07", "SEC-31", "SEC-37"), w=720, gap=16, pad=32)
def ca19(ctx):
    seed_shown(ctx, sample.SEED_GROUPS, checked=True, hide_seed=True)
    ctx.dialog("seed.cancel_title", "seed.cancel_body",
               [{"key": "seed.cancel_stop", "kind": "secondary"},
                {"key": "seed.cancel_keep", "kind": "primary", "state": "focus"}], scrim=1.0)


# ---- confirm one group ----------------------------------------------------------------------------------
def confirm_screen(ctx, typed=None, loading=False):
    ctx.step(4, STEPS)
    ctx.title("confirm.title")
    ctx.text("confirm.body", n=sample.CONFIRM_GROUP)
    ctx.d.ctext(ctx.body, "confirm.group_heading", "display-mobile" if ctx.mobile else "display",
                "text/primary", fmt={"n": sample.CONFIRM_GROUP})
    ctx.field("confirm.field_label", fmt={"n": sample.CONFIRM_GROUP}, kind="seed4", value=typed,
              placeholder=("confirm.field_placeholder",) if not typed else None,
              state="focus" if typed and not loading else "default",
              helper=("confirm.field_help",))
    ctx.notice("info", "confirm.warning_title", "confirm.warning_body")
    check = {"key": "confirm.checking" if loading else "confirm.check", "kind": "primary",
             "state": "loading" if loading else ("default" if typed else "disabled")}
    ctx.buttons([{"key": "confirm.restart", "kind": "ghost", "left": True}, check])


@FLOW.screen("CA-20", "Check your notes", "empty", summary="Asks for the one group the crypto crate picked; the seed is not on screen.",
             focus="Group field", claims=("SEC-02", "SEC-04", "SEC-05", "SEC-06", "SEC-37"))
def ca20(ctx):
    confirm_screen(ctx)


@FLOW.screen("CA-21", "Check your notes", "typed", summary="Exactly 4 letters or digits typed: Check becomes available.",
             focus="Check", claims=("SEC-04", "SEC-06"))
def ca21(ctx):
    confirm_screen(ctx, typed=sample.SEED_GROUPS[sample.CONFIRM_GROUP - 1])


@FLOW.screen("CA-22", "Check your notes", "checking", summary="Answer sent for comparison in the crypto crate.",
             focus="Stays on the field", claims=("SEC-05",))
def ca22(ctx):
    confirm_screen(ctx, typed=sample.SEED_GROUPS[sample.CONFIRM_GROUP - 1], loading=True)


@FLOW.screen("CA-23", "That group did not match", "restart with a new seed", summary="Wrong group: that seed is discarded; the next screen is the gate with a new seed (CA-16b).",
             focus="Show a new seed", claims=("SEC-05",))
def ca23(ctx):
    ctx.step(4, STEPS)
    ctx.title("mismatch.title")
    ctx.notice("danger", "mismatch.notice_title", "mismatch.body")
    ctx.buttons([{"key": "mismatch.cta", "kind": "primary"}])


@FLOW.screen("CA-24", "Recovery seed", "new seed after a mismatch", summary="A different seed with a notice (reached from CA-16b); the old notes must be thrown away.",
             focus="Heading, then the checkbox", claims=SEED_CLAIMS + ("SEC-05",), w=720, gap=16, pad=32)
def ca24(ctx):
    seed_shown(ctx, sample.NEW_SEED_GROUPS, new_notice=True)


@FLOW.screen("CA-25", "Account ready", "success", summary="Account created. Shows the account number so the user can write it next to the seed and check it when restoring.",
             focus="Open Pigeon Swarm", claims=("SEC-13", "SEC-10", "SEC-40"))
def ca25(ctx):
    ui.icon(ctx.d, ctx.body, "check", 48)
    ctx.title("done.title")
    ctx.text("done.body")
    number = ui.static_card(ctx.d, ctx.body, pad=16, gap=12)
    ctx.d.ctext(number, "done.number_label", "small", "text/secondary")
    row = ctx.d.frame(number, "Account number", w="fill", layout="h", gap=12)
    for group in sample.ACCOUNT_NUMBER:
        ctx.d.text(row, "group", group, "seed-mobile" if ctx.mobile else "seed", "text/primary", w="hug")
    ctx.d.ctext(number, "done.number_help", "small", "text/secondary")
    card = ui.static_card(ctx.d, ctx.body, pad=16, gap=12)
    for key, value in (("done.row_node", "node.example.org"), ("done.row_protection", None)):
        row = ctx.d.frame(card, "Row", w="fill", layout="h", gap=12, main="spaceBetween", cross="center")
        ctx.d.ctext(row, key, "small", "text/secondary")
        if value:
            ctx.d.text(row, "value", value, "small-strong", "text/primary", w="hug")
        else:
            ctx.d.ctext(row, "done.row_protection_value", "small-strong", "text/primary", w="hug")
    ctx.buttons([{"key": "done.cta", "kind": "primary"}])


# ---- mobile (same path, onboarding) -----------------------------------------------------------------------------
M = dict(platform="mobile", kind="mobile")


@FLOW.screen("CAM-01", "Welcome", "mobile", summary="Mobile welcome: a larger brand mark, three value points, the two actions in the sticky bar.", focus="Create a new account", back=False, **M)
def cam01(ctx):
    ctx.d.logo(ctx.body, 96)
    ctx.display("welcome.title")
    ctx.text("welcome.body")
    value_points(ctx, ctx.frame("Value points", gap=16), "small")
    ctx.buttons([{"key": "welcome.have", "kind": "secondary"}, {"key": "welcome.create", "kind": "primary"}])


@FLOW.screen("CAM-02", "Choose a node", "mobile", summary="Mobile adds a Scan a QR code action next to the address field.",
             focus="Node address field", claims=("SEC-30",), **M)
def cam02(ctx):
    ctx.step(1, STEPS)
    ctx.title("node.title")
    ctx.text("node.body")
    ctx.field("node.address_label", kind="text", placeholder=("node.address_placeholder",),
              helper=("node.address_help",))
    ctx.buttons([{"key": "node.scan", "kind": "secondary"}, {"key": "node.connect", "kind": "primary", "state": "disabled"}])


@FLOW.screen("CAM-03", "Protect this device", "mobile, password required", summary="On mobile the password is mandatory in v1 (user decision U2): no no-password option is offered.",
             focus="Password field", claims=("SEC-11", "SEC-12"), **M)
def cam03(ctx):
    ctx.step(2, STEPS)
    ctx.title("protect.title")
    tier_line(ctx, "hardware", "common.tier_hardware")
    ctx.text("protect.t0_mobile_body")
    password_fields(ctx)
    ctx.buttons([{"key": "protect.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("CAM-04", "Recovery seed", "mobile, hidden", summary="Mobile gate before the display. No back arrow (CL-R a); system back opens CAM-09.", focus="Show my seed",
             claims=GATE_CLAIMS, back=False, **M)
def cam04(ctx):
    gate(ctx)


@FLOW.screen("CAM-05", "Recovery seed", "mobile, shown", summary="Same 16 groups in a 4 by 4 grid; the checkbox, Continue and Cancel setup stay in the bar. It scrolls inside the 390 x 844 frame; CAM-05-scrolled shows the bottom. System back opens CAM-09; going to the background discards the seed.",
             focus="Heading, then the checkbox", claims=SEED_CLAIMS, back=False, **M)
def cam05(ctx):
    seed_shown(ctx, sample.SEED_GROUPS)


@FLOW.screen("CAM-06", "Check your notes", "mobile", summary="Mobile confirm. System back opens CAM-09.", focus="Group field",
             claims=("SEC-04", "SEC-05", "SEC-06", "SEC-37"), back=False, **M)
def cam06(ctx):
    confirm_screen(ctx)


@FLOW.screen("CAM-07", "That group did not match", "mobile", summary="Mobile restart.", focus="Show a new seed",
             claims=("SEC-05",), back=False, **M)
def cam07(ctx):
    ctx.step(4, STEPS)
    ctx.title("mismatch.title")
    ctx.notice("danger", "mismatch.notice_title", "mismatch.body")
    ctx.buttons([{"key": "mismatch.cta", "kind": "primary"}])


@FLOW.screen("CAM-08", "Account ready", "mobile", summary="Mobile success, with the account number. No back arrow: it must not lead back to the seed.",
             focus="Open Pigeon Swarm", claims=("SEC-10", "SEC-40"), back=False, **M)
def cam08(ctx):
    ca25(ctx)


@FLOW.screen("CAM-09", "Recovery seed", "mobile, cancel setup, confirm", summary="Opened by Cancel setup and by system back on CAM-04 to CAM-07. Opaque backdrop; the seed nodes are display:none while it is open (CL-R d).",
             focus="Keep going", claims=("SEC-07", "SEC-31", "SEC-37"), back=False, **M)
def cam09(ctx):
    seed_shown(ctx, sample.SEED_GROUPS, checked=True, hide_seed=True)
    ctx.dialog("seed.cancel_title", "seed.cancel_body",
               [{"key": "seed.cancel_stop", "kind": "secondary"},
                {"key": "seed.cancel_keep", "kind": "primary", "state": "focus"}], scrim=1.0)
