# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: Settings, Security and recovery (PS-257; spec 6.2, 3.3, 3.5; ADR 0008 tiers; ADR 0001 seed).

One scrolling settings page that gathers: change password (the entry of the PS-252 flow), how this device is protected
(the three tiers of ADR 0008), devices (link and remove: the RD flows), the seed and account number reminders, and the way
out when the account may be exposed (the guided flow of PS-230: its link is hidden until that flow exists), plus the check of the paper copy of the seed (SR-05 to SR-09). It replaces the CP-00 placeholder
of the change-password flow.
"""

import sample
import ui
from a11y import spell
from flowkit import Flow, t2_banner

FLOW = Flow(
    "security-recovery", "Settings: Security and recovery",
    "Settings, Security and recovery on desktop and mobile. The page scrolls (a scrolling settings variant of the kit). "
    "Four states by how this device is protected: hardware key and password (T0), hardware key with no password (T0, desktop "
    "with user presence only), system login (T1) and password only (T2, with the persistent banner). The seed is never shown "
    "here: the page only reminds the user what it is for. The link to a new account is hidden until PS-230 exists. \"Check my paper copy\" opens a short flow: type all 64 characters, then matches or does not match.")
FLOW.status = ("Approved by the user on 2026-10-23 (recorded on card PS-257), after the security-lead review APPROVE and check APPROVE and the client-engineer feasibility APPROVE; the review decisions of 2026-10-23 are applied. "
               "PS-291, PS-295 and the implementation of this page may now use it.")



# ---- pieces -------------------------------------------------------------------------------------------------------
def section(ctx, name, title_key=None):
    card = ui.static_card(ctx.d, ctx.body, name, pad=16 if ctx.mobile else 20, gap=16)
    if title_key:
        ctx.d.ctext(card, title_key, "heading", "text/primary")
    return card


def action(ctx, parent, key, kind="secondary", fmt=None):
    label = ctx.d.cp(key, **(fmt or {}))
    return ui.button(ctx.d, parent, label, kind, "default", "lg" if ctx.mobile else "md", "hug")


def action_row(ctx, parent, specs):
    """Buttons side by side on desktop, stacked on a phone."""
    row = ctx.d.tag(ctx.d.frame(parent, "Actions", w="fill", layout="v" if ctx.mobile else "h", gap=8 if ctx.mobile else 12,
                                cross="min"), "button")
    for key, kind in specs:
        action(ctx, row, key, kind)
    return row


def intro(ctx):
    ctx.d.ctext(ctx.body, "menu.security", "title-mobile" if ctx.mobile else "title", "text/primary")
    ctx.d.ctext(ctx.body, "sr.intro", "body", "text/secondary")


def password_card(ctx, with_password=True):
    card = section(ctx, "Section / Password", "sr.password_title")
    if with_password:
        ctx.d.ctext(card, "sr.password_body", "small", "text/secondary")
        action(ctx, card, "cp.cta")  # enters the change-password flow (CP-01)
    else:
        ctx.d.ctext(card, "sr.nopw_body", "small", "text/secondary", fmt={"method": ctx.method})
        action(ctx, card, "sr.nopw_cta")


def protection_card(ctx, tier):
    card = section(ctx, "Section / How this device is protected", "sr.protect_title")
    d = ctx.d
    if tier == "t0":
        ui.badge_chip(d, card, "hardware", d.cp("common.tier_hardware"))
        d.ctext(card, "protect.t0_mobile_body" if ctx.mobile else "protect.t0_body", "small", "text/secondary")
    elif tier == "t0-nopw":
        ui.badge_chip(d, card, "hardware-nopw", d.cp("common.tier_hardware_nopw"))
        ui.notice(d, card, "warning", d.cp("sr.nopw_notice_title"), d.cp("sr.nopw_notice_body"))
        d.ctext(card, "sr.nopw_request", "small", "text/secondary", fmt={"method": ctx.method})
    elif tier == "t1":
        ui.badge_chip(d, card, "system", d.cp("common.tier_system"))
        ui.notice(d, card, "info", d.cp("tier.t1.title"), d.cp("tier.t1.body"))
        d.ctext(card, "sr.t1_extra", "small", "text/secondary")
    else:
        ui.badge_chip(d, card, "password", d.cp("common.tier_password"))
        d.ctext(card, "sr.t2_body", "small", "text/secondary")
    d.ctext(card, "sr.capture", "small", "text/secondary")  # always on, no toggle (user decision 2026-10-23)


def devices_card(ctx):
    card = section(ctx, "Section / Devices", "sr.devices_title")
    ctx.d.ctext(card, "devices.body", "small", "text/secondary")
    action_row(ctx, card, (("sr.devices_manage", "secondary"), ("devices.link", "secondary")))  # the RD flows
    ctx.d.ctext(card, "sr.devices_note", "small", "text/secondary")


def recovery_card(ctx):
    d = ctx.d
    card = section(ctx, "Section / Recovery seed and account number", "sr.recovery_title")
    d.ctext(card, "sr.seed_body", "small", "text/secondary")
    d.ctext(card, "sr.seed_keep", "small", "text/secondary")
    d.ctext(card, "sr.check_body", "small", "text/secondary")
    action(ctx, card, "sr.check_cta")  # opens the check flow (SR-05)
    number = ui.static_card(d, card, "Account number", pad=16, gap=12, fill="bg/surface")
    d.ctext(number, "done.number_label", "small", "text/secondary")
    row = d.frame(number, str(d.cp("a11y.account_number", spelled=spell("".join(sample.ACCOUNT_NUMBER)))) + " [read on focus only]",
                  w="fill", layout="h", gap=12, wrap=True)
    for group in sample.ACCOUNT_NUMBER:
        d.text(row, "group", group, "seed-mobile" if ctx.mobile else "seed", "text/primary", w="hug")
    d.ctext(number, "done.number_help", "small", "text/secondary")


STATUS_FOCUS = "Status text (focus moves there programmatically, not tabbable)"


def exposed_block(ctx):
    d = ctx.d
    group = ctx.frame("Section / If your account may be exposed", gap=12)
    ui.notice(d, group, "warning", d.cp("sr.exposed_title"), d.cp("sr.exposed_body"))
    # The link "Move to a new account" (guided flow, card PS-230) is hidden until that flow exists.


def page(ctx, tier, with_password=True):
    intro(ctx)
    password_card(ctx, with_password)
    protection_card(ctx, tier)
    devices_card(ctx)
    recovery_card(ctx)
    exposed_block(ctx)


S = dict(kind="settings", active="menu.security")
CLAIMS = ("SEC-13", "SEC-14", "SEC-48", "SEC-49", "SEC-50")


@FLOW.both("SR-01", "SRM-01", "Security and recovery", "hardware key and password (T0)", summary="The page on the normal tier. Sections: password (enters the change-password flow), how this device is protected, devices (link and remove: the RD flows), recovery seed and account number, and the way out when the account may be exposed. The seed is never shown.",
           focus="Change password", claims=CLAIMS, **S)
def sr01(ctx):
    page(ctx, "t0")


@FLOW.screen("SR-02", "Security and recovery", "hardware key, no password (T0)", summary="Desktop only (never on mobile, U2). No password is set: the password section offers Add a password, and the protection section says what no password means: the data opens only on this computer, and anyone using it while signed in can start the request.",
             focus="Add a password", claims=CLAIMS + ("SEC-12",), **S)
def sr02(ctx):
    page(ctx, "t0-nopw", with_password=False)


@FLOW.both("SR-03", "SRM-03", "Security and recovery", "system login (T1)", summary="T1: the notice of ADR 0008 stays visible, with the caveat that programs running as the user can read the key.",
           focus="Change password", claims=CLAIMS, **S)
def sr03(ctx):
    page(ctx, "t1")


@FLOW.both("SR-04", "SRM-04", "Security and recovery", "password only (T2)", summary="T2: the persistent banner is on every screen, so the card only says that the password is the one thing protecting the data.",
           focus="Change password", claims=CLAIMS, banner=t2_banner, mobile_options=dict(banner=t2_banner), **S)
def sr04(ctx):
    page(ctx, "t2")


# ---- check my paper copy (user decision 2026-10-23; implementation card PS-295) -----------------------------------------
def masked_groups(count):
    """A masked seed as typed with spaces between groups of four (it wraps inside the field)."""
    groups = ["•" * 4] * (count // 4) + (["•" * (count % 4)] if count % 4 else [])
    return " ".join(groups)


CK = dict(w=560, pad=32, gap=16)
CKM = dict(mobile_options=dict(back=True))


def check_head(ctx):
    ctx.title("ck.title")
    ctx.text("ck.body")


def check_field(ctx, value=None, state="focus", error=None):
    ctx.field("restore.field_label", kind="area", value=value, state=state, trailing=("common.show",),
              trailing_name=("a11y.show_seed",), placeholder=None if value else ("restore.field_placeholder",),
              error=(error,) if error else None)


@FLOW.both("SR-05", "SRM-05", "Check my paper copy", "type your seed", summary="Opened from Check my paper copy on the recovery card. One secret field for all 64 characters, masked by default, with the SEC-34 attributes; capture is blocked as everywhere in the app. Check stays disabled until the field has text. There is no per-group or partial check.",
           focus="Recovery seed field", claims=("SEC-34", "SEC-35", "SEC-51"), **CK, **CKM)
def sr05(ctx):
    check_head(ctx)
    check_field(ctx)
    ctx.buttons([{"key": "common.cancel", "kind": "ghost", "left": True}, {"key": "ck.cta", "kind": "primary", "state": "disabled"}])


@FLOW.both("SR-06", "SRM-06", "Check my paper copy", "seed typed", summary="The seed is typed or pasted, masked. Show is an explicit control. Check is enabled.",
           focus="Check", claims=("SEC-34", "SEC-35", "SEC-51"), **CK, **CKM)
def sr06(ctx):
    check_head(ctx)
    check_field(ctx, value=masked_groups(64))
    ctx.buttons([{"key": "common.cancel", "kind": "ghost", "left": True}, {"key": "ck.cta", "kind": "primary"}])


@FLOW.both("SR-07", "SRM-07", "Check my paper copy", "too short", summary="A format error, the same sentence as the restore screens (UL-15): nothing is compared. It carries no count and no position of a mistake in the real seed.",
           focus="Recovery seed field", claims=("SEC-34", "SEC-51"), **CK, **CKM)
def sr07(ctx):
    check_head(ctx)
    check_field(ctx, value=masked_groups(61), state="error-focus", error="restore.short_error")
    ctx.buttons([{"key": "common.cancel", "kind": "ghost", "left": True}, {"key": "ck.cta", "kind": "primary", "state": "disabled"}])


@FLOW.both("SR-08", "SRM-08", "Check my paper copy", "it matches", summary="Result: matches. The account number derived from the typed seed is the same as this account's, which is what the comparison uses. The typed seed is cleared. Never says which part matched.",
           focus=STATUS_FOCUS, claims=("SEC-35", "SEC-51"), mobile_options=dict(back=False), **CK)
def sr08(ctx):
    ui.icon(ctx.d, ctx.body, "check", 32)
    ctx.title("ck.match_title")
    ctx.text("ck.match_body")
    number = ui.static_card(ctx.d, ctx.body, "Account number", pad=16, gap=12)
    ctx.d.ctext(number, "done.number_label", "small", "text/secondary")
    row = ctx.d.frame(number, str(ctx.d.cp("a11y.account_number", spelled=spell("".join(sample.ACCOUNT_NUMBER)))) + " [read on focus only]",
                      w="fill", layout="h", gap=12, wrap=True)
    for group in sample.ACCOUNT_NUMBER:
        ctx.d.text(row, "group", group, "seed-mobile" if ctx.mobile else "seed", "text/primary", w="hug")
    ctx.buttons([{"key": "cp.done_cta", "kind": "primary"}])


@FLOW.both("SR-09", "SRM-09", "Check my paper copy", "it does not match", summary="Result: does not match. Says only that, never which group or character differs, and that nothing was changed and the typed seed was cleared. Try again returns to an empty field.",
           focus=STATUS_FOCUS, claims=("SEC-35", "SEC-51"), mobile_options=dict(back=False), **CK)
def sr09(ctx):
    ui.icon(ctx.d, ctx.body, "warning", 32)
    ctx.title("ck.nomatch_title")
    ctx.text("ck.nomatch_body")
    ctx.buttons([{"key": "common.close", "kind": "ghost", "left": True}, {"key": "common.try_again", "kind": "primary"}])
