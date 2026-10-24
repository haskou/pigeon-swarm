# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: link a device by QR (spec 3.2, F06; user decision U1, 2026-10-23).

Order: the new device shows a QR (single use, 2 minutes) or the same payload as
text; the existing device scans or pastes it, checks the bundle fingerprint,
asks "Send your account to this device?" and requires the password or user
presence; only then is the seed sent; then both devices show the safety number
and the user confirms on both before the new device is activated. The "protect
this device" step on the new device (CA-07 to CA-10) runs after both confirm.
The new device also shows an 80-bit check code (the first 10 bytes of its temporary
AccountId, Crockford base32, 4 groups of 4) that the existing device asks the user to
compare before sending; it is shown on the QR path as well as on the paste path (the user approved the paste fallback on
2026-10-23; spec amendment on PS-226).
"""

import sample
import ui
from a11y import spell
from flowkit import Flow

FLOW = Flow(
    "link-device", "Link a device by QR",
    "Two sides of one flow. New device (LN): shows the QR (or a text code), then the safety number. Existing device (LE): "
    "scans or pastes, checks the fingerprint, asks for confirmation with the password or user presence, sends the "
    "account, then compares the safety number. The new device is activated only after both confirm. "
    "Order: scan, check, confirm with password or presence, send, compare safety numbers, both confirm.")

W = 560
STATUS_FOCUS = "Status text (focus moves there programmatically, not tabbable)"

# Visible link to the seed-exposure guidance screen (SE-01, card PS-230). The keys are declared here, with the same
# text as design/client/flows/seed-exposure/strings_seed_exposure.py, because this flow is built by the shared pipeline
# without that file; move them into strings.py when its owner next edits it.
from strings import COPY  # noqa: E402

COPY.update({
    "seedx.link": "What to do if your seed may be exposed",
    "a11y.seedx_link": "What to do if your recovery seed may be exposed (opens guidance)",
})


def seed_exposure_link(ctx, parent=None):
    """Ghost button that opens SE-01. Not a destructive or default action: it only shows guidance."""
    button = ui.button(ctx.d, parent or ctx.body, ctx.d.cp("seedx.link"), "ghost", "default",
                       "lg" if ctx.mobile else "md", "hug")
    ctx.d.add("node.set", {"id": button, "name": str(ctx.d.cp("a11y.seedx_link")) + " [opens SE-01]"})
    return button



def qr_block(ctx):
    holder = ctx.frame("QR holder", gap=12, cross="center")
    ui.qr_panel(ctx.d, holder, 200)
    return holder


def countdown(ctx, fraction, time_text, expiring=False):
    row = ctx.frame("Countdown", gap=8, cross="center")
    if expiring:
        ctx.d.ctext(row, "link.new.expiring", "body-strong", "warning/text", fmt={"seconds": 15}, align="center")
    else:
        ctx.d.ctext(row, "link.new.expires", "body-strong", "text/primary", fmt={"time": time_text}, align="center")
    track = ui.progress(ctx.d, row, fraction, w=232, color="warning/solid" if expiring else "text/link")
    ctx.d.add("node.set", {"id": track, "name": str(ctx.d.cp("a11y.countdown", time=time_text)) + " [progressbar; announced at 1:00, 0:30, 0:15 only]"})
    ctx.d.ctext(row, "link.new.once", "small", "text/secondary", align="center")


def check_code_card(ctx, ask=False, ticked=False):
    """The check code: 80 bits, the first 10 bytes of the new device's temporary AccountId in Crockford
    base32, 16 characters in 4 groups of 4 (same function, format and readout as the account number)."""
    d = ctx.d
    card = ui.static_card(d, ctx.body, pad=16, gap=12)
    d.ctext(card, "link.check_code.label", "small", "text/secondary")
    row = d.frame(card, "Check code groups", w="fill", layout="h", gap=12)
    spelled = spell(sample.CHECK_CODE.replace(" ", ""))
    name = str(d.cp("a11y.check_code", spelled=spelled)) + " [read on focus only, one character at a time]"
    for group in sample.CHECK_CODE.split():
        d.text(row, name, group, "seed", "text/primary", w="hug")
    if not ask:
        d.ctext(card, "link.check_code.help", "small", "text/secondary")
    return card


def numbers(ctx):
    ctx.d.ctext(ctx.body, "link.numbers_label", "small-strong", "text/primary")
    grid = ctx.frame("Safety number", gap=8)
    nums = sample.SAFETY_NUMBER
    style = "seed-mobile" if ctx.mobile else "seed"
    for r in range(3):
        line = ctx.d.frame(grid, f"Row {r + 1}", w="fill", layout="h", gap=8)
        for c in range(4):
            cell = ctx.d.frame(line, "Group", w="fill", layout="h", pad=[10, 4 if ctx.mobile else 8], fill="bg/field",
                               stroke="border/subtle", radius=8, main="center")
            ctx.d.text(cell, "digits", nums[r * 4 + c], style, "text/primary", w="hug")


def viewfinder(ctx):
    width = ctx.inner_width
    height = 220
    box = ctx.d.frame(ctx.body, str(ctx.d.cp("a11y.camera")) + " [placeholder]", w="fill", h=height, layout=None,
                      fill="bg/app", stroke="border/subtle", radius=12)
    pad = 36
    for name, d_path, x, y in (
            ("corner tl", "M0 28 L0 0 L28 0", pad, pad),
            ("corner tr", "M0 0 L28 0 L28 28", width - pad - 28, pad),
            ("corner bl", "M0 0 L0 28 L28 28", pad, height - pad - 28),
            ("corner br", "M28 0 L28 28 L0 28", width - pad - 28, height - pad - 28)):
        ctx.d.path(box, name, d_path, (28, 28), stroke="text/primary", sw=4, x=x, y=y)
    ctx.d.text(box, "link.scan.hint", str(ctx.d.cp("link.scan.hint")), "small", "text/secondary", w=width,
               align="center", x=0, y=100)


def text_code_field(ctx, value=None, state="default", error=None):
    col = ctx.field("link.new.text_title" if value else "link.paste.field", kind="area", value=value,
                    placeholder=None if value else ("link.paste.placeholder",), state=state, reveal=True,
                    error=(error,) if error else None)
    groups = len(sample.TEXT_CODE.split())
    ctx.d.add("node.set", {"id": col, "name": str(ctx.d.cp("a11y.text_code", count=groups)) + " [canonical form: groups of four, one space]"})
    return col


# ---- new device ------------------------------------------------------------------------------------------
@FLOW.both("LN-01", "LNM-01", "New device: code", "QR shown", summary="QR with a 2 minute countdown and the single-use rule in words, and the 80-bit check code (16 characters in 4 groups, from the temporary AccountId) the existing device will ask the user to compare (N1, Q21). A link below offers the same code as text.",
           focus="Cancel", claims=("SEC-22", "SEC-23", "SEC-39"), w=W)
def ln01(ctx):
    ctx.title("link.new.title")
    ctx.text("link.new.body")
    qr_block(ctx)
    check_code_card(ctx)
    countdown(ctx, 0.93, "1:52")
    ctx.buttons([{"key": "link.new.text_link", "kind": "ghost", "left": True},
                 {"key": "link.new.cancel", "kind": "secondary"}])


@FLOW.screen("LN-01b", "New device: code", "text code shown", summary="The same payload as the QR, as text in groups of four, for a desktop without a camera or a user who cannot scan. No secret; one use, 2 minutes. Shows the check code, which is what protects this path (N1). Copy puts the canonical string on the clipboard. Approved by the user, 2026-10-23.",
             focus="Copy text code", claims=("SEC-22", "SEC-23", "SEC-39", "SEC-36"), w=W)
def ln01b(ctx):
    ctx.title("link.new.title")
    ctx.text("link.new.text_help")
    text_code_field(ctx, value=sample.TEXT_CODE)
    check_code_card(ctx)
    countdown(ctx, 0.93, "1:52")
    ctx.buttons([{"key": "link.new.show_qr", "kind": "ghost", "left": True},
                 {"key": "link.new.copy", "kind": "secondary"}])


@FLOW.screen("LN-02", "New device: code", "about to expire", summary="Last seconds: words and an amber bar, not colour alone.",
             focus="Cancel", claims=("SEC-23",), w=W)
def ln02(ctx):
    ctx.title("link.new.title")
    ctx.text("link.new.body")
    qr_block(ctx)
    check_code_card(ctx)
    countdown(ctx, 0.12, "0:15", expiring=True)
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary"}])


@FLOW.screen("LN-03", "New device: code", "expired", summary="The expired QR and text code are removed and withdrawn. A new one only appears after an explicit action.",
             focus="Make a new code", claims=("SEC-23",), w=W)
def ln03(ctx):
    ctx.title("link.new.title")
    ctx.notice("warning", "link.new.expired_title", "link.new.expired_body")
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary", "left": True},
                 {"key": "link.new.new_code", "kind": "primary"}])


@FLOW.both("LN-04", "LNM-02", "New device: safety number", "compare", summary="Shown after the existing device confirmed and sent the provisioning (spec 3.2 steps 2 and 3).",
           focus="Heading, then The numbers match", claims=("SEC-26", "SEC-32", "SEC-36"), w=W)
def ln04(ctx):
    ctx.title("link.safety.title")
    ctx.text("link.safety.body")
    numbers(ctx)
    ctx.buttons([{"key": "link.safety.differ", "kind": "secondary", "left": True},
                 {"key": "link.safety.match", "kind": "primary"}])


@FLOW.screen("LN-05", "New device: safety number", "waiting for the other device", summary="This device confirmed; nothing is active until the other one confirms too.",
             focus=STATUS_FOCUS, claims=("SEC-26",), w=W)
def ln05(ctx):
    ctx.title("link.safety.title")
    numbers(ctx)
    ctx.buttons([{"key": "link.safety.waiting", "kind": "secondary", "state": "loading"}])


@FLOW.screen("LN-06", "New device: safety number", "numbers differ", summary="Stop. This device wipes everything it received (the provisioning) and holds no access.",
             focus="Make a new code", claims=("SEC-24", "SEC-26", "SEC-41"), w=W)
def ln06(ctx):
    ctx.title("link.new.title")
    ctx.notice("danger", "link.safety.differ_title", "link.safety.differ_body")
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary", "left": True},
                 {"key": "link.new.new_code", "kind": "primary"}])


@FLOW.screen("LN-07", "New device: linking", "recovering", summary="After both confirmed and the protect step (CA-07 to CA-10): the account state is recovered from the swarms (spec 3.2 step 4).",
             focus=STATUS_FOCUS, w=W)
def ln07(ctx):
    ui.spinner(ctx.d, ctx.body, 32, "text/link")
    ctx.title("link.activating_title")
    ctx.text("link.activating_body")
    ui.progress(ctx.d, ctx.body, 0.4, w=ctx.inner_width)


@FLOW.screen("LN-08", "New device: linking", "done", summary="Linked and active.",
             focus="Open Pigeon Swarm", w=W)
def ln08(ctx):
    ui.icon(ctx.d, ctx.body, "check", 48)
    ctx.title("link.done_title")
    ctx.text("link.done_body")
    ctx.buttons([{"key": "link.done_cta", "kind": "primary"}])


@FLOW.screen("LN-09", "New device: linking", "failed", summary="Offline or interrupted: this device wipes anything it received; start again with a new code.",
             focus="Make a new code", claims=("SEC-41",), w=W)
def ln09(ctx):
    ctx.title("link.new.title")
    ctx.notice("warning", "link.fail.title", "link.fail.body_new")
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary", "left": True},
                 {"key": "link.new.new_code", "kind": "primary"}])


# ---- existing device ---------------------------------------------------------------------------------------------
@FLOW.both("LE-01", "LEM-01", "Existing device: scan", "camera on", summary="Settings, Devices, Link a device. States before the camera opens that the account leaves this device after confirming, and never to scan a code someone sent or showed remotely.",
           focus="Cancel", claims=("SEC-25", "SEC-38"), w=W)
def le01(ctx):
    ctx.title("link.scan.title")
    ctx.text("link.scan.body")
    ctx.notice("warning", "link.scan.warning_title", "link.scan.warning_body")
    viewfinder(ctx)
    ctx.buttons([{"key": "link.scan.paste_link", "kind": "ghost", "left": True},
                 {"key": "link.new.cancel", "kind": "secondary"}])


@FLOW.screen("LE-01b", "Existing device: paste", "text code", summary="Paste the text code instead of scanning (same payload, same checks).",
             focus="Text code field", claims=("SEC-25", "SEC-38", "SEC-39", "SEC-34"), w=W)
def le01b(ctx):
    ctx.title("link.paste.title")
    ctx.notice("warning", "link.scan.warning_title", "link.paste.warning")
    text_code_field(ctx, state="focus")
    ctx.buttons([{"key": "link.scan.qr_link", "kind": "ghost", "left": True},
                 {"key": "link.paste.cta", "kind": "primary", "state": "disabled"}])


@FLOW.screen("LE-01c", "Existing device: paste", "not a valid code", summary="The parser caps the raw size first, skips only space, tab, CR, LF and NBSP, accepts either case, refuses the look-alikes I, L and O instead of folding them, and checks the canonical form on the decoded fields (psw1 prefix, exact lengths). The message never echoes the input (N6).",
             focus="Text code field", claims=("SEC-39", "SEC-30"), w=W)
def le01c(ctx):
    ctx.title("link.paste.title")
    ctx.notice("warning", "link.scan.warning_title", "link.paste.warning")
    text_code_field(ctx, value="psw1 7KQ9 XD4", state="error-focus", error="link.paste.invalid")
    ctx.buttons([{"key": "link.scan.qr_link", "kind": "ghost", "left": True},
                 {"key": "link.paste.cta", "kind": "primary", "state": "disabled"}])


@FLOW.screen("LE-02", "Existing device: scan", "checking the device", summary="Downloads the bundle and compares its fingerprint with the one in the QR (spec 3.2 step 2). The check code shown on the next screen is computed from the identity key of this fetched bundle, never from the pasted text.",
             focus=STATUS_FOCUS, claims=("SEC-24",), w=W)
def le02(ctx):
    ui.spinner(ctx.d, ctx.body, 32, "text/link")
    ctx.title("link.check.title")
    ctx.text("link.check.body")


@FLOW.screen("LE-03", "Existing device: scan", "fingerprint does not match", summary="Hard stop before anything is sent. Also refuses when the AccountId in the code does not match the hash of the identity key of the fetched bundle. There is no continue-anyway action.",
             focus="Close", claims=("SEC-24",), w=W)
def le03(ctx):
    ctx.title("link.scan.title")
    ctx.notice("danger", "link.mismatch.title", "link.mismatch.body")
    ctx.buttons([{"key": "common.close", "kind": "primary"}])


@FLOW.screen("LE-04", "Existing device: scan", "code no longer works", summary="One message for an expired, used or withdrawn code: the existing device cannot tell them apart (see NOTES, M6).",
             focus="Try again", claims=("SEC-23", "SEC-42"), w=W)
def le04(ctx):
    ctx.title("link.scan.title")
    ctx.notice("warning", "link.nolonger.title", "link.nolonger.body")
    ctx.buttons([{"key": "common.close", "kind": "secondary", "left": True},
                 {"key": "common.try_again", "kind": "primary"}])


@FLOW.screen("LE-06", "Existing device: scan", "no camera", summary="Camera missing or not allowed: paste a text code instead.",
             focus="Paste a text code instead", claims=("SEC-39",), w=W)
def le06(ctx):
    ctx.title("link.scan.title")
    ctx.notice("warning", "link.nocamera.title", "link.nocamera.body")
    ctx.buttons([{"key": "common.close", "kind": "ghost", "left": True},
                 {"key": "common.try_again", "kind": "secondary"},
                 {"key": "link.scan.paste_link", "kind": "primary"}], stack=True)


def confirm_head(ctx, ticked=False):
    """Heading, the compare-the-code question (N1), then the password or presence part."""
    ctx.title("link.confirm.title")
    ctx.text("link.confirm.body")
    ctx.d.ctext(ctx.body, "link.check_code.question", "body-strong", "text/primary")
    check_code_card(ctx, ask=True)
    ctx.checkbox("link.check_code.confirm", "checked" if ticked else "unchecked", code=sample.CHECK_CODE)
    ctx.text("link.check_code.different", "small")


@FLOW.screen("LE-07", "Existing device: confirm to send", "password", summary="Shows the check code and asks \"Does your new device show this code?\" before Send (required on both paths, N1). Then the password; the field is cleared on send.",
             focus="Password field", claims=("SEC-38", "SEC-25", "SEC-34", "SEC-39"), w=W)
def le07(ctx):
    confirm_head(ctx)
    ctx.field("unlock.password_label", kind="password", state="focus", trailing=("common.show",),
              trailing_name=("a11y.show_password",))
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary", "left": True},
                 {"key": "link.confirm.send", "kind": "primary", "state": "disabled"}])


@FLOW.both("LE-07b", "LEM-02", "Existing device: confirm to send", "user presence", summary="Presence replaces the password only where the hardware key enforces it (N4); otherwise the password is asked. The code question comes first. The safe action (Cancel) has the focus (N2). The OS draws the prompt.",
           focus="Cancel", claims=("SEC-38", "SEC-25", "SEC-31", "SEC-39"), w=W)
def le07b(ctx):
    confirm_head(ctx, ticked=True)
    ctx.text("link.confirm.presence_help", "small", method=ctx.method)
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary", "left": True, "state": "focus"},
                 {"key": "link.confirm.presence_cta", "kind": "primary", "fmt": {"method": ctx.method}}])


@FLOW.screen("LE-07c", "Existing device: confirm to send", "password did not unlock", summary="Same inline notice as a failed unlock (CL-R c); nothing is sent. It never says \"did not match\".",
             focus="Password field (cleared; the error is announced first)", claims=("SEC-38", "SEC-15"), w=W)
def le07c(ctx):
    confirm_head(ctx, ticked=True)
    ctx.field("unlock.password_label", kind="password", state="error-focus", trailing=("common.show",),
              trailing_name=("a11y.show_password",), error=("unlock.wrong_error",))
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary", "left": True},
                 {"key": "link.confirm.send", "kind": "primary", "state": "disabled"}])


@FLOW.screen("LE-07d", "Existing device: confirm to send", "key store unavailable", summary="The same notices as UL-09 to UL-12 appear inline in the same place when the check cannot run (here: temporary key-store failure, UL-10). Nothing is sent.",
             focus="Password field", claims=("SEC-38", "SEC-16", "SEC-18"), w=W)
def le07d(ctx):
    confirm_head(ctx, ticked=True)
    ctx.notice("warning", "unlock.temp_title", "unlock.temp_body")
    ctx.field("unlock.password_label", kind="password", state="focus", trailing=("common.show",),
              trailing_name=("a11y.show_password",))
    ctx.buttons([{"key": "link.new.cancel", "kind": "secondary", "left": True},
                 {"key": "link.confirm.send", "kind": "primary", "state": "disabled"}])


@FLOW.screen("LE-08", "Existing device: sending", "in progress", summary="Provisioning goes as a normal libsignal message (spec 3.2 step 2). From here the new device holds the seed.",
             focus=STATUS_FOCUS, w=W)
def le08(ctx):
    ui.spinner(ctx.d, ctx.body, 32, "text/link")
    ctx.title("link.sending.title")
    ctx.text("link.sending.body")


@FLOW.both("LE-08b", "LEM-03", "Existing device: safety number", "compare", summary="Same numbers as the new device. The account was already sent; the new device is activated only when both confirm.",
           focus="Heading, then The numbers match", claims=("SEC-26", "SEC-32", "SEC-36"), w=W)
def le08b(ctx):
    ctx.title("link.safety.title")
    ctx.text("link.safety_existing.body")
    numbers(ctx)
    ctx.buttons([{"key": "link.safety.differ", "kind": "secondary", "left": True},
                 {"key": "link.safety.match", "kind": "primary"}])


@FLOW.screen("LE-08c", "Existing device: safety number", "numbers differ", summary="Says honestly that the account was already sent and the seed cannot be taken back; only a new account with a new seed protects the user, and it does not stop them using the old one.",
             focus="Close", claims=("SEC-24", "SEC-26", "SEC-41"), w=W)
def le08c(ctx):
    ctx.title("link.scan.title")
    ctx.notice("danger", "link.differ_existing.title", "link.differ_existing.body")
    seed_exposure_link(ctx)
    ctx.buttons([{"key": "common.close", "kind": "primary"}])


@FLOW.screen("LE-09", "Existing device: done", "linked", summary="The device list is signed as the next version (spec 3.2 step 4). Says removal does not lock out someone who unlocked a device.",
             focus="Close", claims=("SEC-27",), w=W)
def le09(ctx):
    ui.icon(ctx.d, ctx.body, "check", 48)
    ctx.title("link.done_existing.title")
    ctx.d.ctext(ctx.body, "link.done_existing.body", "body", "text/secondary", fmt={"device": "Laptop"})
    ctx.buttons([{"key": "common.close", "kind": "primary"}])


@FLOW.screen("LE-10", "Existing device: sending", "failed", summary="Network or device offline mid-way. If the account was already sent, the new device holds the seed but is not activated.",
             focus="Close", claims=("SEC-41",), w=W)
def le10(ctx):
    ctx.title("link.scan.title")
    ctx.notice("warning", "link.fail.title", "link.fail.body_existing")
    seed_exposure_link(ctx)
    ctx.buttons([{"key": "common.close", "kind": "primary"}])
