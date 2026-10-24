# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: revoke a device (spec 3.2, 6.2 "Devices", F07; user decision U3, 2026-10-23).

User settings, Devices: the list shows where each device keeps its key (the web
is "less secure"). Removing a device asks for the password or user presence,
then signs a DeviceList v+1 and propagates it with priority; contacts stop
accepting the device as they receive it. Removal does not lock out someone who
already unlocked that device: every device holds the seed.
"""

import sample
import ui
from flowkit import Flow

FLOW = Flow(
    "revoke-device", "Revoke a device",
    "Device list, confirm with password or user presence, in progress, done, failed, and the screen the removed device shows. "
    "The dialogs say plainly that removal does not lock out someone who already unlocked the device.")

STATUS_FOCUS = "Status text (focus moves there programmatically, not tabbable)"

# Visible link to the seed-exposure guidance screen (SE-01, card PS-230). The keys are declared here, with the same
# text as design/client/flows/seed-exposure/strings_seed_exposure.py, because this flow is built by the shared pipeline
# without that file; move them into strings.py when its owner next edits it.
from strings import COPY  # noqa: E402

COPY.update({
    "seedx.link": "What to do if your seed may be exposed",
    "a11y.seedx_link": "What to do if your recovery seed may be exposed (opens guidance)",
})


def seed_exposure_link(ctx, parent=None, width="hug"):
    """Ghost button that opens SE-01. Not a destructive or default action: it only shows guidance."""
    button = ui.button(ctx.d, parent or ctx.body, ctx.d.cp("seedx.link"), "ghost", "default",
                       "lg" if ctx.mobile else "md", width)
    ctx.d.add("node.set", {"id": button, "name": str(ctx.d.cp("a11y.seedx_link")) + " [opens SE-01]"})
    return button


THIS = ("Laptop", "hardware", "common.tier_hardware")
PHONE = ("Phone", "system", "common.tier_system")
WEB = ("Browser on a shared PC", "less-secure", "common.tier_browser")


def column(ctx):
    return ctx.d.frame(ctx.body, "Column", w="fill" if ctx.mobile else 720, layout="v", gap=16)


def device_card(ctx, parent, device, this=False, note=None, busy=False):
    d = ctx.d
    name, badge_kind, badge_key = device
    card = ui.static_card(d, parent, f"Device / {name}", pad=16, gap=12)
    top = d.frame(card, "Top", w="fill", layout="h" if not ctx.mobile else "v", gap=12,
                  cross="center" if not ctx.mobile else "min", main="spaceBetween")
    left = d.frame(top, "Name and badges", w="fill", layout="h", gap=8, cross="center", wrap=True)
    d.text(left, "device name", name, "body-strong", "text/primary", w="hug")
    ui.badge_chip(d, left, badge_kind, d.cp(badge_key))
    if this:
        ui.badge_chip(d, left, "neutral", d.cp("common.this_device"))
    if not this:
        label = d.cp("devices.removing" if busy else "devices.remove")
        button = ui.button(d, top, label, "danger-ghost", "loading" if busy else "default",
                           "lg" if ctx.mobile else "md", "hug")
        d.add("node.set", {"id": button, "name": str(d.cp("a11y.remove_device", device=name)) + " [accessible name]"})
    d.text(card, "note", note, "small", "text/secondary")
    if this:
        d.ctext(card, "devices.remove_this_help", "small", "text/muted")
    return card


def list_screen(ctx, devices, top_notice=None, busy=None):
    col = column(ctx)
    d = ctx.d
    if ctx.mobile:
        d.ctext(col, "devices.title", "title-mobile", "text/primary")
        d.ctext(col, "devices.body", "body", "text/secondary")
    else:
        head = d.frame(col, "Heading", w="fill", layout="h", gap=16, cross="center", main="spaceBetween")
        titles = d.frame(head, "Titles", w="fill", layout="v", gap=8)
        d.ctext(titles, "devices.title", "title", "text/primary")
        d.ctext(titles, "devices.body", "body", "text/secondary")
        ui.button(d, head, d.cp("devices.link"), "primary", "default", "md", "hug")
    if top_notice:
        top_notice(col)
    for device, this, note in devices:
        device_card(ctx, col, device, this, note, busy=(busy == device[0]))
    if ctx.mobile:
        ctx.buttons([{"key": "devices.link", "kind": "primary"}])


def three(d):
    return [(THIS, True, d.cp("devices.row_this", date="12 Oct 2026")),
            (PHONE, False, d.cp("devices.row_other", when="today", date="3 Oct 2026")),
            (WEB, False, d.cp("devices.row_other", when="2 days ago", date="8 Oct 2026"))]


S = dict(kind="settings")


@FLOW.both("RD-01", "RDM-01", "Devices", "list", summary="Settings, Devices. Each device shows where its key lives; this device cannot be removed from itself.",
           focus="Link a device", claims=("SEC-13", "SEC-28"), **S)
def rd01(ctx):
    list_screen(ctx, three(ctx.d))


def confirm_extra(ctx, variant):
    """Inside the dialog: what removal does not do, the warning, then password or presence."""
    d = ctx.d

    def extra(node):
        d.ctext(node, "revoke.note", "small", "text/secondary")
        ui.notice(d, node, "warning", d.cp("revoke.warning_title"), d.cp("revoke.warning_body"))
        seed_exposure_link(ctx, node, "fill")
        if variant == "temp":
            ui.notice(d, node, "warning", d.cp("unlock.temp_title"), d.cp("unlock.temp_body"))
        if variant == "presence":
            d.ctext(node, "revoke.presence_help", "small", "text/secondary", fmt={"method": ctx.method})
        else:
            ui.field(d, node, d.cp("unlock.password_label"), kind="password", w="fill",
                     size="lg" if ctx.mobile else "md", state="error-focus" if variant == "wrong" else "focus",
                     trailing=d.cp("common.show"), trailing_name=d.cp("a11y.show_password"),
                     error=d.cp("unlock.wrong_error") if variant == "wrong" else None)
    return extra


def confirm_dialog(ctx, variant):
    list_screen(ctx, three(ctx.d))
    if variant == "presence":
        action = {"key": "revoke.presence_cta", "kind": "danger", "fmt": {"method": ctx.method}}
    else:
        action = {"key": "revoke.cta", "kind": "danger", "state": "disabled"}
    ctx.dialog("revoke.title", "revoke.body",
               [{"key": "revoke.cancel", "kind": "secondary", "state": "focus"}, action],
               extra=confirm_extra(ctx, variant), w=520 if not ctx.mobile else None, device="Phone")


@FLOW.screen("RD-02", "Devices", "remove, confirm with password", summary="Destructive confirm: Cancel has the focus; Esc closes without removing. States the consequences honestly, including that removal does not lock out someone who already unlocked the device. Needs the password.",
             focus="Cancel", claims=("SEC-27", "SEC-31", "SEC-38", "SEC-34"), **S)
def rd02(ctx):
    confirm_dialog(ctx, "password")


@FLOW.both("RD-02b", "RDM-02", "Devices", "remove, confirm with presence", summary="Presence replaces the password only where the hardware key enforces it (N4); otherwise the password is asked. The OS draws the prompt. Cancel has the focus.",
           focus="Cancel", claims=("SEC-27", "SEC-31", "SEC-38"), **S)
def rd02b(ctx):
    confirm_dialog(ctx, "presence")


@FLOW.screen("RD-02c", "Devices", "remove, password did not unlock", summary="Same inline message as a failed unlock (CL-R c): nothing was removed. Never says \"did not match\".",
             focus="Password field (cleared; the error is announced first)", claims=("SEC-27", "SEC-38", "SEC-15"), **S)
def rd02c(ctx):
    confirm_dialog(ctx, "wrong")


@FLOW.screen("RD-02d", "Devices", "remove, key store unavailable", summary="The same notices as UL-09 to UL-12 appear inline in the same place when the check cannot run (here: temporary key-store failure, UL-10). Nothing was removed.",
             focus="Cancel", claims=("SEC-27", "SEC-38", "SEC-16", "SEC-18"), **S)
def rd02d(ctx):
    confirm_dialog(ctx, "temp")


@FLOW.screen("RD-03", "Devices", "removing", summary="A new DeviceList is being signed and sent with priority (spec 3.2, 4.7). The device stays listed until it succeeds.",
             focus=STATUS_FOCUS, claims=("SEC-33",), **S)
def rd03(ctx):
    def note(col):
        ui.notice(ctx.d, col, "info", ctx.d.cp("revoke.progress_title", device="Phone"), ctx.d.cp("revoke.progress_body"))
    list_screen(ctx, three(ctx.d), top_notice=note, busy="Phone")


@FLOW.screen("RD-04", "Devices", "removed", summary="Success only after the new list was published. Says honestly that contacts update later and that removal does not lock out someone who already unlocked the device.",
             focus="Heading (status is announced)", claims=("SEC-27", "SEC-33"), **S)
def rd04(ctx):
    def note(col):
        ui.notice(ctx.d, col, "success", ctx.d.cp("revoke.done_title", device="Phone"), ctx.d.cp("revoke.done_body"))
        ctx.d.ctext(col, "revoke.done_note", "small", "text/secondary")
        seed_exposure_link(ctx, col)
    devices = three(ctx.d)
    list_screen(ctx, [devices[0], devices[2]], top_notice=note)


@FLOW.screen("RD-05", "Devices", "could not remove", summary="No peer reachable: nothing was changed, and the device stays in the list (no false success).",
             focus="Remove on that device", claims=("SEC-33",), **S)
def rd05(ctx):
    def note(col):
        ui.notice(ctx.d, col, "warning", ctx.d.cp("revoke.fail_title"), ctx.d.cp("revoke.fail_body"))
    list_screen(ctx, three(ctx.d), top_notice=note)


@FLOW.screen("RD-06", "Removed device", "this device was removed", summary="Shown on the removed device when it learns of the new DeviceList. Says only what is guaranteed.",
             focus="Link this device again", claims=("SEC-29",), w=560)
def rd06(ctx):
    ctx.title("revoke.removed_title")
    ctx.text("revoke.removed_body")
    ctx.buttons([{"key": "common.restore_from_seed", "kind": "secondary", "left": True},
                 {"key": "revoke.removed_link", "kind": "primary"}])
