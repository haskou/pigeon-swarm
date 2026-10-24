# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: notice on the other devices when a device is linked (PS-228; spec 3.2, 6.2 "Devices").

Spec 3.2 step 4: the existing device that approves a link signs a `DeviceList`
v+1, which propagates to the account's other nodes. **Assumption, to confirm
with sdk-engineer (PS-228 hand-back):** every OTHER device of the account (not
the new one, not the one that approved the link) learns of the addition the
same way a contact's `DeviceList` change is already surfaced to the SDK
consumer (`crates/sdk/src/contacts.rs`, `VerifiedDeviceList`): a change
notification on the account's own, freshly-verified `DeviceList`. No such
"it's your own account's list that changed" event exists yet in `crates/sdk`
as of this card; it is assumed as the event source a sdk-engineer card to be
filed (no such card exists yet) will add or confirm.

Three screens, both platforms:
- DL-01 / DLM-01: an alert the moment the change is learned, shown over
  whatever screen is open (shown here over Settings, Devices, since no other
  screen is designed to put it over yet). Names the device and when, and
  offers the two honest choices: "This was me" or "Remove device". Default
  focus is the safe action (same rule as every destructive confirm in this
  design kit).
- DL-02 / DLM-02: Settings, Devices keeps a persistent notice above the new
  device's own card, so the notice is still there on a later visit even after
  the alert was dismissed. The new device's card already has the same Remove
  button every other device's card has (`flow_revoke_device.device_card`): the
  path to remove it is never more than the existing device list is.
- DL-03 / DLM-03: "Remove" (from the alert or the list) opens the exact
  confirm-removal dialog `flow_revoke_device` already designed and the user
  already approved (spec 3.2, "Revoking a device"): password or presence, the
  same honest warning that removal does not lock out someone who already
  unlocked the device. This card adds no new remove step.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "_build"))
sys.dont_write_bytecode = True

import flow_revoke_device as rd  # noqa: E402  (shared flow kit; read-only import, no edits)
import flowkit  # noqa: E402
import strings  # noqa: E402
import ui  # noqa: E402
from flowkit import Flow  # noqa: E402

# New copy keys only, layered on top of the shared table. strings.py (shared, outside
# this card's paths) is never written: `flowkit.COPY` is a plain module attribute, and
# reassigning it here only changes what this process's `Flow.build()` reads at run
# time, since `Doc(copy=COPY, ...)` resolves the name `COPY` from flowkit's own
# namespace when it runs, not when flowkit.py was defined.
COPY = dict(strings.COPY)
COPY.update({
    "linked.alert_title": "{device} was linked to your account",
    "linked.alert_body": "{device} can now send and receive messages as you. Linked {when}. If this wasn't you, remove it now.",
    "linked.list_body": "Linked {when}. If this wasn't you, remove it now.",
    "linked.dismiss": "This was me",
    "linked.badge_new": "New",
})
flowkit.COPY = COPY

FLOW = Flow(
    "device-linked-notice", "Notice on the other devices when a device is linked",
    "Every other device learns when a new device is linked to the account: an alert the moment it learns of it, "
    "a persistent notice in Settings, Devices, and the existing remove-device confirm one tap away. Reuses "
    "flow_revoke_device's device card, confirm dialog and copy, so removing the new device is the same single "
    "flow as removing any device.")

TABLET = ("Tablet", "password", "common.tier_password")
WHEN = "2 minutes ago"


def new_device_card(ctx, parent):
    """The newly linked device's own row: the same shape as `flow_revoke_device.device_card`,
    plus the "New" badge, so it reads as one more device in the same list, not a special case."""
    d = ctx.d
    name, badge_kind, badge_key = TABLET
    card = ui.static_card(d, parent, f"Device / {name}", pad=16, gap=12)
    top = d.frame(card, "Top", w="fill", layout="h" if not ctx.mobile else "v", gap=12,
                  cross="center" if not ctx.mobile else "min", main="spaceBetween")
    left = d.frame(top, "Name and badges", w="fill", layout="h", gap=8, cross="center", wrap=True)
    d.text(left, "device name", name, "body-strong", "text/primary", w="hug")
    ui.badge_chip(d, left, "neutral", d.cp("linked.badge_new"))
    ui.badge_chip(d, left, badge_kind, d.cp(badge_key))
    button = ui.button(d, top, d.cp("devices.remove"), "danger-ghost", "default",
                       "lg" if ctx.mobile else "md", "hug")
    d.add("node.set", {"id": button, "name": str(d.cp("a11y.remove_device", device=name)) + " [accessible name]"})
    d.text(card, "note", d.cp("devices.row_other", when=WHEN, date="24 Oct 2026"), "small", "text/secondary")
    return card


def devices_list(ctx, show_notice):
    col = rd.column(ctx)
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
    if show_notice:
        ui.notice(d, col, "warning", d.cp("linked.alert_title", device=TABLET[0]),
                 d.cp("linked.list_body", when=WHEN))
    new_device_card(ctx, col)
    rd.device_card(ctx, col, rd.THIS, this=True, note=d.cp("devices.row_this", date="12 Oct 2026"))
    rd.device_card(ctx, col, rd.PHONE, note=d.cp("devices.row_other", when="today", date="3 Oct 2026"))
    rd.device_card(ctx, col, rd.WEB, note=d.cp("devices.row_other", when="2 days ago", date="8 Oct 2026"))
    if ctx.mobile:
        ctx.buttons([{"key": "devices.link", "kind": "primary"}])


S = dict(kind="settings")


@FLOW.both("DL-01", "DLM-01", "Devices", "linked alert",
           summary="The moment another device learns its account has a new DeviceList entry, this alert shows "
                   "over whatever screen is open (shown here over Settings, Devices). Names the new device and "
                   "when; default focus is the safe action.",
           focus="This was me", claims=(), **S)
def dl01(ctx):
    devices_list(ctx, show_notice=False)
    ctx.dialog("linked.alert_title", "linked.alert_body",
               [{"key": "linked.dismiss", "kind": "secondary", "state": "focus"},
                {"key": "devices.remove", "kind": "danger"}],
               device=TABLET[0], when=WHEN, w=480 if not ctx.mobile else None)


@FLOW.both("DL-02", "DLM-02", "Devices", "list with linked notice",
           summary="After the alert (or on any later visit), Settings, Devices keeps a notice naming the device "
                   "and when it was linked, right above its own card, whose Remove button is the same one every "
                   "device's card already has.",
           focus="Remove (Tablet)", claims=(), **S)
def dl02(ctx):
    devices_list(ctx, show_notice=True)


@FLOW.both("DL-03", "DLM-03", "Devices", "remove, confirm with presence",
           summary="Remove (from the alert or the list) opens the same confirm dialog as flow_revoke_device "
                   "(spec 3.2, 'Revoking a device'): password or presence, no new step added by this card.",
           focus="Cancel", claims=(), **S)
def dl03(ctx):
    devices_list(ctx, show_notice=True)
    extra = rd.confirm_extra(ctx, "presence")
    ctx.dialog("revoke.title", "revoke.body",
               [{"key": "revoke.cancel", "kind": "secondary", "state": "focus"},
                {"key": "revoke.presence_cta", "kind": "danger", "fmt": {"method": ctx.method}}],
               extra=extra, device=TABLET[0], w=520 if not ctx.mobile else None)
