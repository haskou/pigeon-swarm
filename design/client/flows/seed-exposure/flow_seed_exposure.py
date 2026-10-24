# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Screen: guidance when the recovery seed may be exposed (card PS-230; user decision 2026-10-24,
spec 1, "Seed exposure: a guidance screen, not a migration").

There is no account move in v1: every step signed by the old account is no stronger than the stolen
seed (the thief can send the same notice and revive a retired account). So this is one screen that
says what is true and hands off to the ordinary create-a-new-account sequence, from CA-03 ("Choose a
node") onward. It never hands off to Welcome (CA-01), to "I already have an account" (CA-02), to
restore or to link: a single wrong click there would reuse the exposed seed.

Reached from LE-08c and LE-10 (link-device flow) and RD-02 and RD-04 (revoke-device flow), each of
which carries a visible link; also from CP-02, CP-03, CP-05 (change-password) and the security and
recovery settings page, which already point at "a new account" and are outside this card's paths.

Over-claim rule: nothing here says or implies the user is now safe or that the old account is
stopped. The person with the seed keeps the old account and its history.
"""

import ui
from flowkit import Flow

FLOW = Flow(
    "seed-exposure", "If your recovery seed may be exposed",
    "One guidance screen (PS-230), reached from LE-08c, LE-10, RD-02 and RD-04. The only defence is a new account "
    "with a new seed; the primary action opens the create-account sequence at CA-03, never Welcome, restore or link. "
    "It lists what is lost, tells the user to verify each contact in person, and lists owned nodes and administered "
    "networks with the reclaim step of PS-525. It claims no protection it does not give.")

W = 640


def info_card(ctx, parent, title_key, body_key):
    d = ctx.d
    card = ui.static_card(d, parent, "Lost / " + str(d.cp(title_key)), pad=16, gap=12)
    d.ctext(card, title_key, "body-strong", "text/primary")
    d.ctext(card, body_key, "small", "text/secondary")
    return card


def owned_card(ctx, parent, prefix):
    """A read-only entry: the reclaim step is explained, not a button (the mechanism is PS-525, no flow yet)."""
    d = ctx.d
    card = ui.static_card(d, parent, "Owned / " + str(d.cp(prefix + "_name")), pad=16, gap=12)
    d.ctext(card, prefix + "_name", "body-strong", "text/primary")
    d.ctext(card, prefix + "_role", "caption", "text/muted")
    d.ctext(card, prefix + "_action", "small-strong", "text/primary")
    d.ctext(card, prefix + "_detail", "small", "text/secondary")
    return card


@FLOW.both("SE-01", "SEM-01", "If your seed may be exposed", "guidance", w=W,
           summary="Reached from LE-08c, LE-10, RD-02 and RD-04. Says plainly that the only defence is a new account with "
                   "a new seed (a password change protects only this device). Primary action opens the create-account "
                   "sequence at CA-03 (Choose a node), never Welcome, restore or link. Lists what is lost, tells the "
                   "user to verify each contact in person by safety number, and lists owned nodes and administered "
                   "networks with the reclaim step of PS-525 (each entry shown only when the account owns or administers one; two network "
                   "variants: three or more administrators, and one or two, where the others cannot reach a majority). "
                   "States that the old account is not stopped. No notify-contacts, leave-communities or retire step.",
           focus="Heading, then Create a new account", claims=("SEC-41",))
def se01(ctx):
    d = ctx.d
    ctx.title("se.title")
    ctx.notice("danger", "se.lead_title", "se.lead_body")
    ctx.notice("warning", "se.limit_title", "se.limit_body")

    new = ctx.frame("Start a new account", gap=12)
    head = d.frame(new, "Heading row", w="fill", layout="h", gap=12, cross="center", wrap=True)
    d.ctext(head, "se.new_heading", "heading", "text/primary", w="hug")
    ui.badge_chip(d, head, "neutral", d.cp("se.new_badge"))
    d.ctext(new, "se.new_body", "body", "text/secondary")

    lost = ctx.frame("What you lose", gap=12)
    d.ctext(lost, "se.lost_heading", "heading", "text/primary")
    info_card(ctx, lost, "se.lost_contacts_title", "se.lost_contacts_body")
    info_card(ctx, lost, "se.lost_history_title", "se.lost_history_body")
    info_card(ctx, lost, "se.lost_communities_title", "se.lost_communities_body")

    verify = ctx.frame("Check each contact yourself", gap=12)
    d.ctext(verify, "se.verify_heading", "heading", "text/primary")
    d.ctext(verify, "se.verify_body", "body", "text/secondary")

    owned = ctx.frame("Nodes and networks you run", gap=12)
    d.ctext(owned, "se.owned_heading", "heading", "text/primary")
    d.ctext(owned, "se.owned_body", "body", "text/secondary")
    owned_card(ctx, owned, "se.owned_node")
    owned_card(ctx, owned, "se.owned_network")
    owned_card(ctx, owned, "se.owned_few")

    ctx.buttons([{"key": "se.close", "kind": "ghost", "left": True},
                 {"key": "se.cta", "kind": "primary"}])
