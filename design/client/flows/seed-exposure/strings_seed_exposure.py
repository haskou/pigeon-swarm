# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Copy for the seed-exposure guidance screen (card PS-230), kept separate from
`design/client/_build/strings.py` because that file is outside this card's paths.

These keys are merged into the shared copy table at build time only (`build.py` calls
`strings.COPY.update(SEED_EXPOSURE_COPY)` before drawing), never written into the shared file.
Once the design is approved, moving the `se.*` keys into `design/client/_build/strings.py` is a
follow-up for whichever card owns that file.

The link keys (`seedx.link`, `a11y.seedx_link`) are also declared, with identical text, at the top
of `flow_link_device.py` and `flow_revoke_device.py`, because those flows are built by the shared
pipeline, which never loads this file.

English only for now (user decision 2026-10-23, spec 6.1). Sentence case, plain words, named
placeholders. Over-claim rule (spec 1, "Seed exposure"): no string says or implies that the user is
now safe or that the old account is stopped.
"""

SEED_EXPOSURE_COPY = {
    "seedx.link": "What to do if your seed may be exposed",
    "a11y.seedx_link": "What to do if your recovery seed may be exposed (opens guidance)",

    "se.title": "If your recovery seed may be exposed",
    "se.lead_title": "Only a new account with a new seed protects you",
    "se.lead_body": "Anyone who has your recovery seed can use your account as you. Changing your password does not help: it protects only this device. Removing a device does not stop them either. Still remove any device you lost or do not know: that keeps it out if nobody has unlocked it yet.",
    "se.limit_title": "Your old account is not stopped",
    "se.limit_body": "Whoever has the seed keeps your old account and its history, and can still message your contacts as you. A new account does not change that. It gives you an identity they do not hold.",

    "se.new_heading": "Start a new account",
    "se.new_body": "Create a new account with a new recovery seed. Never restore or link your old account for this: that would use the exposed seed again. Setup starts at choosing a node.",
    "se.new_badge": "NEW recovery seed",

    "se.lost_heading": "What you lose",
    "se.lost_contacts_title": "Your contacts",
    "se.lost_contacts_body": "Each contact has to accept your new account and verify it again. To them it shows as unverified until they do.",
    "se.lost_history_title": "Your history",
    "se.lost_history_body": "No messages carry over. Your new account starts empty.",
    "se.lost_communities_title": "Your communities",
    "se.lost_communities_body": "You join each one again from scratch, with a new invite.",

    "se.verify_heading": "Check each contact yourself",
    "se.verify_body": "Meet each contact in person, or phone them on a number you already know. Give them your new account number, then compare the safety number on both screens. Tell them not to trust your old account any more: a message from it proves nothing, because anyone with the old seed can send it as you.",

    "se.owned_heading": "Nodes and networks you run",
    "se.owned_body": "A new account does not take these over by itself. Until you reclaim them, whoever has the seed can still use the old account in these roles.",
    "se.owned_node_name": "Home node",
    "se.owned_node_role": "A node you own",
    "se.owned_node_action": "Reclaim from the node's host",
    "se.owned_node_detail": "The host of the node gives your new account a single-use code, as on first start.",
    "se.owned_network_name": "Design guild",
    "se.owned_network_role": "A private network you administer",
    "se.owned_network_action": "Ask the other administrators to replace your old account",
    "se.owned_network_detail": "The other administrators can replace your old account: it needs more than half of all administrators, and your new account must first own a node in the network.",
    "se.owned_few_name": "Reading room",
    "se.owned_few_role": "A private network with one or two administrators, including you",
    "se.owned_few_action": "The other administrators cannot replace your old account",
    "se.owned_few_detail": "Without your old account they cannot reach more than half of the administrators. How you take this network back is part of the reclaim design and is not settled yet: do not count on it.",

    "se.close": "Close",
    "se.cta": "Create a new account",
    "a11y.se_cta": "Create a new account (opens account setup at choosing a node, with a new recovery seed)",
}
