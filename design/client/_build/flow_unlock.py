# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: unlock, and the restore-from-seed screens it must always reach
(spec 3.3, F04, F08; ADR 0002 2.4, 2.5; ADR 0008 2.3 rule 1, 2.8 rule 2).
"""

import sample
import ui
from flowkit import Flow, t2_banner, t1_notice

FLOW = Flow(
    "unlock", "Unlock and restore from seed",
    "Unlock with password and hardware factor (tiers T0, T1, T2). The no-password mode exists only where user presence "
    "(Touch ID, Windows Hello, a TPM policy) is available and then asks for it; it is never offered on mobile or the web. "
    "A temporary key-store failure (retry) is shown apart from key loss (restore from seed); an adapter fault and an "
    "allocation failure have their own messages; restore from seed is reachable from every failure. "
    "The password field is cleared when it is sent (ADR 0002 R3), so every Retry asks for the password again. "
    "Restore order (Q16): seed, node (CA-03 to CA-06), account number and lookup, protect (CA-07 to CA-10), recovery.")

W = 480
DOTS = "correct horse battery"
STATUS_FOCUS = "Status text (focus moves there programmatically, not tabbable)"


def brand(ctx):
    ui.brand_row(ctx.d, ctx.body, ctx.d.cp("common.app_name"))


def tier(ctx, kind, key):
    ui.badge_chip(ctx.d, ctx.body, kind, ctx.d.cp(key))


def unlock_field(ctx, value=None, state="default", error=None):
    ctx.field("unlock.password_label", kind="password", value=value, state=state,
              trailing=("common.show",), trailing_name=("a11y.show_password",),
              error=(error,) if error else None)


def restore_left():
    return {"key": "unlock.restore_link", "kind": "ghost", "left": True}


# ---- normal unlock -------------------------------------------------------------------------------------
@FLOW.both("UL-01", "ULM-01", "Unlock", "hardware and password (T0)", summary="Normal unlock. The restore link is always visible.",
           focus="Password field", claims=("SEC-11", "SEC-13", "SEC-17", "SEC-34"), mobile_options=dict(back=False), w=W)
def ul01(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    tier(ctx, "hardware", "common.tier_hardware")
    ctx.text("unlock.body")
    unlock_field(ctx, state="focus")
    ctx.buttons([restore_left(), {"key": "unlock.cta", "kind": "primary", "state": "disabled"}])


@FLOW.screen("UL-02", "Unlock", "password typed", summary="Typed password is masked; Show is an explicit control.",
             focus="Unlock", claims=("SEC-11", "SEC-34"), w=W)
def ul02(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    tier(ctx, "hardware", "common.tier_hardware")
    ctx.text("unlock.body")
    unlock_field(ctx, value=DOTS, state="focus")
    ctx.buttons([restore_left(), {"key": "unlock.cta", "kind": "primary"}])


@FLOW.screen("UL-03", "Unlock", "system login (T1)", summary="T1 notice stays visible on every unlock (ADR 0008 Q1, placement proposed).",
             focus="Password field", claims=("SEC-13", "SEC-14", "SEC-17"), w=W)
def ul03(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    tier(ctx, "system", "common.tier_system")
    t1_notice(ctx)
    unlock_field(ctx, state="focus")
    ctx.buttons([restore_left(), {"key": "unlock.cta", "kind": "primary", "state": "disabled"}])


@FLOW.screen("UL-04", "Unlock", "password only (T2)", summary="T2 persistent banner under the title bar; not dismissible.",
             focus="Password field", claims=("SEC-13", "SEC-14", "SEC-17"), w=W, banner=t2_banner)
def ul04(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    tier(ctx, "password", "common.tier_password")
    unlock_field(ctx, state="focus")
    ctx.buttons([restore_left(), {"key": "unlock.cta", "kind": "primary", "state": "disabled"}])


@FLOW.screen("UL-05", "Unlock", "no password, waiting for presence", summary="No-password mode (desktop with user presence only): the OS asks for Touch ID or Windows Hello; there is no field.",
             focus=STATUS_FOCUS, claims=("SEC-12", "SEC-13"), w=W)
def ul05(ctx):
    brand(ctx)
    ui.spinner(ctx.d, ctx.body, 32, "text/link")
    ctx.title("unlock.nopw_title")
    tier(ctx, "hardware-nopw", "common.tier_hardware_nopw")
    ctx.text("unlock.nopw_body", method=ctx.method)


@FLOW.screen("UL-05b", "Unlock", "presence did not go through", summary="The prompt was cancelled or failed: try again, and restore from seed stays reachable.",
             focus="Try again", claims=("SEC-12", "SEC-17"), w=W)
def ul05b(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    ctx.notice("warning", "unlock.presence_failed_title", "unlock.presence_failed_body", method=ctx.method)
    ctx.buttons([restore_left(), {"key": "common.try_again", "kind": "primary"}])


@FLOW.screen("UL-06", "Unlock", "unlocking", summary="Argon2id takes about a second; the button shows progress and the field is locked.",
             focus="Stays on the button, announced as busy", claims=("SEC-11",), w=W)
def ul06(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    tier(ctx, "hardware", "common.tier_hardware")
    unlock_field(ctx, value=DOTS, state="disabled")
    ctx.text("unlock.busy_body", "small")
    ctx.buttons([restore_left(), {"key": "unlock.busy_title", "kind": "primary", "state": "loading"}])


@FLOW.screen("UL-07", "Unlock", "improving protection", summary="The unlock that raises the Argon2 memory cost (ADR 0002 2.5). Safe to interrupt.",
             focus=STATUS_FOCUS, claims=("SEC-21",), w=W)
def ul07(ctx):
    brand(ctx)
    ui.spinner(ctx.d, ctx.body, 32, "text/link")
    ctx.title("unlock.upgrade_title")
    ctx.text("unlock.upgrade_body")


# ---- failures ---------------------------------------------------------------------------------------------
@FLOW.both("UL-08", "ULM-02", "Unlock", "password did not unlock", summary="Neutral message: a wrong password and a wrong factor look the same, so it says neither. The field is empty again.",
           focus="Password field (cleared; the error is announced first)", claims=("SEC-11", "SEC-15", "SEC-17", "SEC-30"), mobile_options=dict(back=False), w=W)
def ul08(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    tier(ctx, "hardware", "common.tier_hardware")
    ctx.field("unlock.password_label", kind="password", value=None, state="error-focus", trailing=("common.show",),
              trailing_name=("a11y.show_password",), error=("unlock.wrong_error",))
    ctx.text("unlock.restore_hint", "small")
    ctx.buttons([restore_left(), {"key": "unlock.cta", "kind": "primary", "state": "disabled"}])


@FLOW.screen("UL-09", "Unlock", "not enough free memory", summary="Advisory and retryable (ADR 0002 2.4). The password field is cleared, so Retry asks for it again. Try anyway covers one attempt. Long labels stack.",
             focus="Password field", claims=("SEC-17", "SEC-20", "SEC-11"), w=W)
def ul09(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    ctx.notice("warning", "unlock.memory_title", "unlock.memory_body", needed="512 MB", available="300 MB")
    unlock_field(ctx, state="focus")
    ctx.text("unlock.retry_note", "small")
    ctx.text("unlock.memory_anyway_help", "small")
    ctx.buttons([restore_left(), {"key": "unlock.memory_anyway", "kind": "secondary"},
                 {"key": "unlock.memory_retry", "kind": "primary"}], stack=True)


@FLOW.screen("UL-09b", "Unlock", "memory could not be allocated", summary="The allocation itself failed (`AllocFailed`, retryable, ADR 0002 2.4). Nothing was changed; Retry asks for the password again.",
             focus="Password field", claims=("SEC-17", "SEC-19", "SEC-11"), w=W)
def ul09b(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    ctx.notice("warning", "unlock.alloc_title", "unlock.alloc_body")
    unlock_field(ctx, state="focus")
    ctx.buttons([restore_left(), {"key": "unlock.memory_retry", "kind": "primary"}])


@FLOW.both("UL-10", "ULM-03", "Unlock", "key store unavailable (temporary)", summary="Temporary failure: Retry is primary and says nothing was changed; restore stays reachable.",
           focus="Password field", claims=("SEC-16", "SEC-17", "SEC-19", "SEC-11"), mobile_options=dict(back=False), w=W)
def ul10(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    ctx.notice("warning", "unlock.temp_title", "unlock.temp_body")
    unlock_field(ctx, state="focus")
    ctx.text("unlock.temp_hint", "small")
    ctx.buttons([restore_left(), {"key": "common.retry", "kind": "primary"}])


@FLOW.both("UL-11", "ULM-04", "Unlock", "device key lost", summary="Key loss: restore from seed is the primary action, linking from another device is the alternative; nothing is deleted.",
           focus="Restore from seed", claims=("SEC-16", "SEC-17", "SEC-19"), mobile_options=dict(back=False), w=W)
def ul11(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    ctx.notice("danger", "unlock.loss_title", "unlock.loss_body")
    ctx.text("unlock.loss_safe")
    ctx.buttons([{"key": "unlock.close", "kind": "ghost", "left": True},
                 {"key": "unlock.loss_link", "kind": "secondary"},
                 {"key": "unlock.loss_cta", "kind": "primary"}], stack=True)


@FLOW.both("UL-12", "ULM-05", "Unlock", "unexpected key store result (adapter fault)", summary="Adapter fault (ADR 0008 2.8 rule 2): its own message; never says to unlock the key store.",
           focus="Password field", claims=("SEC-17", "SEC-18", "SEC-19", "SEC-11"), mobile_options=dict(back=False), w=W)
def ul12(ctx):
    brand(ctx)
    ctx.title("unlock.title")
    ctx.notice("danger", "unlock.fault_title", "unlock.fault_body")
    unlock_field(ctx, state="focus")
    ctx.text("unlock.fault_hint", "small")
    ctx.buttons([restore_left(), {"key": "common.try_again", "kind": "primary"}])


# ---- restore from seed ---------------------------------------------------------------------------------------
def restore_head(ctx):
    ctx.title("restore.title")
    ctx.text("restore.body")


def seed_text():
    return " ".join(sample.SEED_GROUPS)


def masked_groups(count):
    """A masked seed as typed with spaces between groups of four, so a long value wraps inside the field
    (an unbroken run of dots would spill out of it). `count` characters in all."""
    groups = ["•" * 4] * (count // 4) + (["•" * (count % 4)] if count % 4 else [])
    return " ".join(groups)


def seed_field(ctx, **kw):
    ctx.field("restore.field_label", kind="area", trailing_name=("a11y.show_seed",), **kw)


@FLOW.both("UL-13", "ULM-06", "Restore from seed", "empty", summary="Seed field is masked by default; Show is explicit. Paste is allowed (ADR 0001 2.2). No spellcheck, autocorrect or autofill.",
           focus="Recovery seed field", claims=("SEC-08", "SEC-19", "SEC-34"), w=W)
def ul13(ctx):
    restore_head(ctx)
    seed_field(ctx, placeholder=("restore.field_placeholder",), state="focus", trailing=("common.show",))
    ctx.text("restore.new_profile", "small")
    ctx.buttons([{"key": "common.back", "kind": "ghost", "left": True},
                 {"key": "restore.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("UL-14", "Restore from seed", "shown by the user", summary="After Show: groups in the mono face; the control says Hide and looks pressed. The input attributes of SEC-34 still apply.",
             focus="Recovery seed field", claims=("SEC-08", "SEC-32", "SEC-34", "SEC-35"), w=W)
def ul14(ctx):
    restore_head(ctx)
    seed_field(ctx, value=seed_text(), state="focus", reveal=True, trailing=("common.hide",))
    ctx.text("restore.new_profile", "small")
    ctx.buttons([{"key": "common.back", "kind": "ghost", "left": True},
                 {"key": "restore.continue", "kind": "primary"}])


@FLOW.screen("UL-15", "Restore from seed", "too short", summary="No count: the crypto error (`TooShort`) carries none and the client does not re-implement the normalizer.",
             focus="Recovery seed field", claims=("SEC-08", "SEC-09"), w=W)
def ul15(ctx):
    restore_head(ctx)
    seed_field(ctx, value=masked_groups(61), state="error-focus", mask=True, trailing=("common.show",),
               error=("restore.short_error",))
    ctx.buttons([{"key": "common.back", "kind": "ghost", "left": True},
                 {"key": "restore.continue", "kind": "primary", "state": "disabled"}])


@FLOW.screen("UL-16", "Restore from seed", "invalid character", summary="Points at a position, never shows the character (error carries only an index).",
             focus="Recovery seed field", claims=("SEC-08", "SEC-09"), w=W)
def ul16(ctx):
    restore_head(ctx)
    seed_field(ctx, value=masked_groups(64), state="error-focus", mask=True, trailing=("common.show",),
               error=("restore.char_error", {"index": 12}))
    ctx.buttons([{"key": "common.back", "kind": "ghost", "left": True},
                 {"key": "restore.continue", "kind": "primary", "state": "disabled"}])


def number_card(ctx, found=None):
    card = ui.static_card(ctx.d, ctx.body, pad=16, gap=12)
    ctx.d.ctext(card, "restore.confirm_label", "small", "text/secondary")
    row = ctx.d.frame(card, "Account number", w="fill", layout="h", gap=12)
    for group in sample.ACCOUNT_NUMBER:
        ctx.d.text(row, "group", group, "seed", "text/primary", w="hug")
    if found:
        ctx.d.ctext(card, "restore.found", "small-strong", "success/text", fmt={"name": "alice"})


@FLOW.screen("UL-17", "Restore from seed", "is this your account, found", summary="Typo check: the account number derived locally from the typed seed, and the result of the lookup. Found means an IdentityDoc whose signature verifies under the identity key derived from the typed seed (N3). The lookup has three outcomes: found (this screen), not found (UL-17c), unreachable (UL-19).",
             focus="Yes, this is my account", claims=("SEC-10", "SEC-40"), w=W)
def ul17(ctx):
    ctx.title("restore.confirm_title")
    ctx.text("restore.confirm_body")
    number_card(ctx, found=True)
    ctx.buttons([{"key": "restore.confirm_no", "kind": "secondary", "left": True},
                 {"key": "restore.confirm_yes", "kind": "primary"}])


@FLOW.screen("UL-17b", "Restore from seed", "looking for the account", summary="The lookup is running (outcomes: UL-17, UL-17c, UL-19).",
             focus=STATUS_FOCUS, claims=("SEC-40",), w=W)
def ul17b(ctx):
    ui.spinner(ctx.d, ctx.body, 32, "text/link")
    ctx.title("restore.lookup_title")
    ctx.text("restore.lookup_body")
    number_card(ctx)


@FLOW.screen("UL-17c", "Restore from seed", "no account found", summary="Nothing found for this seed: most likely a typo. The primary action goes back to the seed; Continue anyway is allowed and leads to UL-17d.",
             focus="Check the seed", claims=("SEC-10", "SEC-40"), w=W)
def ul17c(ctx):
    ctx.title("restore.confirm_title")
    ctx.notice("warning", "restore.notfound_title", "restore.notfound_body")
    number_card(ctx)
    ctx.buttons([{"key": "restore.notfound_continue", "kind": "secondary", "left": True},
                 {"key": "restore.notfound_check", "kind": "primary"}])


@FLOW.screen("UL-17d", "Restore from seed", "continue anyway, confirm", summary="On not found, Continue anyway creates an empty profile only after this confirmation names it as empty. It never comes with remove-old-data. Keep the safe choice focused.",
             focus="Check the seed", claims=("SEC-31", "SEC-40"), w=W)
def ul17d(ctx):
    ctx.title("restore.confirm_title")
    ctx.notice("warning", "restore.notfound_title", "restore.notfound_body")
    number_card(ctx)
    ctx.buttons([{"key": "restore.notfound_continue", "kind": "secondary", "left": True},
                 {"key": "restore.notfound_check", "kind": "primary"}])
    ctx.dialog("restore.empty_title", "restore.empty_body",
               [{"key": "restore.notfound_check", "kind": "secondary", "state": "focus"},
                {"key": "restore.empty_cta", "kind": "primary"}], w=480)


@FLOW.screen("UL-18", "Restore from seed", "recovering", summary="Account and history come back from the network (spec 3.5, 4.4).",
             focus=STATUS_FOCUS, claims=("SEC-19",), w=W)
def ul18(ctx):
    ui.spinner(ctx.d, ctx.body, 32, "text/link")
    ctx.title("restore.progress_title")
    ctx.text("restore.progress_body")
    ui.progress(ctx.d, ctx.body, 0.35, w=ctx.inner_width)


@FLOW.screen("UL-19", "Restore from seed", "no peer connected", summary="Actionable network error (spec 6.4). Reached when the lookup (UL-17b) or the recovery (UL-18) cannot reach a peer; Retry goes back to where it came from.",
             focus="Retry", w=W)
def ul19(ctx):
    ctx.title("restore.title")
    ctx.notice("warning", "restore.nopeer_title", "restore.nopeer_body")
    ctx.buttons([{"key": "common.retry", "kind": "primary"}])


@FLOW.screen("UL-20", "Restore from seed", "done, account found", summary="Says restored only when the account was found. The old profile is still there; removing it is a separate, explicit action.",
             focus="Open Pigeon Swarm", claims=("SEC-19", "SEC-40"), w=W)
def ul20(ctx):
    ui.icon(ctx.d, ctx.body, "check", 48)
    ctx.title("restore.done_title")
    ctx.text("restore.done_body")
    ctx.buttons([{"key": "restore.remove_old", "kind": "ghost", "left": True},
                 {"key": "restore.done_cta", "kind": "primary"}], stack=True)


@FLOW.screen("UL-20b", "Restore from seed", "done, no account found", summary="The recovery found nothing: no success wording and no remove action; the old profile was not touched.",
             focus="Back to the seed", claims=("SEC-19", "SEC-40"), w=W)
def ul20b(ctx):
    ctx.title("restore.title")
    ctx.notice("warning", "restore.done_notfound_title", "restore.done_notfound_body")
    ctx.buttons([{"key": "restore.done_notfound_cta", "kind": "secondary", "left": True},
                 {"key": "common.try_again", "kind": "primary"}])


@FLOW.screen("UL-21", "Restore from seed", "remove old data, confirm", summary="Destructive confirm: Keep it for now has the focus; Esc closes without removing. Warns about messages that exist only on this computer.",
             focus="Keep it for now", claims=("SEC-19", "SEC-31"), w=W)
def ul21(ctx):
    ui.icon(ctx.d, ctx.body, "check", 48)
    ctx.title("restore.done_title")
    ctx.text("restore.done_body")
    ctx.buttons([{"key": "restore.remove_old", "kind": "ghost", "left": True},
                 {"key": "restore.done_cta", "kind": "primary"}], stack=True)
    ctx.dialog("restore.remove_title", "restore.remove_body",
               [{"key": "restore.keep_old", "kind": "secondary", "state": "focus"},
                {"key": "restore.remove_cta", "kind": "danger"}], w=480)
