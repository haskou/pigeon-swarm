# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Flow: change the password, with the option "I think my account was compromised"
(PS-252; user decision 2026-10-23; spec 3.3 and 3.4; ADR 0002 2.7; implementation card PS-251).

A normal change only re-wraps the root key and is quick. The option rotates the root key and the
database key too: SQLCipher rekey re-encrypts the whole local database (seconds to minutes), and
afterwards an old copy of the key file plus the old password no longer opens the database. The copy
says plainly what that does not do: it does not undo what an attacker already read, it does not touch
other devices or the seed, and a possibly exposed seed means a new account (guided flow PS-230, not
designed yet: the link here is a placeholder).
"""

import ui
from flowkit import Flow

FLOW = Flow(
    "change-password", "Change password and replace keys",
    "Settings, Security and recovery, Change password. A normal change is quick. The option \"I think my account was compromised\" "
    "also replaces the root key and the database key, which re-encrypts the local database and can take seconds to minutes. "
    "The re-encryption stays in the foreground with no cancel, says what happens if the device loses power, and the result and the "
    "errors say honestly what was and was not changed. The link to a new account is a placeholder for the guided flow on PS-230.")
FLOW.status = ("Approved by the user on 2026-10-23 (round 3 overviews; recorded on card PS-252), after the client-engineer feasibility APPROVE, "
               "the security-lead review (changes F1 to F3 applied), re-review APPROVE and F3 check APPROVE. PS-251 and PS-257 may now use it.")

W = 720
OLD = "old password sample"
NEW = "correct horse battery"
STATUS_FOCUS = "Status text (focus moves there programmatically, not tabbable)"
LINK_NAME = "placeholder link: opens the guided flow of PS-230, which is not designed yet"


# ---- pieces ---------------------------------------------------------------------------------------------
def password_field(ctx, label_key, value=None, state="default", error=None, helper=None, show="a11y.show_password"):
    kwargs = dict(kind="password", value=value, state=state, trailing=("common.show",), trailing_name=(show,))
    if error:
        kwargs["error"] = (error,)
    if helper:
        kwargs["helper"] = (helper,)
    ctx.field(label_key, **kwargs)


def new_account_link(ctx, parent=None, left=0):
    """Ghost button to the guided flow (PS-230). Placeholder: the destination is not designed yet.
    `left` is the column the label should line up with, minus the button's own 20 px of padding."""
    host = parent or ctx.body
    if left:
        host = ctx.d.frame(host, "Link row", w="fill", layout="h", pad=[4, 0, 0, left])  # 4 px on top: 12 px below a paragraph
    button = ui.button(ctx.d, host, ctx.d.cp("cp.new_account_link"), "ghost", "default",
                       "lg" if ctx.mobile else "md", "hug")
    ctx.d.add("node.set", {"id": button, "name": str(ctx.d.cp("a11y.new_account_link")) + " [" + LINK_NAME + "]"})
    return button


def limits_link(ctx, parent, left=0):
    """Ghost button that opens the full text (what it does and does not do, as on CP-03). See CP-02b."""
    host = ctx.d.frame(parent, "Link row", w="fill", layout="h", pad=[4, 0, 0, left]) if left else parent
    button = ui.button(ctx.d, host, ctx.d.cp("cp.limits_link"), "ghost", "default", "lg" if ctx.mobile else "md", "hug")
    ctx.d.add("node.set", {"id": button, "name": str(ctx.d.cp("a11y.limits_link")) + " [opens CP-02b]"})
    return button


def option_block(ctx, ticked, focus=False):
    """The checkbox, its plain-words help and, when ticked, the explanation (what it does and does not do)."""
    d = ctx.d
    group = ctx.frame("Option / compromised", gap=8)
    state = ("checked-focus" if focus else "checked") if ticked else ("focus" if focus else "unchecked")
    ctx.checkbox("cp.option_label", state, parent=group)
    indent = d.frame(group, "Option help", w="fill", layout="v", gap=16, pad=[0, 0, 0, 36])
    d.ctext(indent, "cp.option_help", "small", "text/secondary")
    if ticked:
        ui.notice(d, indent, "warning", d.cp("cp.option_notice_title"), d.cp("cp.option_notice_body"))
        limits_link(ctx, group, left=16 if ctx.mobile else 20)  # the label lines up with the help text above (36 px in; the button pads its label 20 px on mobile and 16 on desktop)
    return group


def form(ctx, ticked=False, filled=True, current_state="default", current_error=None, new_state="default",
         repeat_state="default", repeat_error=None, option_focus=False, notice=None, cta=None, cta_state="default"):
    """The whole form. `filled` False shows the empty first view (primary disabled until all three fields are filled)."""
    ctx.title("cp.title")
    ctx.text("cp.body")
    if notice:
        notice()
    password_field(ctx, "cp.current_label", OLD if filled else None, current_state,
                   current_error, show="a11y.show_current")
    password_field(ctx, "cp.new_label", NEW if filled else None, new_state, helper="protect.password_help", show="a11y.show_new")
    password_field(ctx, "cp.repeat_label", NEW if filled else None, repeat_state, repeat_error, show="a11y.show_repeat")
    option_block(ctx, ticked, option_focus)
    label = cta or ("cp.cta_rotate" if ticked else "cp.cta")
    ctx.buttons([{"key": "common.cancel", "kind": "ghost", "left": True},
                 {"key": label, "kind": "primary", "state": cta_state}])


FORM = dict(w=W, pad=32, gap=16, back=True)


# ---- the entry point (placeholder) ----------------------------------------------------------------------------
@FLOW.both("CP-00", "CPM-00", "Security and recovery", "entry point (placeholder)", summary="Placeholder for the page that holds Change password: Settings, Security and recovery (Q22, decided). Only the Change password row is drawn; the rest of the page is designed in card PS-257.",
           focus="Change password", claims=("SEC-43",), kind="settings", active="menu.security")
def cp00(ctx):
    d = ctx.d
    col = d.frame(ctx.body, "Column", w="fill" if ctx.mobile else 720, layout="v", gap=16)
    d.ctext(col, "menu.security", "title-mobile" if ctx.mobile else "title", "text/primary")
    card = ui.static_card(d, col, "Row / Change password", pad=16, gap=12)
    d.ctext(card, "cp.title", "body-strong", "text/primary")
    d.ctext(card, "cp.entry_body", "small", "text/secondary")
    ui.button(d, card, d.cp("cp.cta"), "secondary", "focus", "lg" if ctx.mobile else "md", "hug")
    d.text(col, "Design note (placeholder, not product copy)",
           "Placeholder: the rest of this page (recovery, seed status and so on) is designed in card PS-257.", "caption", "text/muted")


# ---- the form -------------------------------------------------------------------------------------------
@FLOW.both("CP-01", "CPM-01", "Change password", "form", summary="Entered from Settings, Security and recovery (CP-00). Three password fields and the option, off by default. The primary action stays disabled until all three fields are filled (the empty fields are the reason).",
           focus="Current password", claims=("SEC-34", "SEC-43", "SEC-46"), **FORM)
def cp01(ctx):
    form(ctx, ticked=False, filled=False, current_state="focus", cta_state="disabled")


@FLOW.both("CP-01b", "CPM-01b", "Change password", "quick change, ready", summary="A normal change: the option is off, so only the lock on the key changes and it takes about a second (ADR 0002 2.7). No extra confirmation.",
           focus="Change password", claims=("SEC-34", "SEC-43"), **FORM)
def cp01b(ctx):
    form(ctx, ticked=False, filled=True, new_state="default")


def confirm_extra(ctx):
    d = ctx.d

    def extra(node):
        d.ctext(node, "cp.limits_inline", "small", "text/secondary")
        d.ctext(node, "cp.seed_inline", "small", "text/secondary")
        new_account_link(ctx, node)
    return extra


@FLOW.both("CP-02", "CPM-02", "Change password", "compromised option ticked", summary="Ticking the option shows, in the same place and without scrolling on desktop, what it does (new keys, the time it can take, an old copy of the key file stops working) and one link, \"What this does and does not do\", which opens the full text (CP-02b). The long list of what it does not do (F3) and the seed sentence are shown in full before anything happens, on CP-03 and CP-05. The primary label names the longer action.",
           focus="The option checkbox", claims=("SEC-34", "SEC-43"), **FORM)
def cp02(ctx):
    form(ctx, ticked=True, filled=True, option_focus=True)


@FLOW.both("CP-02b", "CPM-02b", "Change password", "what this does and does not do", summary="The link on CP-02 opens the full text, the same as on CP-03 without the confirmation: what the keys replacement does, what it does not do (including the two F3 sentences), and the way out when the recovery seed may have been seen. Close has the focus; Esc closes.",
           focus="Close", claims=("SEC-31", "SEC-43"), **FORM)
def cp02b(ctx):
    form(ctx, ticked=True, filled=True)
    ctx.screen.hides_content = True  # modal: the form behind it is not scrolled
    ctx.dialog("cp.limits_link", "cp.limits_dialog_body", [{"key": "common.close", "kind": "primary", "state": "focus"}],
               extra=confirm_extra(ctx), w=540 if not ctx.mobile else None)


# ---- the confirmation ---------------------------------------------------------------------------------------
@FLOW.both("CP-03", "CPM-03", "Change password", "confirm replacing the keys", summary="Shown after Replace keys and change password. Says how long it can take, to keep the app open, and that it cannot be cancelled once it starts, and repeats what it does not do (including the two sentences added by F3). Cancel has the focus; Esc closes without starting.",
           focus="Cancel", claims=("SEC-31", "SEC-43", "SEC-44"), **FORM)
def cp03(ctx):
    form(ctx, ticked=True, filled=True)
    ctx.screen.hides_content = True  # modal: the form behind it is not scrolled
    ctx.dialog("cp.confirm_title", "cp.confirm_body",
               [{"key": "common.cancel", "kind": "secondary", "state": "focus"},
                {"key": "cp.confirm_cta", "kind": "primary"}],
               extra=confirm_extra(ctx), w=540 if not ctx.mobile else None)


# ---- re-encryption progress -----------------------------------------------------------------------------------
def progress_body(ctx, percent=None):
    """`percent` None: the real case, indeterminate, because `PRAGMA rekey` reports no progress (Q25).
    A number draws the determinate variant, only for a store that reports totals."""
    d = ctx.d
    ui.spinner(d, ctx.body, 32, "text/link")
    ctx.title("cp.progress_title")
    ctx.text("cp.progress_body")
    width = ctx.inner_width
    block = ctx.frame("Progress", gap=12)
    if percent is None:
        track = d.frame(block, "Indeterminate progress", w=width, h=8, layout=None, fill="bg/raised", radius=4)
        d.rect(track, "Moving segment (animated; static when the user asks for reduced motion)", int(width * 0.3), 8,
               fill="text/link", radius=4, x=int(width * 0.35), y=0, absolute=True)
        d.add("node.set", {"id": track, "name": str(d.cp("a11y.progress_working", elapsed="1 min 20 s")) +
                           " [role=progressbar without a value; text announced at most every 30 seconds]"})
        d.ctext(block, "cp.progress_working", "small-strong", "text/primary", fmt={"elapsed": "1 min 20 s"})
        d.ctext(block, "cp.progress_unknown", "small", "text/secondary")
    else:
        bar = ui.progress(d, block, percent / 100, w=width)
        d.add("node.set", {"id": bar, "name": str(d.cp("a11y.progress", percent=percent)) + " [role=progressbar; announced at 25, 50, 75 and 100 percent only]"})
        row = d.frame(block, "Status", w="fill", layout="h", gap=12, main="spaceBetween", cross="center")
        d.ctext(row, "cp.progress_percent", "small-strong", "text/primary", w="hug", fmt={"percent": percent})
        d.ctext(row, "cp.progress_amount", "small", "text/secondary", w="hug", fmt={"done": "1.2 GB", "total": "2.8 GB"})
    ctx.notice("warning", "cp.keepopen_title", "cp.keepopen_body")
    ctx.notice("info", "cp.power_title", "cp.power_body")
    if ctx.mobile:
        ctx.text("cp.progress_mobile", "small")


PROGRESS = dict(w=W, pad=32, gap=16, mobile_options=dict(back=False))


@FLOW.both("CP-04", "CPM-04", "Replacing keys", "in progress", summary="Foreground, no cancel and no Back. Indeterminate, because `PRAGMA rekey` reports no progress (Q25): words plus elapsed time, no percentage and no amounts, and nothing animated that reduced motion needs to switch off except the moving segment of the bar. Tells the user not to close the app and says what happens if the device loses power. On mobile it also says to stay on the screen.",
           focus=STATUS_FOCUS, claims=("SEC-44", "SEC-47"), **PROGRESS)
def cp04(ctx):
    progress_body(ctx)


@FLOW.both("CP-04b", "CPM-04b", "Replacing keys", "closing while in progress", summary="A close request (window close, back gesture) never closes silently: the default is to keep the app open. Best effort: Cmd+Q, an OS shutdown, a force quit and a crash cannot be vetoed, and SEC-47 covers them. Closing anyway is safe for the data but may leave the change unfinished.",
           focus="Keep Pigeon Swarm open", claims=("SEC-31", "SEC-44", "SEC-47"), **PROGRESS)
def cp04b(ctx):
    progress_body(ctx)
    ctx.screen.hides_content = True
    prefix = "cp.leave" if ctx.mobile else "cp.close"
    ctx.dialog(prefix + "_title", prefix + "_body",
               [{"key": prefix + "_anyway", "kind": "danger-ghost"},
                {"key": prefix + "_keep", "kind": "primary", "state": "focus"}],
               w=480 if not ctx.mobile else None)


@FLOW.both("CP-04c", "CPM-04c", "Replacing keys", "in progress, with totals (only if the store reports totals)", summary="Determinate variant: a percentage and amounts. Used only if the store reports done and total (PS-251 criterion 5, `total: Option<u64>`); a single rekey reports none, so CP-04 is the normal case.",
           focus=STATUS_FOCUS, claims=("SEC-44", "SEC-47"), **PROGRESS)
def cp04c(ctx):
    progress_body(ctx, percent=42)


# ---- results --------------------------------------------------------------------------------------------------
RESULT = dict(w=W, pad=32, gap=16, mobile_options=dict(back=False))


@FLOW.both("CP-05", "CPM-05", "Replacing keys", "done", summary="Success only after the new key file is written. Says what changed (old key file copy plus old password no longer opens the data) and, in the same place, what did not: what an attacker already read, other devices, the seed, a harmful app that still controls the device, and backups made before (F3). Links to the new account flow (placeholder).",
           focus=STATUS_FOCUS, claims=("SEC-43", "SEC-45"), **RESULT)
def cp05(ctx):
    ui.icon(ctx.d, ctx.body, "check", 32)
    ctx.title("cp.done_title")
    ctx.text("cp.done_body")
    ctx.notice("info", "cp.limits_title", "cp.limits_body")
    ctx.notice("warning", "cp.seed_title", "cp.seed_body")
    new_account_link(ctx)
    ctx.buttons([{"key": "cp.done_cta", "kind": "primary"}])


@FLOW.both("CP-06", "CPM-06", "Change password", "quick change done", summary="The normal change finished. Says the keys were not replaced and where the option is, so a user who now suspects a compromise knows the next step.",
           focus=STATUS_FOCUS, claims=("SEC-43",), **RESULT)
def cp06(ctx):
    ui.icon(ctx.d, ctx.body, "check", 32)
    ctx.title("cp.fast_title")
    ctx.text("cp.fast_body")
    ctx.text("cp.fast_hint", "small", option=ctx.d.cp("cp.option_label"))
    ctx.buttons([{"key": "cp.done_cta", "kind": "primary"}])


# ---- errors on the form ----------------------------------------------------------------------------------------
def _note(ctx, kind, title, body, **fmt):
    """The notice, then the reminder that Retry asks for the passwords again (they were cleared when sent)."""
    def draw():
        ctx.notice(kind, title, body, **fmt)
        ctx.text("cp.retry_note", "small")
    return draw


@FLOW.both("CP-07", "CPM-07", "Change password", "current password did not unlock", summary="Same inline sentence as a failed unlock (UL-08). Nothing was changed. All three password fields are cleared when the passwords are sent (F2, ADR 0002 R3); the current password field has the focus.",
           focus="Current password (cleared; the error is announced first)", claims=("SEC-11", "SEC-30", "SEC-34", "SEC-46"), **FORM)
def cp07(ctx):
    form(ctx, ticked=False, filled=False, current_state="error-focus", current_error="unlock.wrong_error", cta_state="disabled")


@FLOW.both("CP-07b", "CPM-07b", "Change password", "not enough free memory", summary="The UL-09 notice, inline above the fields: advisory and retryable (ADR 0002 2.4). All three fields are cleared, so Retry stays disabled until they are filled again (F2). There is no Try anyway here: confirmed, ADR 0002 2.4 (d) makes password change a Checked caller (Q26).",
           focus="Current password", claims=("SEC-11", "SEC-30", "SEC-46"), **FORM)
def cp07b(ctx):
    form(ctx, ticked=False, filled=False, current_state="focus", cta="unlock.memory_retry", cta_state="disabled",
         notice=_note(ctx, "warning", "unlock.memory_title", "unlock.memory_body", needed="512 MB", available="300 MB"))


@FLOW.both("CP-07c", "CPM-07c", "Change password", "key store unavailable (temporary)", summary="The UL-10 notice, inline in the same place. Nothing was changed. The three fields are cleared (F2). UL-11 and UL-12 appear the same way with their own texts.",
           focus="Current password", claims=("SEC-11", "SEC-16", "SEC-30", "SEC-46"), **FORM)
def cp07c(ctx):
    form(ctx, ticked=False, filled=False, current_state="focus", cta="common.retry", cta_state="disabled",
         notice=_note(ctx, "warning", "unlock.temp_title", "unlock.temp_body"))


@FLOW.both("CP-08", "CPM-08", "Change password", "new passwords differ", summary="Same sentence as account creation (CA-13). Nothing is sent until the two fields match.",
           focus="Repeat new password", claims=("SEC-34",), **FORM)
def cp08(ctx):
    form(ctx, ticked=False, filled=True, repeat_state="error-focus", repeat_error="protect.mismatch_error", cta_state="disabled")


@FLOW.both("CP-09", "CPM-09", "Change password", "not enough free space", summary="Checked before anything starts, so nothing was changed and the old password still works. Says how much space is needed and how much is free; the user frees space and tries again. The three fields are cleared because the passwords were sent (F2).",
           focus="Current password", claims=("SEC-11", "SEC-45"), **FORM)
def cp09(ctx):
    form(ctx, ticked=True, filled=False, current_state="focus", cta="common.try_again", cta_state="disabled",
         notice=_note(ctx, "warning", "cp.disk_title", "cp.disk_body", needed="3.4 GB", available="1.1 GB"))


# ---- failure part way ------------------------------------------------------------------------------------------
@FLOW.both("CP-10", "CPM-10", "Replacing keys", "stopped, nothing changed", summary="The work stopped part way (for example the disk filled up or went away). The old state was kept: the old password and the old key file still work. No false success. Says to try again soon if a compromise is suspected.",
           focus=STATUS_FOCUS, claims=("SEC-45",), **RESULT)
def cp10(ctx):
    ctx.title("cp.fail_title")
    ctx.notice("danger", "cp.fail_notice_title", "cp.fail_notice_body")
    ctx.text("cp.fail_hint")
    ctx.buttons([{"key": "common.close", "kind": "ghost", "left": True},
                 {"key": "common.try_again", "kind": "primary"}])


# ---- the unlock after an interruption (PS-251 criteria 6 and 8: staged key file, rollback journal, rename) -----
def unlock_card(ctx, notice_kind, title_key, body_key):
    ui.brand_row(ctx.d, ctx.body, ctx.d.cp("common.app_name"))
    ctx.title("unlock.title")
    ctx.notice(notice_kind, title_key, body_key)
    ctx.field("unlock.password_label", kind="password", value=None, state="focus", trailing=("common.show",),
              trailing_name=("a11y.show_password",))
    ctx.buttons([{"key": "unlock.restore_link", "kind": "ghost", "left": True},
                 {"key": "unlock.cta", "kind": "primary", "state": "disabled"}])


UNLOCK = dict(w=480, mobile_options=dict(back=False))


@FLOW.both("CP-11", "CPM-11", "Unlock", "after an interrupted change", summary="Shown before the user types, and only when the store finds a staged key file (`<key file>.next`, the marker). Either password may open the data, depending on how far it got; says what to do in each case. Closes Q24.",
           focus="Password field", claims=("SEC-47", "SEC-30"), **UNLOCK)
def cp11(ctx):
    unlock_card(ctx, "info", "cp.interrupted_title", "cp.interrupted_body")


@FLOW.both("CP-12", "CPM-12", "Unlock", "old password, the change finished", summary="After the user typed the old password: it unwraps the old key file but no longer opens the database, because the rekey had finished before the rename (PS-251 criterion 8). Says that the change finished and to use the new password. Never says \"Could not unlock\". The field is cleared.",
           focus="Password field (cleared; the notice is announced first)", claims=("SEC-47", "SEC-30", "SEC-11"), **UNLOCK)
def cp12(ctx):
    unlock_card(ctx, "info", "cp.finished_title", "cp.finished_body")


@FLOW.both("CP-12b", "CPM-12b", "Unlock", "new password, the change did not finish", summary="The mirror of CP-12, derived from the same order: the new password unwraps the staged key file, but the rekey was rolled back, so the database still opens only with the old key. Says that the change did not finish and to use the old password. Added by the designer, to be confirmed by the security-lead.",
           focus="Password field (cleared; the notice is announced first)", claims=("SEC-47", "SEC-30", "SEC-11"), **UNLOCK)
def cp12b(ctx):
    unlock_card(ctx, "info", "cp.unfinished_title", "cp.unfinished_body")
