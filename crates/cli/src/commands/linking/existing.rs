// SPDX-License-Identifier: AGPL-3.0-only
//! `approve-link`, the existing device's side of flow F06 (spec section 3.2, "Linking a device",
//! steps 2 to 4; ADR 0025 sections 2.7, 2.8.2 and 2.8.4), over the linking state of the profile
//! ([`Profile::linking`]). The command holds no protocol, key or seed logic. Cheap refusals first,
//! and the gate before every send: one pasted code line (at most 1 024 bytes, spec section 3.8.3
//! rule 1), refused with the SDK's text and no byte of it (the CLI has no camera); the SDK offer E1
//! to E7, after which a refusal sends nothing and reads no password; the check code of the fetched
//! bundle (never of the pasted text) and the seed warning, where only an exact `yes` confirms (E8);
//! a fresh password through the gate ([`Profile::authorize`]), never the one that opened the
//! profile and never `--password-file`; this device's own mailbox, so the new device has where to
//! reply; then the send (E9, [`Profile::send_linking`], which takes the authorization by value);
//! the account number and the listing (module `listing`).

use std::io::{self, Read, Write};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::terminal::{Echo, SecretLines, UnbufferedStdin};
use pigeon_sdk::{
    NodeRoles, Profile, ProfileError, UserAuthorization,
    linking::{ConfirmedOffer, LinkingOffer},
    port::LinkingConnector,
};
use zeroize::Zeroizing;

use super::{
    LinkingFailure,
    listing::{OwnPending, PendingSide as _, confirm_listing_number, list_new_device},
    refusal::{after_send, send_refused},
    screens::{CODE_PROMPT, GATE_PROMPT, PASTE_WARNING, send_question, sent_lines},
    wait::{Interrupt, Lines, NoDeadline, Waited, or_interrupt, race},
};
use crate::{
    args::ApproveLinkArgs,
    commands::{
        CommandError, connector, messenger, network,
        revoke_device::{GateRefusal, answer, gate_refusal},
        sinks::Sinks,
    },
    input::{
        InputError,
        linking::{CodeLineError, read_code_line},
        read_password_line,
    },
};

/// The offer of a pasted code, on the node of the code.
type Offer = LinkingOffer<<Libp2pConnector as LinkingConnector>::Node>;
/// The offer once the user said yes to its check code.
type Confirmed = ConfirmedOffer<<Libp2pConnector as LinkingConnector>::Node>;

/// `approve-link`: sends this account to the new device whose code standard
/// input carries, behind the check code, the password and the account number,
/// and lists it. `profile` is open; `stdin` holds what follows its password.
/// A private network is refused before anything of `stdin` is read.
///
/// # Errors
/// [`CommandError::Linking`] for every way the linking ends without a link,
/// each with its own line.
pub fn approve_link(
    args: &ApproveLinkArgs,
    profile: &Profile,
    stdin: UnbufferedStdin,
) -> Result<(), CommandError> {
    if !network(&args.network.0)?.is_public() {
        return Err(LinkingFailure::NetworkNotPublic.into());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut interrupt = Interrupt::catch();
        let terminal = stdin.is_terminal();
        let mut lines = Lines::new(stdin);
        let mut notes = io::stderr();
        let connector = connector(std::slice::from_ref(&args.node), args.dial.third_party);
        let confirmed = offer_and_confirm(
            profile,
            &connector,
            &mut lines,
            terminal,
            &mut interrupt,
            &mut notes,
        )
        .await?;
        let authorization = gate(profile, &mut lines, terminal, &mut interrupt, &mut notes).await?;
        Box::pin(send_and_list(
            args,
            profile,
            confirmed,
            authorization,
            &mut lines,
            &mut interrupt,
            Sinks {
                notes: &mut notes,
                output: &mut io::stdout(),
            },
        ))
        .await
    })
}

/// Steps 1 to 3: the code line, the offer and the yes to its check code.
///
/// # Errors
/// [`LinkingFailure::CodeRefused`] for a code line or an offer the SDK
/// refuses; [`LinkingFailure::CheckCodeNotConfirmed`] for every answer that is
/// not `yes`; [`LinkingFailure::CancelledBeforeSend`] for Ctrl-C.
async fn offer_and_confirm<S>(
    profile: &Profile,
    connector: &Libp2pConnector,
    lines: &mut Lines<S>,
    terminal: bool,
    interrupt: &mut Interrupt,
    notes: &mut impl Write,
) -> Result<Confirmed, CommandError>
where
    S: Read + Send + 'static,
{
    writeln!(notes, "{PASTE_WARNING}")?;
    if terminal {
        writeln!(notes, "{CODE_PROMPT}")?;
    }
    notes.flush()?;
    let code = match race(|| lines.read(read_code_line), interrupt, &mut NoDeadline).await {
        Waited::Read(Some(Ok(code))) => code,
        Waited::Read(Some(Err(CodeLineError::NotACode(refusal)))) => {
            return Err(LinkingFailure::CodeRefused(refusal.into()).into());
        }
        Waited::Read(Some(Err(CodeLineError::Read(error)))) => {
            return Err(InputError::Read(error).into());
        }
        Waited::Read(None) | Waited::Interrupted => {
            return Err(LinkingFailure::CancelledBeforeSend.into());
        }
        Waited::Over(never) => match never {},
    };
    let offer = offer(profile, connector, code.as_str(), interrupt).await?;
    drop(code);
    notes.write_all(send_question(offer.check_code()).as_bytes())?;
    notes.flush()?;
    check_code_confirmed(lines, interrupt).await?;
    Ok(offer.confirm_displayed_match())
}

/// The answer to the check code (E8): `Ok` only for an exact `yes`. Nothing
/// after the answer line is read, so a refusal reads no password.
///
/// # Errors
/// [`LinkingFailure::CheckCodeNotConfirmed`] for every other answer, the end of
/// input and a failed read; [`LinkingFailure::CancelledBeforeSend`] for Ctrl-C.
pub(in crate::commands) async fn check_code_confirmed<S>(
    lines: &mut Lines<S>,
    interrupt: &mut Interrupt,
) -> Result<(), CommandError>
where
    S: Read + Send + 'static,
{
    match race(
        || lines.read(|source| answer::confirmed(source)),
        interrupt,
        &mut NoDeadline,
    )
    .await
    {
        Waited::Read(Some(Ok(()))) => Ok(()),
        Waited::Read(Some(Err(_)) | None) => Err(LinkingFailure::CheckCodeNotConfirmed.into()),
        Waited::Interrupted => Err(LinkingFailure::CancelledBeforeSend.into()),
        Waited::Over(never) => match never {},
    }
}

/// E1 to E7 on the pasted text, on the profile's one linking state. The code
/// was pasted: the CLI has no camera.
pub(in crate::commands) async fn offer(
    profile: &Profile,
    connector: &Libp2pConnector,
    code: &str,
    interrupt: &mut Interrupt,
) -> Result<Offer, LinkingFailure> {
    let linking = profile.linking();
    let offered = async { linking.lock().await.offer(connector, code).await };
    or_interrupt(offered, interrupt)
        .await
        .ok_or(LinkingFailure::CancelledBeforeSend)?
        .map_err(LinkingFailure::CodeRefused)
}

/// Step 4, the gate of spec section 3.2: a fresh password, read after the yes
/// to the check code (hidden on a terminal), passed to [`Profile::authorize`]
/// once. The password is wiped when this returns.
///
/// # Errors
/// [`LinkingFailure::NoGatePassword`] when no password line comes;
/// [`LinkingFailure::WrongPassword`]; [`LinkingFailure::GateUnavailable`] for
/// a key store that cannot answer or lost the key;
/// [`LinkingFailure::CancelledBeforeSend`] for Ctrl-C.
pub(in crate::commands) async fn gate<S>(
    profile: &Profile,
    lines: &mut Lines<S>,
    terminal: bool,
    interrupt: &mut Interrupt,
    notes: &mut impl Write,
) -> Result<UserAuthorization, CommandError>
where
    S: SecretLines + Send + 'static,
{
    if terminal {
        notes.write_all(GATE_PROMPT.as_bytes())?;
        notes.flush()?;
    }
    let read = race(
        || lines.read(|source| read_password_line(source, Echo::Hidden)),
        interrupt,
        &mut NoDeadline,
    )
    .await;
    let password: Zeroizing<Vec<u8>> = match read {
        Waited::Read(Some(Ok(password))) => password,
        Waited::Read(Some(Err(InputError::Terminal(error)))) => {
            return Err(InputError::Terminal(error).into());
        }
        Waited::Read(Some(Err(_)) | None) => return Err(LinkingFailure::NoGatePassword.into()),
        Waited::Interrupted => return Err(LinkingFailure::CancelledBeforeSend.into()),
        Waited::Over(never) => match never {},
    };
    if terminal {
        notes.write_all(b"\n")?;
    }
    // Argon2id runs here: off the runtime's workers.
    let authorized = tokio::task::block_in_place(|| profile.authorize(&password));
    drop(password);
    authorized.map_err(|error| gate_refused(error).into())
}

/// The failure of a refused gate, by its [`gate_refusal`] class: a wrong
/// password, or the gate could not be used (the key store, or any other
/// error, which keeps its own text).
pub(in crate::commands) fn gate_refused(error: ProfileError) -> LinkingFailure {
    match gate_refusal(&error) {
        GateRefusal::WrongPassword => LinkingFailure::WrongPassword,
        GateRefusal::KeyStore | GateRefusal::Other => LinkingFailure::GateUnavailable(error),
    }
}

/// Steps 5 and 6: this device's own mailbox, the send, then the account
/// number and the listing.
pub(in crate::commands) async fn send_and_list<S>(
    args: &ApproveLinkArgs,
    profile: &Profile,
    confirmed: Confirmed,
    authorization: UserAuthorization,
    lines: &mut Lines<S>,
    interrupt: &mut Interrupt,
    sinks: Sinks<'_, impl Write, impl Write>,
) -> Result<(), CommandError>
where
    S: Read + Send + 'static,
{
    let Sinks { notes, output: out } = sinks;
    // The new device replies into this device's own mailbox at `--node`: the
    // send carries its grant, so the mailbox is registered first. A removed
    // device is refused here, before anything is sent (ADR 0027 section 2.4).
    let messenger = messenger(
        profile,
        connector(std::slice::from_ref(&args.node), args.dial.third_party),
    )?;
    let roles = NodeRoles::choose(std::slice::from_ref(&args.node))?;
    let network = network(&args.network.0)?;
    let mut inbox = or_interrupt(messenger.publish_inbox(&network, &roles), interrupt)
        .await
        .ok_or(LinkingFailure::CancelledBeforeSend)?
        .map_err(LinkingFailure::MailboxUnavailable)?;
    // The send is not cut short by Ctrl-C: once it started, only its end
    // tells whether the account left; Ctrl-C is honoured right after it.
    let receipt = profile
        .send_linking(confirmed, authorization)
        .await
        .map_err(send_refused)?;
    notes
        .write_all(sent_lines(&receipt).as_bytes())
        .map_err(after_send)?;
    let mut pending = OwnPending(profile.linking());
    if interrupt.came() {
        pending.end().await;
        return Err(LinkingFailure::CancelledAfterSend.into());
    }
    confirm_listing_number(&mut pending, lines, interrupt, notes)
        .await
        .map_err(after_send)?;
    list_new_device(args, profile, &mut inbox, interrupt, out, notes).await
}
