<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Security policy

Pigeon Swarm is a messenger with end-to-end encryption, so a security report is the most useful feedback the
project can get. Thank you for reporting privately. This page says how to report, what to send, what happens
next, which code gets fixes and what the project's real security status is today.

## Status: pre-alpha and not audited

Read this before you rely on anything in this repository.

- Pigeon Swarm is a pre-alpha rewrite and is **not ready for use**. There is no release, no published package
  and no published image. Do not use it to protect real conversations.
- **The project's own code has not had an independent security audit.** Of the libraries it builds on,
  libsignal is audited. For OpenMLS only the protocol core was audited; its crypto provider, its storage
  provider and the way Pigeon Swarm binds an OpenMLS credential to a libsignal identity were not (section 3.1
  of the [threat model](docs/security/threat-model.md#31-risks-and-points-to-verify)).
- The binding of the OpenMLS credential to the libsignal identity
  ([ADR 0006](docs/adr/0006-openmls-for-communities.md), section 2.4) is still **Proposed**, is not built and has
  open findings from the project's own security review. The sealed rendezvous records that let the members of a
  private network find each other ([ADR 0010](docs/adr/0010-rendezvous-on-amino.md), section 2.3) are an accepted
  design, except section 2.3.2, which is **Proposed**; they are not built. The node ownership attestation, the
  administrator consent and the reclaim code
  ([ADR 0023](docs/adr/0023-node-reclaim-and-administrator-replacement.md)) are **Proposed** and not built. Do not
  rely on any of these designs. Section 3 of the
  [threat model](docs/security/threat-model.md#3-custom-constructions-that-need-external-review) lists the custom
  constructions that need external review, built and not built. None of them has had an external review. Reports
  about them are welcome.
- The web client is designed ([ADR 0005](docs/adr/0005-web-client.md)) but **not built**. No web build exists
  yet, so there is nothing to test there.

Reports about the design are as welcome as reports about the code. The design is in
[how Pigeon Swarm works](docs/architecture/how-it-works.md) and the decisions behind it are in
[`docs/adr/`](docs/adr/). Section 3.1 of the [threat model](docs/security/threat-model.md#31-risks-and-points-to-verify)
lists the weaknesses that are already known; a report that
shows one of them is worse than stated, or finds one that is not listed, is in scope.

## How to report a vulnerability

Report privately through GitHub's private vulnerability reporting for this repository. **Do not** open a
public issue, pull request or discussion, and do not post the details anywhere else.

1. Open the repository on GitHub and go to its Security tab (newer GitHub layouts call it "Security and
   quality"; on a narrow window it may be behind the "..." menu).
2. Click **Report a vulnerability**.
3. Fill in the form with the information listed below and submit it.

Only you and the maintainers can see the report. The private advisory is where we discuss it with you, where a
fix can be prepared in a private fork, and where the advisory is published once the fix is in. GitHub's own
guide is [Privately reporting a security vulnerability](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).

If you cannot use that form, open a public issue that asks for a private way to report and contains no
details of the problem.

## What to include

The more of this a report has, the faster it can be confirmed:

- **What is affected:** the crate, file and function, and the commit of the `main` branch you tested.
- **Which property breaks:** confidentiality of messages or keys, authentication of a user, device or node,
  integrity of messages or records, metadata privacy (who talks to whom, who belongs to a private network), or
  availability (for example work an attacker can make a node do before it rejects a request).
- **The attacker you assume:** a passive network observer, a malicious peer or node, a member of a private
  network, a node operator, malware on the user's machine, and so on.
- **How to reproduce it:** steps, a proof of concept, or best of all a failing test. Everything builds inside
  Docker through `./dev` (see [`docs/dev.md`](docs/dev.md)), and `e2e/harness/run.sh` starts a local
  multi-node network on an isolated Docker network (see [`e2e/README.md`](e2e/README.md)).
- **Impact and a possible fix,** as you see them.
- **Design or implementation:** if the flaw is in the design, name the section of the threat model, of how Pigeon Swarm works, or the ADR.
- **Disclosure:** whether anyone else knows about it, whether you have a date by which you plan to publish, and
  how you would like to be credited.

Do not send real secrets. Redact seeds, passwords, private keys and tokens, even from a test setup. If you
attach node logs, remove peer ids and addresses that could identify people. What the node may print at each log
level, and what it holds back, is documented in [`docs/security-logging.md`](docs/security-logging.md). A log
line that prints a key, a seed, a password, a message blob, a mailbox id, a proof or a challenge nonce at any
`RUST_LOG` level is itself a vulnerability: please report it.

## What happens after you report

Pigeon Swarm is a pre-release project with a small team, and it does not commit to a fixed number of days for
any step yet. On a best-effort basis we will:

1. Acknowledge the report in the private advisory as soon as we can.
2. Confirm or dispute the issue, tell you how severe we think it is, and keep you updated in the advisory.
   Reports that expose keys, messages or identities come first.
3. Fix it on the head of the `main` branch.
4. Agree the publication date with you, then publish the advisory, crediting you unless you ask not to be
   named.

Please keep the details private until the advisory is published or the date you agreed with us has passed.
When the project has a first release, this section will state target response times.

## Supported versions

There is no release yet. Security fixes go to the head of the `main` branch only.

| Code | Gets security fixes |
| --- | --- |
| Head of the `main` branch | Yes |

When a release exists, this table will list the release lines that get fixes.

## Scope

In scope, on the `main` branch:

- The cryptography and encrypted storage: `crates/crypto` and `crates/store` (key derivation, encryption,
  signatures, the handling of secrets in memory and on disk).
- The node and the crates it is built from: `crates/node`, `crates/net`, `crates/proto` and `crates/platform`,
  and the node image built from the root `Dockerfile`.
- The SDK: `crates/core`, `crates/sdk` and the Node.js binding in `crates/sdk-node`.
- The command-line tool: `crates/cli`.
- The desktop client in `apps/client`, at its current early stage.
- The dependency setup: `Cargo.lock` and the dependency policy in `deny.toml`.
- The design: the threat model, how Pigeon Swarm works and the ADRs.
- The build tooling and checks in `tools/`, and the project website in `design/landing/`.
- The end-to-end harness in `e2e/`, as test code only: it is never deployed. A flaw in it is in scope when it
  can make a check pass that should fail, so that it could hide a real vulnerability, or when running it can
  harm the machine that runs it.

Out of scope:

- `spikes/`: throwaway experiments that are not part of the product and are never built into it.
- Anything that is not in this repository: nodes, services and accounts run by other people, and the hosting
  of the repository itself.
- Vulnerabilities in upstream libraries (libsignal, OpenMLS, libp2p, the RustCrypto crates and others): report
  them to their maintainers. If Pigeon Swarm's use of a library makes things worse, or a known upstream issue
  affects Pigeon Swarm, that part is in scope.
- The web client, until it exists.

## Safe harbour

We will not take or support legal action against anyone who researches a vulnerability in good faith and
follows this policy, and we will treat that research as authorized. Good faith means that you test only
against code, nodes, accounts and data that are yours or that you have permission to test (a local network
started with the end-to-end harness is the easiest way); that you do not access, change or delete other
people's data beyond the minimum needed to show the problem, and stop as soon as you have shown it; that you
do not run denial-of-service tests against nodes you do not own, and do not use social engineering or physical
attacks; and that you keep the details private until the advisory is published. Nodes on a Pigeon Swarm
network are run by their operators, not by this project, so we cannot give permission to test someone else's
node. If you are unsure whether something is allowed, ask in the private advisory first.
