<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<p align="center">
  <img src="./docs/assets/logo.png" alt="Pigeon Swarm logo" width="240">
</p>

<h1 align="center">Pigeon Swarm</h1>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-blue"></a>
</p>

<p align="center"><strong>A decentralized platform for end-to-end encrypted communication between communities.</strong></p>

Pigeon Swarm is meant to give communities channels, direct messages and shared spaces, Discord-style, on nodes owned by the people who use them. There is no central server and no company account.

**Status: pre-alpha rewrite in Rust, with no external security audit yet. Not ready for use.** Everything below describes what Pigeon Swarm is designed to be.

<p align="center">
  <img src="./design/client/nest/preview/chat.png" alt="Design of the Pigeon Swarm desktop client: a list of chats on the left and a one-to-one conversation with a photo, a link preview and a sticker" width="860">
</p>

<p align="center"><em>The client as designed. This is a design, not a screenshot: the app does not look like this yet.</em></p>

## Why Pigeon Swarm

- **Run by its users.** Anyone can host a node from a single Docker image and decide who can use it.
- **Encrypted end to end.** Messages are encrypted on your devices with libsignal; large communities use OpenMLS. Nodes carry your data but cannot read it.
- **Public and private networks.** Join the open public network, or run a closed private network that only approved nodes can enter.
- **One account, any node.** Your account is not tied to a phone number, an email or a server. It works on any node of a network you belong to, and a recovery seed brings it back on a new device.
- **Replicated across the swarm.** Data is stored on the nodes of a network, so a community does not depend on one machine.
- **Desktop and web, plus bots.** One client for desktop and web, and an SDK with a Node.js binding for bots. A mobile client is not planned yet.

For the architecture of what is built, see [how Pigeon Swarm works](docs/architecture/how-it-works.md).
Its section [What happens when you use it](docs/architecture/how-it-works.md#what-happens-when-you-use-it) is the quickest way in.
The decisions behind the design are recorded in [`docs/adr/`](docs/adr/).

## How it compares

Pigeon Swarm is not built yet; its column shows the design.

| | Pigeon Swarm (design) | Discord | Matrix | Signal |
| --- | --- | --- | --- | --- |
| Servers run by | Anyone | Discord | Anyone | Signal |
| Sign-up | Username | Email or phone, plus ID or age verification where required | Depends on the server | Phone number |
| End-to-end encryption | Yes | Calls only | Yes, by default in private rooms | Yes |
| Self-hostable | Yes | No | Yes | No |
| Open source | Yes, AGPL-3.0 | No | Yes | Yes |
| Channels and roles | Planned | Yes | Yes | No |
| Data stored on | Users' nodes | Discord | Homeservers | Your devices |

Based on each project's public documentation; details vary by version and settings. Not affiliated with Discord Inc., the Matrix.org Foundation or Signal.

## Using it

The user guide explains what works today: the [command-line client](docs/guide/cli.md) and [running a node](docs/guide/node.md).

## For developers

Rust is not needed on the host: everything is built inside Docker with `./dev`, for example `./dev cargo test`. See [`docs/dev.md`](docs/dev.md). The crates are in [`crates/`](crates/), the client is in [`apps/client/`](apps/client/), and decisions are recorded in [`docs/adr/`](docs/adr/). Every screen is designed before it is built: the designs, with their tokens, components and every state, are in [`design/`](design/), and the current client design is described in [`design/client/nest/README.md`](design/client/nest/README.md). Before you contribute, read [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Previous version

Pigeon Swarm is a rewrite. The first version is archived and read-only:

- [`haskou/pigeon-swarm-legacy`](https://github.com/haskou/pigeon-swarm-legacy), the whole project.
- [`haskou/pigeon-swarm-node-legacy`](https://github.com/haskou/pigeon-swarm-node-legacy), the node.
- [`haskou/pigeon-swarm-ui-legacy`](https://github.com/haskou/pigeon-swarm-ui-legacy), the user interface.
- [`haskou/pigeon-swarm-crypto-legacy`](https://github.com/haskou/pigeon-swarm-crypto-legacy), the cryptography library.

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE).
